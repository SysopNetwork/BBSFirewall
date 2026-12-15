/**
 * BBSFirewall - Minimal WebSocket server codec (RFC 6455)
 *
 * Just enough of the protocol for the fTelnet web terminal: parse and answer
 * the HTTP Upgrade handshake, decode masked client frames, and encode
 * unmasked server frames. No extensions (permessage-deflate is never
 * negotiated), no client side. Kept dependency-free like the rest of the app.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const crypto = require('crypto');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

// Upper bound on the HTTP request head. A browser's Upgrade request is well
// under 2KB; anything near this is not a WebSocket client.
const MAX_HEADER_BYTES = 8192;

const OP_CONTINUATION = 0x0;
const OP_TEXT = 0x1;
const OP_BINARY = 0x2;
const OP_CLOSE = 0x8;
const OP_PING = 0x9;
const OP_PONG = 0xA;

// Subprotocols fTelnet offers, in the order we prefer them. 'binary' carries
// raw bytes in binary frames; 'plain' sends each byte as one character in text
// frames (UTF-8 on the wire); 'base64' sends base64 text frames.
const SUBPROTOCOL_PREFERENCE = ['binary', 'plain', 'base64'];

class ProtocolError extends Error {
  constructor(message, closeCode) {
    super(message);
    this.closeCode = closeCode || 1002;
  }
}

/**
 * Look for a complete HTTP request head in buf.
 * @returns {null} when more bytes are needed, otherwise
 *   { method, path, version, headers, rest } (headers keyed lowercase; repeated
 *   headers joined with ", "), or { error, status } for a malformed head.
 */
function parseRequestHead(buf) {
  const end = buf.indexOf('\r\n\r\n');
  if (end === -1) {
    if (buf.length > MAX_HEADER_BYTES) return { error: 'request header too large', status: 431 };
    return null;
  }
  if (end > MAX_HEADER_BYTES) return { error: 'request header too large', status: 431 };

  const lines = buf.subarray(0, end).toString('latin1').split('\r\n');
  const m = /^([A-Z]+) (\S+) HTTP\/(1\.[01])$/.exec(lines[0]);
  if (!m) return { error: 'malformed request line', status: 400 };

  const headers = {};
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':');
    if (colon <= 0) return { error: 'malformed header line', status: 400 };
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    headers[name] = headers[name] === undefined ? value : `${headers[name]}, ${value}`;
  }

  return { method: m[1], path: m[2], version: m[3], headers, rest: buf.subarray(end + 4) };
}

function tokens(value) {
  return String(value || '').split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
}

/**
 * Check a parsed head is a WebSocket upgrade we can serve.
 * @returns {{ ok: true, key: string, subprotocol: string|null }} or
 *   {{ ok: false, status: number, error: string, extraHeaders?: object }}
 */
function validateUpgrade(req) {
  const h = req.headers;
  if (req.method !== 'GET') return { ok: false, status: 405, error: `method ${req.method}` };
  if (!tokens(h.upgrade).includes('websocket')) return { ok: false, status: 426, error: 'not a WebSocket upgrade' };
  if (!tokens(h.connection).includes('upgrade')) return { ok: false, status: 400, error: 'Connection header lacks upgrade' };
  if (h['sec-websocket-version'] !== '13') {
    return { ok: false, status: 426, error: `unsupported WebSocket version ${h['sec-websocket-version'] || '(none)'}`,
      extraHeaders: { 'Sec-WebSocket-Version': '13' } };
  }
  const key = h['sec-websocket-key'] || '';
  if (!/^[A-Za-z0-9+/]{22}==$/.test(key)) return { ok: false, status: 400, error: 'bad Sec-WebSocket-Key' };

  let subprotocol = null;
  if (h['sec-websocket-protocol'] !== undefined) {
    const offered = tokens(h['sec-websocket-protocol']);
    subprotocol = SUBPROTOCOL_PREFERENCE.find((p) => offered.includes(p)) || null;
    if (!subprotocol) {
      return { ok: false, status: 400, error: `no supported subprotocol (offered: ${offered.join(', ') || 'none'})` };
    }
  }
  return { ok: true, key, subprotocol };
}

function acceptKey(key) {
  return crypto.createHash('sha1').update(key + GUID).digest('base64');
}

function switchingProtocolsResponse(key, subprotocol) {
  const lines = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey(key)}`,
  ];
  if (subprotocol) lines.push(`Sec-WebSocket-Protocol: ${subprotocol}`);
  return lines.join('\r\n') + '\r\n\r\n';
}

const STATUS_TEXT = { 400: 'Bad Request', 403: 'Forbidden', 405: 'Method Not Allowed',
  426: 'Upgrade Required', 431: 'Request Header Fields Too Large' };

function errorResponse(status, extraHeaders = {}) {
  const text = STATUS_TEXT[status] || 'Error';
  const body = `${status} ${text}\n`;
  const lines = [`HTTP/1.1 ${status} ${text}`, 'Content-Type: text/plain', `Content-Length: ${body.length}`, 'Connection: close'];
  for (const [k, v] of Object.entries(extraHeaders)) lines.push(`${k}: ${v}`);
  return lines.join('\r\n') + '\r\n\r\n' + body;
}

/** Build one unmasked, unfragmented server frame. */
function encodeFrame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len <= 125) {
    head = Buffer.alloc(2);
    head[1] = len;
  } else if (len <= 0xFFFF) {
    head = Buffer.alloc(4);
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[1] = 127;
    head.writeUInt32BE(Math.floor(len / 0x100000000), 2);
    head.writeUInt32BE(len >>> 0, 6);
  }
  head[0] = 0x80 | opcode;
  return Buffer.concat([head, payload]);
}

function encodeClose(code, reason = '') {
  const r = Buffer.from(String(reason).slice(0, 100), 'utf8');
  const p = Buffer.alloc(2 + r.length);
  p.writeUInt16BE(code, 0);
  r.copy(p, 2);
  return encodeFrame(OP_CLOSE, p);
}

/**
 * Incremental decoder for client→server frames. push() returns the events
 * completed by that chunk:
 *   { type: 'message', binary: bool, payload: Buffer }  (whole message, fragments joined)
 *   { type: 'ping', payload } | { type: 'pong' } | { type: 'close', code, reason }
 * Throws ProtocolError on anything RFC 6455 forbids or that exceeds the cap.
 */
class FrameDecoder {
  constructor(maxMessageBytes) {
    this.maxMessageBytes = maxMessageBytes;
    this.buf = Buffer.alloc(0);
    this.fragments = null; // { binary, parts: [], size } while a fragmented message is open
    this.closed = false;
  }

  push(chunk) {
    if (this.closed) return [];
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    const events = [];

    for (;;) {
      if (this.buf.length < 2) break;
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0F;
      if (b0 & 0x70) throw new ProtocolError('reserved bits set (no extensions negotiated)');
      if (!(b1 & 0x80)) throw new ProtocolError('client frame not masked');

      let len = b1 & 0x7F;
      let offset = 2;
      if (len === 126) {
        if (this.buf.length < 4) break;
        len = this.buf.readUInt16BE(2);
        offset = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) break;
        if (this.buf.readUInt32BE(2) !== 0) throw new ProtocolError('frame too large', 1009);
        len = this.buf.readUInt32BE(6);
        offset = 10;
      }

      const isControl = (opcode & 0x8) !== 0;
      if (isControl && (!fin || len > 125)) throw new ProtocolError('invalid control frame');
      if (!isControl && len > this.maxMessageBytes) throw new ProtocolError('frame too large', 1009);

      if (this.buf.length < offset + 4 + len) break;
      const mask = this.buf.subarray(offset, offset + 4);
      const payload = Buffer.from(this.buf.subarray(offset + 4, offset + 4 + len));
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      this.buf = this.buf.subarray(offset + 4 + len);

      if (opcode === OP_CLOSE) {
        this.closed = true;
        let code = 1005;
        let reason = '';
        if (payload.length >= 2) {
          code = payload.readUInt16BE(0);
          reason = payload.subarray(2).toString('utf8');
        }
        events.push({ type: 'close', code, reason });
        break;
      } else if (opcode === OP_PING) {
        events.push({ type: 'ping', payload });
      } else if (opcode === OP_PONG) {
        events.push({ type: 'pong' });
      } else if (opcode === OP_TEXT || opcode === OP_BINARY) {
        if (this.fragments) throw new ProtocolError('new message before the previous one finished');
        if (fin) {
          events.push({ type: 'message', binary: opcode === OP_BINARY, payload });
        } else {
          this.fragments = { binary: opcode === OP_BINARY, parts: [payload], size: payload.length };
        }
      } else if (opcode === OP_CONTINUATION) {
        if (!this.fragments) throw new ProtocolError('continuation without a message');
        this.fragments.size += payload.length;
        if (this.fragments.size > this.maxMessageBytes) throw new ProtocolError('message too large', 1009);
        this.fragments.parts.push(payload);
        if (fin) {
          events.push({ type: 'message', binary: this.fragments.binary, payload: Buffer.concat(this.fragments.parts) });
          this.fragments = null;
        }
      } else {
        throw new ProtocolError(`unknown opcode ${opcode}`);
      }
    }
    return events;
  }
}

module.exports = {
  MAX_HEADER_BYTES,
  OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG,
  ProtocolError,
  parseRequestHead, validateUpgrade, acceptKey,
  switchingProtocolsResponse, errorResponse,
  encodeFrame, encodeClose,
  FrameDecoder,
};
