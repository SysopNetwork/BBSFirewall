/**
 * BBSFirewall - fTelnet WebSocket proxy (FTELNET_ENABLED)
 *
 * Lets the fTelnet HTML5 web terminal reach the BBS through the firewall. A
 * browser cannot open a raw TCP socket, so fTelnet connects over WebSocket
 * (ws:// or wss://) and a proxy turns that back into a telnet or RLogin TCP
 * connection. This speaks the same wire protocol as fTelnetProxy, so an
 * unmodified fTelnet embed works with it: point fTelnet's ProxyHostname /
 * ProxyPort / ProxyPortSecure at this listener.
 *
 * Differences from a stand-alone fTelnetProxy, on purpose:
 *   - Every caller goes through the same checks as telnet (whitelist,
 *     blocklist, rate limit, per-IP and global caps, country block, triggers),
 *     run when the TCP connection is accepted - before TLS or the HTTP
 *     handshake, so a blocked IP costs nothing.
 *   - It is never an open relay. fTelnet puts a host and port in the URL path
 *     (/host/port); the host is ignored and the connection always goes to
 *     BACKEND_HOST. The port only picks telnet (LISTEN_PORT or BACKEND_PORT)
 *     or RLogin (FTELNET_RLOGIN_PORT); any other port is refused.
 *   - The backend gets the caller's real IP via PROXY Protocol, same switch as
 *     the telnet proxy (PROXY_PROTOCOL_ENABLED).
 *   - ws:// and wss:// share one port: a TLS ClientHello (first byte 0x16) is
 *     answered with TLS, anything else is read as plain HTTP.
 *
 * Telnet option negotiation and the RLogin handshake are done by fTelnet in
 * the browser; this is a byte pipe once the WebSocket is open.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const logger = require('./logger');
const metrics = require('./metrics');
const ws = require('./websocket');
const backendGuard = require('./backend-guard');
const { getIPFilter } = require('./ipfilter');
const { getGeoIP } = require('./geoip');
const { getBackendPortForEncoding } = require('./encoding-detector');
const { buildHeader: buildProxyHeader } = require('./proxy-protocol');

const log = logger.getLogger('ftelnet');

// TLS + HTTP Upgrade must finish within this; after that the normal idle
// timeout (CONNECTION_TIMEOUT) applies.
const HANDSHAKE_MS = 15000;
// Largest WebSocket message accepted from a browser. Keystrokes are a few
// bytes; fTelnet's file uploads send blocks of a few KB.
const MAX_MESSAGE_BYTES = 256 * 1024;
// Client bytes held while the backend connection is still opening.
const MAX_PENDING_BYTES = 64 * 1024;
// How often the TLS certificate files are checked for a renewal.
const CERT_CHECK_MS = 60000;

function dropSocket(socket) {
  socket.on('error', () => {});
  socket.destroy();
}

function shouldBlockByCountry(config, ip) {
  const geoip = getGeoIP();
  if (!geoip || !geoip.isEnabled) return false;
  const info = geoip.getCountryInfo(ip);
  if (!info || !info.countryCode) return !!config.blockUnknownCountries;
  return config.blockedCountries.includes(info.countryCode.toUpperCase());
}

// Loads the wss:// certificate from the first candidate pair whose files
// exist (config.js ftelnetCertPairs: FTELNET_CERT_PATH, else certs/ftelnet/,
// else the web redirect's certificate). Re-checked at most once a minute, so a
// certificate issued, renewed (certbot rewrites the files) or switched to needs
// no restart. Returns null when there is none; then only ws:// works.
function createCertLoader(pairs) {
  let ctx = null;
  let stamp = '';
  let checkedAt = 0;
  let warned = false;

  const statPair = (p) => {
    try {
      const c = fs.statSync(path.resolve(p.cert));
      const k = fs.statSync(path.resolve(p.key));
      return `${p.cert}:${c.mtimeMs}:${c.size}:${k.mtimeMs}:${k.size}`;
    } catch (_) { return null; }
  };

  return function getSecureContext() {
    const now = Date.now();
    if (now - checkedAt < CERT_CHECK_MS && (ctx || checkedAt)) return ctx;
    checkedAt = now;
    let pick = null;
    let s = null;
    for (const p of pairs) { s = statPair(p); if (s) { pick = p; break; } }
    try {
      if (!pick) throw new Error(`none of ${pairs.map((p) => p.cert).join(', ')} exists`);
      if (s !== stamp) {
        ctx = tls.createSecureContext({
          cert: fs.readFileSync(path.resolve(pick.cert)),
          key: fs.readFileSync(path.resolve(pick.key)),
        });
        log.info(`fTelnet: TLS certificate ${stamp ? 're' : ''}loaded from ${pick.cert}`);
        stamp = s;
        warned = false;
      }
    } catch (err) {
      if (!warned) {
        log.warn(`fTelnet: no usable TLS certificate (${err.message}) - wss:// connections will be refused, ws:// still works`);
        warned = true;
      }
      if (!ctx) return null; // keep serving a previously loaded cert if the files vanish mid-renewal
    }
    return ctx;
  };
}

// Map fTelnet's URL path to a backend. Returns { kind, host, port, proxyProtocol }
// or { error } - never a client-chosen host.
function resolveTarget(config, reqPath) {
  const p = reqPath.split('?')[0];
  const telnet = () => ({
    kind: 'telnet',
    host: config.backendHost,
    port: config.encodingDetection ? getBackendPortForEncoding('cp437', config) : config.backendPort,
    proxyProtocol: config.proxyProtocolEnabled,
  });
  if (p === '/' || p === '') return telnet();

  const parts = p.split('/');
  if (parts.length !== 3 || !parts[1] || !/^\d{1,5}$/.test(parts[2])) {
    return { error: 'unrecognised path' };
  }
  const port = Number(parts[2]);
  if (port === config.listenPort || port === config.backendPort) return telnet();
  if (config.ftelnet.rloginPort && port === config.ftelnet.rloginPort) {
    return {
      kind: 'rlogin',
      host: config.backendHost,
      port: config.ftelnet.rloginPort,
      proxyProtocol: config.ftelnet.rloginProxyProtocol,
    };
  }
  // An enabled telnet or RLogin additional listener (listeners.json): by its
  // own port, or by its backend port when exactly one listener has it. The
  // path still never names a host - the listener's backend is used.
  const extra = (config.listeners || []).filter((l) => l.enabled && (l.type === 'telnet' || l.type === 'rlogin'));
  let hit = extra.find((l) => l.port === port);
  if (!hit) {
    const byBackend = extra.filter((l) => l.backendPort === port);
    if (byBackend.length === 1) hit = byBackend[0];
  }
  if (hit) {
    return { kind: hit.type, host: hit.backendHost, port: hit.backendPort, proxyProtocol: hit.proxyProtocol, listener: hit.name, listenerId: hit.id };
  }
  return { error: `port ${port} is not a telnet or RLogin port of this BBS` };
}

function originAllowed(config, origin) {
  const allowed = config.ftelnet.allowedOrigins;
  if (!allowed.length) return true;
  if (!origin) return false;
  return allowed.includes(origin.trim().toLowerCase().replace(/\/+$/, ''));
}

// Byte conversions for each subprotocol (see websocket.js).
function decodeClientMessage(subprotocol, msg) {
  if (subprotocol === 'base64') return Buffer.from(msg.payload.toString('latin1'), 'base64');
  if (subprotocol === 'plain' || (!msg.binary && subprotocol !== 'binary')) {
    // One character per byte, UTF-8 on the wire.
    return Buffer.from(msg.payload.toString('utf8'), 'latin1');
  }
  return msg.payload;
}

function encodeServerData(subprotocol, data) {
  if (subprotocol === 'base64') return ws.encodeFrame(ws.OP_TEXT, Buffer.from(data.toString('base64'), 'latin1'));
  if (subprotocol === 'plain') return ws.encodeFrame(ws.OP_TEXT, Buffer.from(data.toString('latin1'), 'utf8'));
  return ws.encodeFrame(ws.OP_BINARY, data);
}

let nextId = 0;
function connectionId() {
  nextId = (nextId + 1) % 1e6;
  return `${Date.now()}-ws${nextId}`;
}

// One caller, from accepted TCP socket to close. `raw` is the TCP socket
// (address info, slot accounting); `stream` is what carries HTTP/WebSocket
// bytes - `raw` itself for ws://, a TLSSocket on top of it for wss://.
function runSession(config, raw, stream, conn) {
  const { id, clientIp } = conn;
  let head = Buffer.alloc(0);
  let upgraded = false;
  let subprotocol = null;
  let decoder = null;
  let backend = null;
  let backendReady = false;
  let pending = [];
  let pendingBytes = 0;
  let heldForBackend = false; // paused because too much arrived before the backend was up
  let closing = false;   // a close is under way; ignore further input
  let finished = false;
  let triggerScanner = null;
  let triggerScan = config.triggerBlock.enabled && !conn.whitelisted;
  let bytesFromClient = 0;
  let bytesFromBackend = 0;

  const finish = (reason) => {
    if (finished) return;
    finished = true;
    closing = true;
    clearTimeout(conn.handshakeTimer);
    if (upgraded) {
      log.connection(`[${id}] Connection closed (reason: ${reason}). Bytes: client→backend=${bytesFromClient}, backend→client=${bytesFromBackend}`);
    }
    if (backend && !backend.destroyed) backend.destroy();
    if (!stream.destroyed) stream.destroy();
    if (!raw.destroyed) raw.destroy();
  };

  // Polite close: send a close frame, then hang up shortly after whether or
  // not the browser answers.
  const closeWebSocket = (code, reason) => {
    if (closing) return;
    closing = true;
    if (upgraded && stream.writable) {
      stream.write(ws.encodeClose(code));
      stream.end();
      setTimeout(() => finish(reason), 2000).unref();
    } else {
      finish(reason);
    }
  };

  const refuseHttp = (status, why, extraHeaders) => {
    log.blocked(`[${id}] WebSocket handshake refused for ${clientIp}: ${why}`);
    closing = true;
    clearTimeout(conn.handshakeTimer);
    stream.removeListener('data', onHandshakeData);
    if (stream.writable) stream.end(ws.errorResponse(status, extraHeaders));
    setTimeout(() => finish('handshake-refused'), 1000).unref();
  };

  // Caller bytes: trigger scan first (nothing is forwarded on a hit), then on
  // to the backend, or queued while it is still connecting.
  const sendToBackend = (data) => {
    if (!data.length || closing) return;
    if (triggerScan) {
      const ipFilter = getIPFilter();
      if (!triggerScanner && ipFilter) triggerScanner = ipFilter.createTriggerScanner(config.triggerBlock.scanBytes);
      const hit = triggerScanner && triggerScanner.feed(data);
      if (hit) {
        log.blocked(`[${id}] Auto-block ${clientIp}: matched trigger ${JSON.stringify(hit)}`);
        ipFilter.autoBlockIP(clientIp, hit);
        metrics.incTriggerBlock();
        finish('trigger-block');
        return;
      }
      if (!triggerScanner || triggerScanner.full) { triggerScan = false; triggerScanner = null; }
    }
    forward(data);
  };

  const forward = (data) => {
    if (!backendReady) {
      pending.push(data);
      pendingBytes += data.length;
      if (pendingBytes > MAX_PENDING_BYTES && !heldForBackend) { heldForBackend = true; stream.pause(); }
      return;
    }
    bytesFromClient += data.length;
    metrics.incBytes('fromClient', data.length);
    conn.noteActivity();
    if (!backend.write(data)) {
      stream.pause();
      backend.once('drain', () => stream.resume());
    }
  };

  const openBackend = (target) => {
    if (config.backendConnectTimeout > 0) {
      conn.connectTimer = setTimeout(() => {
        log.blocked(`[${id}] Backend connect timed out after ${config.backendConnectTimeout}ms (${target.host}:${target.port})`);
        closeWebSocket(1011, 'backend-connect-timeout');
      }, config.backendConnectTimeout);
    }
    backend = backendGuard.createConnection(config, target.host, target.port, () => {
      clearTimeout(conn.connectTimer);
      backend.setNoDelay(true);
      backend.setKeepAlive(true);
      log.connection(`[${id}] Connected to ${target.kind} backend ${backend.remoteAddress}:${backend.remotePort}`);
      if (target.proxyProtocol) {
        // src = caller, dst = the address on this box the caller reached.
        const header = buildProxyHeader(raw.remoteAddress, raw.localAddress, raw.remotePort, raw.localPort);
        backend.write(header);
        log.info(`[${id}] PROXY Protocol header sent: ${header.trim()}`);
      }
      backendReady = true;
      const queued = pending;
      pending = [];
      pendingBytes = 0;
      for (const d of queued) forward(d);
      if (heldForBackend) { heldForBackend = false; stream.resume(); }
    });
    backend.on('data', (data) => {
      bytesFromBackend += data.length;
      metrics.incBytes('fromBackend', data.length);
      conn.noteActivity();
      if (!stream.writable) return;
      if (!stream.write(encodeServerData(subprotocol, data))) {
        backend.pause();
        stream.once('drain', () => backend.resume());
      }
    });
    backend.on('error', (err) => {
      if (err.code === 'EBACKENDBLOCKED') log.blocked(`[${id}] ${err.message}`);
      else log.error(`[${id}] Backend socket error: ${err.message}`);
      metrics.incBackendError();
    });
    backend.on('close', () => closeWebSocket(backendReady ? 1000 : 1011, 'backend-close'));
  };

  const onWebSocketData = (chunk) => {
    let events;
    try {
      events = decoder.push(chunk);
    } catch (err) {
      log.info(`[${id}] WebSocket protocol error from ${clientIp}: ${err.message}`);
      closeWebSocket(err.closeCode || 1002, 'protocol-error');
      return;
    }
    for (const ev of events) {
      if (closing) return;
      if (ev.type === 'message') sendToBackend(decodeClientMessage(subprotocol, ev));
      else if (ev.type === 'ping') stream.write(ws.encodeFrame(ws.OP_PONG, ev.payload));
      else if (ev.type === 'close') closeWebSocket(1000, 'client-close');
    }
  };

  const onHandshakeData = (chunk) => {
    head = Buffer.concat([head, chunk]);
    // Old Flash clients probe for a socket policy file; fTelnet is HTML5 only.
    if (head.length >= 4 && head.subarray(0, 4).toString('latin1') === '<pol') {
      log.blocked(`[${id}] Flash policy request from ${clientIp} dropped`);
      finish('flash-policy');
      return;
    }
    const req = ws.parseRequestHead(head);
    if (!req) return;
    if (req.error) return refuseHttp(req.status, req.error);

    const check = ws.validateUpgrade(req);
    if (!check.ok) return refuseHttp(check.status, check.error, check.extraHeaders);
    if (!originAllowed(config, req.headers.origin)) {
      return refuseHttp(403, `origin ${JSON.stringify(req.headers.origin || '(none)')} is not in FTELNET_ALLOWED_ORIGINS`);
    }
    const target = resolveTarget(config, req.path);
    if (target.error) return refuseHttp(403, `path ${JSON.stringify(req.path.slice(0, 200))} refused: ${target.error}`);
    // Reaching a listener's backend through fTelnet counts against that
    // listener's own cap, the same as a caller on its port.
    if (target.listenerId && !conn.admitListener(target.listenerId)) {
      return refuseHttp(503, `listener ${JSON.stringify(target.listener)} is at its cap`);
    }

    clearTimeout(conn.handshakeTimer);
    upgraded = true;
    subprotocol = check.subprotocol;
    decoder = new ws.FrameDecoder(MAX_MESSAGE_BYTES);
    stream.write(ws.switchingProtocolsResponse(check.key, subprotocol));
    log.connection(`[${id}] WebSocket open from ${conn.clientAddress} (${conn.secure ? 'wss' : 'ws'}, ` +
      `subprotocol ${subprotocol || 'none'}, path ${JSON.stringify(req.path.slice(0, 200))}` +
      `${req.headers.origin ? `, origin ${JSON.stringify(req.headers.origin.slice(0, 200))}` : ''}) → ${target.kind}` +
      (target.listener ? ` via listener ${JSON.stringify(target.listener)}` : ''));

    stream.removeListener('data', onHandshakeData);
    stream.on('data', onWebSocketData);
    // Hold browser data until the backend is up (the PROXY header must go first).
    openBackend(target);
    if (req.rest.length) onWebSocketData(req.rest);
  };

  stream.on('data', onHandshakeData);
  stream.on('error', (err) => {
    log.debug(`[${id}] Client socket error: ${err.message}`);
    finish('client-error');
  });
  stream.on('close', () => finish('client-close'));
  raw.on('close', () => finish('client-close'));
}

function createFtelnetServer(config, tracker) {
  const getSecureContext = createCertLoader(config.ftelnet.certPairs);
  getSecureContext(); // load (or warn) at startup, not on the first caller

  return net.createServer((raw) => {
    const clientIp = raw.remoteAddress;
    const id = connectionId();
    if (!clientIp) {
      log.blocked(`[${id}] Connection rejected: unable to determine client IP`);
      dropSocket(raw);
      return;
    }
    const clientAddress = `${clientIp}:${raw.remotePort || 'unknown'}`;
    log.connection(`[${id}] New connection from ${clientAddress}`);

    if (tracker && tracker.activeConnections >= config.maxConnections) {
      log.blocked(`[${id}] Connection rejected: max connections (${config.maxConnections}) reached`);
      metrics.incRejected();
      dropSocket(raw);
      return;
    }

    const ipFilter = getIPFilter();
    let whitelisted = false;
    let ipTracked = false;
    if (ipFilter) {
      const verdict = ipFilter.shouldAllowConnection(clientIp);
      if (!verdict.allowed) {
        log.blocked(`[${id}] Connection blocked by IP filter: ${verdict.reason}`);
        dropSocket(raw);
        return;
      }
      whitelisted = verdict.whitelisted || false;
      if (!whitelisted && ipFilter.isConnectionLimitExceeded(clientIp)) {
        log.blocked(`[${id}] Connection rejected: per-IP limit reached for ${clientIp}`);
        dropSocket(raw);
        return;
      }
    }
    if (!whitelisted && shouldBlockByCountry(config, clientIp)) {
      log.blocked(`[${id}] Connection blocked by country filter`);
      dropSocket(raw);
      return;
    }
    if (ipFilter) {
      ipFilter.trackConnectionOpen(clientIp);
      ipTracked = true;
    }

    if (tracker) tracker.activeConnections++;
    metrics.incActive('ftelnet');

    const conn = {
      id, clientIp, clientAddress, whitelisted, secure: false,
      handshakeTimer: null, connectTimer: null, idleTimer: null,
      noteActivity: () => { if (conn.idleTimer) conn.idleTimer.refresh(); },
      admitListener: (listenerId) => !(tracker && tracker.listeners) || tracker.listeners.admitExternal(listenerId, raw),
    };
    conn.handshakeTimer = setTimeout(() => {
      log.info(`[${id}] Handshake timeout for ${clientIp}`);
      raw.destroy();
    }, HANDSHAKE_MS);
    // Session data only - not WebSocket pings - counts as activity, same as
    // the SSH idle timer.
    if (config.connectionTimeout > 0) {
      conn.idleTimer = setTimeout(() => {
        log.info(`[${id}] Connection timeout for ${clientIp}`);
        raw.destroy();
      }, config.connectionTimeout);
    }

    raw.once('close', () => {
      clearTimeout(conn.handshakeTimer);
      clearTimeout(conn.connectTimer);
      clearTimeout(conn.idleTimer);
      if (tracker) tracker.activeConnections--;
      metrics.decActive('ftelnet');
      if (ipTracked) {
        const ipf = getIPFilter();
        if (ipf) ipf.trackConnectionClose(clientIp);
      }
    });
    raw.on('error', (err) => log.debug(`[${id}] Client socket error: ${err.message}`));
    raw.setNoDelay(true);
    raw.setKeepAlive(true);

    // First byte decides ws:// or wss://.
    raw.once('data', (chunk) => {
      raw.pause();
      raw.unshift(chunk);
      if (chunk[0] !== 0x16) {
        runSession(config, raw, raw, conn);
        raw.resume();
        return;
      }
      const secureContext = getSecureContext();
      if (!secureContext) {
        log.blocked(`[${id}] wss:// connection from ${clientIp} dropped: no TLS certificate configured`);
        raw.destroy();
        return;
      }
      conn.secure = true;
      const tlsSocket = new tls.TLSSocket(raw, { isServer: true, secureContext });
      tlsSocket.on('error', (err) => {
        log.info(`[${id}] TLS error from ${clientIp}: ${err.message}`);
        raw.destroy();
      });
      tlsSocket.once('secure', () => runSession(config, raw, tlsSocket, conn));
    });
  });
}

function startFtelnetServer(config, tracker) {
  if (!config.ftelnet.enabled) return null;
  const server = createFtelnetServer(config, tracker);
  server.on('error', (err) => {
    log.error(`fTelnet proxy error: ${err.message}`);
    if (err.code === 'EADDRINUSE') {
      log.error(`fTelnet port ${config.ftelnet.listenPort} is already in use`);
      process.exit(1);
    }
  });
  server.listen(config.ftelnet.listenPort, () => {
    log.info(`fTelnet WebSocket proxy listening on port ${config.ftelnet.listenPort} (ws:// and wss://)`);
  });
  return server;
}

module.exports = { createFtelnetServer, startFtelnetServer, resolveTarget, createCertLoader };
