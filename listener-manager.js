/**
 * BBSFirewall - Runs the additional listeners from listeners.json
 *
 * Each enabled entry gets its own server on its own port, reusing the same
 * connection path as the main listeners: telnet, RLogin and SSH passthrough go
 * through server.js handleNewConnection() (proxy.js), SSH terminate through
 * ssh.js. So every IP check - whitelist, blocklist, rate limit, per-IP cap,
 * countries, triggers - is the SAME per caller IP across all ports; an abuser
 * cannot get round a cap by spreading over ports. Each listener can add its
 * own cap on top of the global MAX_CONNECTIONS.
 *
 * apply() reconciles the running servers with the list, without a restart:
 * an entry whose type and port are unchanged keeps its server and simply
 * picks up the new backend for the next caller; one whose type or port
 * changed is closed and reopened. Closing a server never cuts the callers
 * already connected through it.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

const net = require('net');
const logger = require('./logger');
const metrics = require('./metrics');
const { createSSHServer } = require('./ssh');

const log = logger.getLogger('telnet');

// A port just released by a server we closed in the same apply() can still be
// held for a moment; retry the bind briefly before calling it a conflict.
const BIND_RETRIES = 8;
const BIND_RETRY_MS = 250;

const PROXY_NAME = { telnet: 'telnet', rlogin: 'rlogin', 'ssh-passthrough': 'ssh-passthrough', 'ssh-terminate': 'ssh' };

class ListenerManager {
  constructor(firewall, config) {
    this.firewall = firewall;
    this.config = config;
    this.entries = new Map(); // id -> { def, server, state, error, active, sshConfig }
  }

  apply(list) {
    const wanted = new Map((list || []).filter((l) => l.enabled).map((l) => [l.id, l]));
    for (const [id, e] of this.entries) {
      const w = wanted.get(id);
      if (!w || w.type !== e.def.type || w.port !== e.def.port || e.state === 'error') this.stopEntry(id);
    }
    for (const [id, def] of wanted) {
      const e = this.entries.get(id);
      if (e) {
        e.def = def;
        if (e.sshConfig) this.fillSshConfig(e.sshConfig, def);
        continue;
      }
      this.startEntry(def);
    }
  }

  // Only the fields ssh.js reads per listener; everything else (caps, ciphers,
  // host key, triggers) comes from the main config through the prototype.
  fillSshConfig(c, def) {
    Object.assign(c, {
      sshMode: 'terminate',
      sshListenPort: def.port,
      backendHost: def.backendHost,
      backendPort: def.backendPort,
      proxyProtocolEnabled: def.proxyProtocol,
      encodingDetection: false,
    });
  }

  // Per-listener cap, checked before anything else. Counts the socket until
  // it closes, however it ends.
  admit(e, socket) {
    const max = e.def.maxConnections;
    if (max > 0 && e.active >= max) {
      logger.getLogger(PROXY_NAME[e.def.type]).blocked(
        `Connection from ${socket.remoteAddress} rejected: listener "${e.def.name}" is at its cap (${max})`);
      metrics.incRejected();
      return false;
    }
    e.active++;
    socket.once('close', () => { e.active--; });
    return true;
  }

  // A connection to a listener's backend that arrived some other way (an
  // fTelnet WebSocket naming its port). A listener that isn't running has
  // nothing to count against.
  admitExternal(id, socket) {
    const e = this.entries.get(id);
    return e ? this.admit(e, socket) : true;
  }

  startEntry(def) {
    const e = { def, server: null, state: 'starting', error: null, active: 0, sshConfig: null };
    this.entries.set(def.id, e);
    let server;
    if (def.type === 'ssh-terminate') {
      e.sshConfig = Object.create(this.config);
      this.fillSshConfig(e.sshConfig, def);
      server = createSSHServer(e.sshConfig, this.firewall, { admit: (socket) => this.admit(e, socket) });
      if (!server) {
        e.state = 'error';
        e.error = 'SSH host key could not be read (see SSH_HOST_KEY)';
        return;
      }
    } else {
      server = net.createServer((socket) => {
        if (!this.admit(e, socket)) {
          socket.on('error', () => {});
          socket.destroy();
          return;
        }
        const d = e.def; // read per connection: a Save updates it in place
        this.firewall.handleNewConnection(socket, d.backendHost, d.backendPort, {
          proxyName: PROXY_NAME[d.type],
          proxyProtocol: d.proxyProtocol,
          encodingDetection: false,
          // RLogin is plaintext like telnet, so the trigger scan applies.
          triggerScan: d.type === 'telnet' || d.type === 'rlogin',
          label: d.name,
        });
      });
    }
    e.server = server;
    let tries = 0;
    server.on('error', (err) => {
      if (err.code === 'EADDRINUSE' && tries < BIND_RETRIES && this.entries.get(def.id) === e) {
        tries++;
        setTimeout(() => { if (this.entries.get(def.id) === e) server.listen(def.port); }, BIND_RETRY_MS);
        return;
      }
      e.state = 'error';
      e.error = err.code === 'EADDRINUSE' ? `port ${def.port} is already in use` : err.message;
      log.error(`Listener "${def.name}" (${def.type} on port ${def.port}): ${e.error}`);
    });
    server.listen(def.port, () => {
      e.state = 'listening';
      e.error = null;
      log.info(`Listener "${def.name}" (${def.type}) on port ${def.port} -> ${e.def.backendHost}:${e.def.backendPort}`);
    });
  }

  stopEntry(id) {
    const e = this.entries.get(id);
    if (!e) return;
    this.entries.delete(id);
    if (e.server && e.server.listening) {
      e.server.close();
      log.info(`Listener "${e.def.name}" on port ${e.def.port} closed`);
    }
  }

  status() {
    return Array.from(this.entries.values()).map((e) => ({
      id: e.def.id,
      name: e.def.name,
      type: e.def.type,
      port: e.def.port,
      up: !!(e.server && e.server.listening),
      state: e.server && e.server.listening ? 'listening' : e.state,
      error: e.error,
      active: e.active,
    }));
  }

  // Shutdown: stop listening everywhere; callers resolve when all are closed.
  closeAll(done) {
    const servers = Array.from(this.entries.values()).map((e) => e.server).filter((s) => s && s.listening);
    this.entries.clear();
    if (!servers.length) { done(); return; }
    let left = servers.length;
    for (const s of servers) s.close(() => { if (--left === 0) done(); });
  }
}

module.exports = { ListenerManager };
