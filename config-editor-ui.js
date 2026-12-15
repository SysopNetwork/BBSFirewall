/**
 * BBSFirewall - Config editor HTML views
 *
 * Two server-rendered pages: a login screen and the editor application shell.
 * All CSS and client JavaScript is inlined so there is no build step and no
 * static asset routes to secure. The app shell pulls its data from
 * /api/config after load and posts changes back to /api/save; the Performance
 * tab polls /api/stats; the Tools tab pulls /api/health and /api/update/check
 * (both fetched separately, without blocking the rest of the page — see
 * loadHealth()/loadUpdateInfo()) and drives /api/geoip, /api/sshkey,
 * /api/cert, and /api/update/apply|rollback.
 *
 * https://github.com/SysopNetwork/BBSFirewall
 */

function htmlEscape(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Server-rendered counterpart to the client-side ICONS map (see the inline
// <script>) for the Tools tab's three static cards, which aren't built from
// ENV_SCHEMA so there's no `sec.icon` to key off. Same path data, duplicated
// on purpose — one lives in Node's module scope, the other only exists once
// emitted into the browser script, so they can't share a single definition.
function toolsIcon(name) {
  const paths = {
    globe: '<circle cx="10" cy="10" r="7"/><path d="M3 10h14M10 3c2.5 2 2.5 12 0 14M10 3c-2.5 2-2.5 12 0 14"/>',
    key: '<circle cx="6" cy="14" r="3"/><path d="M8.2 11.8L16 4M13 7l2 2M15.5 4.5l2 2"/>',
    lock: '<rect x="4.5" y="9" width="11" height="8" rx="1.5"/><path d="M6.5 9V6.5a3.5 3.5 0 017 0V9"/>',
    refresh: '<path d="M4 10a6 6 0 0110-4.2M16 10a6 6 0 01-10 4.2"/><path d="M14 3v3h-3M6 17v-3h3"/>',
    power: '<path d="M10 4v6"/><path d="M6 6.2a6.3 6.3 0 1 0 8 0"/>',
    shield: '<path d="M10 2.5l6 2.2v4.8c0 4-2.5 7-6 8-3.5-1-6-4-6-8V4.7z"/>',
  };
  return '<svg class="icon" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" ' +
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (paths[name] || '') + '</svg>';
}

// Theme: CSS custom properties on :root hold the dark palette (this app's
// original, unchanged look — every value below is the exact hex that used to
// be hardcoded inline); :root[data-theme="light"] redefines the same tokens
// for the light theme added alongside it. Nothing else in BASE_CSS below
// references a raw hex color any more - everything goes through var(--...)
// so the two themes can never drift out of sync with each other.
const THEME_CSS = `
  :root {
    --bg: #0f1720; --bg-card: #16212e; --bg-input: #0f1a25; --bg-sub: #101b26;
    --bg-hover: #1c2b3c; --bg-control: #22344a; --bg-console: #0a1017;
    --bg-bar: #0d1620ee; --overlay: #05080ccc; --shadow: rgba(0,0,0,.45);
    --border: #26374a; --border-2: #263a4e; --border-3: #2c3f54; --border-sub: #203044;
    --border-dashed: #26374a;
    --text: #d7e0ea; --text-heading: #f2f6fb; --text-label: #eef3f9;
    --text-input: #e6edf5; --text-muted: #7f93a8; --text-dim: #93a7bc;
    --text-body-dim: #b9c9da; --text-sub-heading: #cfe0f2; --text-console: #cdd9e5;
    --link: #6fb3ff; --accent: #2f6df0; --accent-text: #fff; --heart: #e0546b;
    --meter-track: #21303f; --meter-warn: #d99a2b; --meter-crit: #d9534f;
    --danger-bg: #3a1620; --danger-border: #7a2233; --danger-text: #ffd7de;
    --danger-btn-bg: #7a2233; --danger-btn-border: #92304a; --danger-btn-text: #ffe9ee;
    --danger-pill-text: #ffb3c0;
    --ok-bg: #14301f; --ok-border: #2e6b45; --ok-text: #d6f5e2; --ok-pill-text: #7fe0a4;
    --warn-bg: #322612; --warn-border: #7a5a1f; --warn-text: #ffe9c2; --warn-pill-text: #ffdf9e;
    --qr-bg: #fff;
    --focus-ring: #3b82f6;
  }
  :root[data-theme="light"] {
    --bg: #f4f6f9; --bg-card: #ffffff; --bg-input: #f0f2f6; --bg-sub: #eef1f5;
    --bg-hover: #e7ecf2; --bg-control: #e9edf3; --bg-console: #eef1f5;
    --bg-bar: #ffffffee; --overlay: #0b101699; --shadow: rgba(20,30,45,.14);
    --border: #d7dee6; --border-2: #d3dbe4; --border-3: #c7d0db; --border-sub: #dde3ea;
    --border-dashed: #d7dee6;
    --text: #26313d; --text-heading: #10151c; --text-label: #10151c;
    --text-input: #1a222c; --text-muted: #5c6b7a; --text-dim: #46566a;
    --text-body-dim: #435160; --text-sub-heading: #24405c; --text-console: #2a3542;
    --link: #205fc7; --accent: #2f6df0; --accent-text: #fff; --heart: #c23955;
    --meter-track: #dfe5ec; --meter-warn: #b9791c; --meter-crit: #c74440;
    --danger-bg: #fdecee; --danger-border: #e2a6b1; --danger-text: #8a1c2c;
    --danger-btn-bg: #c0293f; --danger-btn-border: #a3223590; --danger-btn-text: #fff;
    --danger-pill-text: #a3213a;
    --ok-bg: #e9f7ee; --ok-border: #9dd2b1; --ok-text: #1c5c34; --ok-pill-text: #1f7a43;
    --warn-bg: #fdf3e0; --warn-border: #e7c583; --warn-text: #7a5510; --warn-pill-text: #8a6110;
    --qr-bg: #fff;
    --focus-ring: #2f6df0;
  }
`;

const BASE_CSS = `
  * { box-sizing: border-box; scrollbar-width: thin; scrollbar-color: var(--border-3) var(--bg-card); }
  *::-webkit-scrollbar { width: 10px; height: 10px; }
  *::-webkit-scrollbar-track { background: var(--bg-card); }
  *::-webkit-scrollbar-thumb { background: var(--border-3); border-radius: 6px; border: 2px solid var(--bg-card); background-clip: padding-box; }
  *::-webkit-scrollbar-thumb:hover { background: var(--text-muted); background-clip: padding-box; }
  body { margin: 0; background: var(--bg); color: var(--text);
    font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
  a { color: var(--link); }
  h1, h2, h3 { color: var(--text-heading); font-weight: 600; }
  h4 { color: var(--text-heading); font-weight: 700; font-size: 16px; }
  .wrap { max-width: 960px; margin: 0 auto; padding: 24px 20px 96px; }
  .card { background: var(--bg-card); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 16px; }
  .brand { display: flex; align-items: center; gap: 10px; margin-bottom: 18px; }
  .brand .logo { height: 30px; width: auto; display: block; }
  .brand .logo-light { display: none; }
  :root[data-theme="light"] .brand .logo-dark { display: none; }
  :root[data-theme="light"] .brand .logo-light { display: block; }
  .brand .tag { font-size: 12px; color: var(--text-muted); }
  .brand-home { display: inline-flex; align-items: center; gap: 10px; cursor: pointer; border-radius: 6px; }
  .brand-home:hover .logo { opacity: 0.85; }
  .brand-home:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 3px; }
  .footer-credit { text-align: center; color: var(--text-muted); font-size: 12px; line-height: 1.7; margin: 32px 0 0; }
  .footer-credit .heart { color: var(--heart); }
  .user-menu { position: relative; }
  .theme-toggle { background: none; border: 1px solid var(--border); color: var(--text-label);
    display: inline-flex; align-items: center; justify-content: center; width: 34px; height: 34px;
    border-radius: 7px; cursor: pointer; padding: 0; }
  .theme-toggle:hover { background: var(--bg-hover); }
  .theme-toggle svg { width: 17px; height: 17px; }
  .user-menu-trigger { background: none; border: 1px solid transparent; color: var(--text-label); font: inherit;
    font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 5px;
    padding: 6px 10px; border-radius: 7px; }
  .user-menu-trigger:hover, .user-menu-trigger[aria-expanded="true"] { background: var(--bg-hover); border-color: var(--border); }
  .user-menu-trigger .caret { font-size: 11px; color: var(--text-muted); }
  .user-menu-panel { position: absolute; right: 0; top: calc(100% + 6px); min-width: 190px;
    background: var(--bg-card); border: 1px solid var(--border); border-radius: 9px; padding: 6px;
    box-shadow: 0 12px 28px var(--shadow); z-index: 40; }
  .user-menu-panel button { display: block; width: 100%; text-align: left; background: none;
    border: none; color: var(--text); font-weight: 400; padding: 9px 10px; border-radius: 6px;
    cursor: pointer; }
  .user-menu-panel button:hover { background: var(--bg-control); }
  .icon { width: 16px; height: 16px; vertical-align: -3px; margin-right: 7px; color: var(--link); flex: none; }
  .qr-wrap { display: flex; justify-content: center; padding: 10px; background: var(--qr-bg); border-radius: 8px;
    max-width: 220px; margin: 10px auto; }
  .backup-codes { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 13px;
    background: var(--bg-input); border: 1px solid var(--border-2); border-radius: 7px; padding: 12px 14px;
    display: grid; grid-template-columns: 1fr 1fr; gap: 6px 16px; }
  label { display: block; font-weight: 600; margin-bottom: 4px; color: var(--text-label); }
  input[type=text], input[type=password], input[type=number], input[type=date], textarea, select {
    width: 100%; padding: 8px 10px; background: var(--bg-input); color: var(--text-input);
    border: 1px solid var(--border-3); border-radius: 6px; font: inherit; }
  /* Native date picker icon + popup follow the active theme. */
  input[type=date] { color-scheme: dark; }
  :root[data-theme="light"] input[type=date] { color-scheme: light; }
  input:disabled, textarea:disabled, select:disabled { opacity: 0.45; }
  textarea { min-height: 220px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; resize: vertical; }
  button { font: inherit; font-weight: 600; padding: 9px 16px; border-radius: 7px;
    border: 1px solid var(--border-3); background: var(--bg-control); color: var(--text-label); cursor: pointer; }
  button.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-text); }
  button.danger  { background: var(--danger-btn-bg); border-color: var(--danger-btn-border); color: var(--danger-btn-text); }
  button.small { padding: 5px 10px; font-size: 12px; }
  button:disabled { opacity: 0.5; cursor: not-allowed; }
  .muted { color: var(--text-muted); }
  .field { margin-bottom: 14px; }
  .field .help { font-weight: 400; color: var(--text-dim); font-size: 12px; margin-top: 3px; }
  .field.optional-off input, .field.optional-off select { opacity: 0.45; }
  .toggle-row { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
  .toggle-row input[type=checkbox] { width: auto; }
  details.more { margin-top: 4px; }
  details.more > summary { cursor: pointer; color: var(--link); font-size: 12px; list-style: none; }
  details.more > summary::-webkit-details-marker { display: none; }
  details.more > summary::before { content: "\\25b8 "; }
  details.more[open] > summary::before { content: "\\25be "; }
  details.more .body { white-space: pre-wrap; font-size: 12.5px; color: var(--text-body-dim);
    background: var(--bg-input); border: 1px solid var(--border-2); border-radius: 6px; padding: 10px 12px; margin-top: 6px; }
  .sec-help { color: var(--text-dim); font-size: 12.5px; margin: 0 0 12px; }
  details.sec { border: 1px solid var(--border); border-radius: 9px; margin: 0 0 12px; padding: 0 18px; }
  details.sec > summary { cursor: pointer; list-style: none; padding: 13px 0; font-weight: 700;
    color: var(--text-heading); font-size: 15px; }
  details.sec > summary::-webkit-details-marker { display: none; }
  details.sec > summary::before { content: "\\25b8 "; color: var(--link); font-size: 12px; }
  details.sec[open] > summary::before { content: "\\25be "; }
  details.sec > summary .sec-count { font-weight: 400; color: var(--text-muted); font-size: 12px; margin-left: 8px; }
  details.sec .sec-body { padding: 2px 0 16px; }
  details.sec-sub { border: 1px solid var(--border-sub); border-radius: 8px; margin: 8px 0 0; padding: 0 14px; background: var(--bg-sub); }
  details.sec-sub > summary { cursor: pointer; list-style: none; padding: 10px 0; font-weight: 600;
    color: var(--text-sub-heading); font-size: 13px; display: flex; align-items: center; }
  details.sec-sub > summary::-webkit-details-marker { display: none; }
  details.sec-sub > summary::before { content: "\\25b8 "; color: var(--link); font-size: 11px; }
  details.sec-sub[open] > summary::before { content: "\\25be "; }
  details.sec-sub > summary .sec-count { font-weight: 400; color: var(--text-muted); font-size: 12px; margin-left: 8px; }
  details.sec-sub .sec-body { padding: 0 0 12px; }
  .log-older-label { font-size: 11px; text-transform: uppercase; letter-spacing: .05em;
    color: var(--text-muted); margin: 16px 0 8px; padding-top: 12px; border-top: 1px dashed var(--border-dashed); }
  .tabs { display: flex; gap: 6px; margin-bottom: 16px; flex-wrap: wrap; }
  .tabs button { background: var(--bg-card); }
  .tabs button.active { background: var(--accent); border-color: var(--accent); color: var(--accent-text); }
  .bar { position: fixed; left: 0; right: 0; bottom: 0; background: var(--bg-bar);
    border-top: 1px solid var(--border); padding: 12px 20px; backdrop-filter: blur(4px); }
  .bar .inner { max-width: 960px; margin: 0 auto; display: flex; gap: 10px; align-items: center; }
  .bar .spacer, .spacer { flex: 1; }
  .notice { padding: 10px 12px; border-radius: 7px; margin-bottom: 14px; font-size: 13px; white-space: pre-wrap; }
  .notice.err { background: var(--danger-bg); border: 1px solid var(--danger-border); color: var(--danger-text); }
  .notice.ok  { background: var(--ok-bg); border: 1px solid var(--ok-border); color: var(--ok-text); }
  .notice.warn { background: var(--warn-bg); border: 1px solid var(--warn-border); color: var(--warn-text); }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .pw-wrap { position: relative; }
  .pw-wrap button { position: absolute; right: 4px; top: 4px; padding: 4px 8px; font-size: 12px; }
  .hidden { display: none !important; }
  .statline { font-size: 12px; color: var(--text-muted); margin-top: 10px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 12px; }
  .stat { background: var(--bg-input); border: 1px solid var(--border); border-radius: 9px; padding: 14px; }
  .stat .k { font-size: 12px; color: var(--text-muted); text-transform: uppercase; letter-spacing: .04em; }
  .stat .v { font-size: 22px; font-weight: 700; color: var(--text-heading); margin-top: 4px; }
  .stat .sub { font-size: 12px; color: var(--text-dim); margin-top: 2px; }
  .meter { height: 6px; background: var(--meter-track); border-radius: 4px; margin-top: 8px; overflow: hidden; }
  .meter > i { display: block; height: 100%; background: var(--accent); }
  .meter.warn > i { background: var(--meter-warn); }
  .meter.crit > i { background: var(--meter-crit); }
  .console { background: var(--bg-console); border: 1px solid var(--border); border-radius: 7px; padding: 10px 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;
    color: var(--text-console); white-space: pre-wrap; max-height: 320px; overflow: auto; margin-top: 10px; }
  .kv { font-size: 13px; }
  .kv div { display: flex; gap: 8px; padding: 2px 0; }
  .kv div b { color: var(--text-dim); font-weight: 600; min-width: 130px; }
  .pill { display: inline-block; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px; }
  .pill.good { background: var(--ok-bg); color: var(--ok-pill-text); border: 1px solid var(--ok-border); }
  .pill.bad  { background: var(--danger-bg); color: var(--danger-pill-text); border: 1px solid var(--danger-border); }
  .pill.warn { background: var(--warn-bg); color: var(--warn-pill-text); border: 1px solid var(--warn-border); }
  .modal-bg { position: fixed; inset: 0; background: var(--overlay); display: flex; justify-content: center;
    z-index: 50; overflow-y: auto; padding: 40px 20px; }
  .modal { background: var(--bg-card); border: 1px solid var(--border-3); border-radius: 12px; padding: 22px;
    max-width: 440px; width: calc(100% - 40px); height: fit-content; max-height: calc(100vh - 80px); overflow-y: auto; }
  .logtable-wrap { overflow-x: auto; }
  .logtable.logfiles { table-layout: fixed; min-width: 620px; }
  .logtable.logfiles col.c-file { width: auto; }
  .logtable.logfiles col.c-size { width: 90px; }
  .logtable.logfiles col.c-mod { width: 200px; }
  .logtable.logfiles col.c-act { width: 220px; }
  .logtable.logfiles td { overflow: hidden; text-overflow: ellipsis; }
  .logtable.logfiles td.c-act { text-align: right; }
  .logsearch-form { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)) auto auto;
    gap: 10px 12px; align-items: end; }
  .logsearch-form .field { margin: 0; min-width: 0; }
  .logsearch-form .grow { grid-column: 1 / -1; }
  .logsearch-form input, .logsearch-form select { width: 100%; height: 38px; }
  .logsearch-form button { height: 38px; }
  @media (max-width: 720px) {
    .logsearch-form { grid-template-columns: 1fr 1fr; }
  }
  .logsearch-results { max-height: 520px; overflow: auto; white-space: pre-wrap; word-break: break-all; }
  .logsearch-hit { padding: 2px 0; border-bottom: 1px solid var(--border); }
  .logsearch-hit:last-child { border-bottom: 0; }
  .logsearch-src { color: var(--text-dim); cursor: pointer; text-decoration: underline dotted; margin-right: 8px; }
  .logsearch-src:hover { color: var(--text); }
  mark.loghl { background: var(--warn-bg); color: var(--warn-text); border-radius: 2px; padding: 0 1px; }
  .logview-filter { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 8px 0; }
  .logview-filter input[type=text] { flex: 1 1 240px; }
  .lv-chips { display: flex; flex-wrap: wrap; gap: 4px; }
  .lv-chip { display: inline-flex; align-items: center; gap: 4px; font-size: 12px; padding: 2px 8px;
    border: 1px solid var(--border); border-radius: 12px; cursor: pointer; user-select: none; }
  .lv-chip input { margin: 0; }
  .lv-follow { display: inline-flex; align-items: center; gap: 4px; font-size: 12px; }
  .console.logview { max-height: 560px; white-space: normal; padding: 6px 0; }
  .lv-row { display: flex; gap: 10px; padding: 0 12px; }
  .lv-row:hover { background: var(--bg-hover, rgba(127,127,127,.08)); }
  .lv-n { flex: 0 0 auto; min-width: 5ch; text-align: right; color: var(--text-dim); user-select: none; }
  .lv-t { flex: 1 1 auto; white-space: pre-wrap; word-break: break-all; }
  .lv-BLOCKED .lv-t, .lv-ERROR .lv-t { color: var(--danger-text); }
  .lv-WARN .lv-t { color: var(--warn-text); }
  .lv-CONNECTION .lv-t { color: var(--ok-text); }
  .lv-DEBUG .lv-t { color: var(--text-dim); }
  .lv-target { background: var(--warn-bg); outline: 1px solid var(--warn-border); }
  .lv-more { display: flex; justify-content: center; padding: 4px 0; }
  .logtable { width: 100%; border-collapse: collapse; font-size: 13px; }
  .logtable th, .logtable td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  .logtable th { color: var(--text-dim); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
`;

// App shell: left menu + content pane (appPage only). Sizes are in rem so the
// layout scales with browser zoom and OS display scaling instead of staying a
// fixed pixel width; nothing in the menu is smaller than 0.8rem.
const SHELL_CSS = `
  :root { --nav-w: 16rem; --bg-nav: #0c131b; --accent-soft: #2f6df022; }
  :root[data-theme="light"] { --bg-nav: #e9eef4; --accent-soft: #2f6df01a; }
  html, body { height: 100%; }
  .shell { display: grid; grid-template-columns: var(--nav-w) minmax(0, 1fr); min-height: 100%; }
  .side { background: var(--bg-nav); border-right: 1px solid var(--border); position: sticky; top: 0;
    height: 100vh; overflow-y: auto; padding: 0 0 2rem; }
  /* The logo stays put while the menu scrolls underneath it. */
  .side .brand { flex-wrap: wrap; gap: 0.4rem 0.6rem; padding: 1rem 1.1rem 0.9rem; margin: 0 0 0.5rem;
    border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 2; background: var(--bg-nav); }
  .side .brand .logo { height: 1.9rem; }
  .nav-group { padding: 0.2rem 0.6rem; }
  .nav-group-head { display: flex; width: 100%; align-items: center; gap: 0.4rem; background: none; border: 0;
    border-radius: 6px; padding: 0.5rem 0.55rem 0.3rem; color: var(--text-muted); font-size: 0.8rem;
    font-weight: 700; letter-spacing: .07em; text-transform: uppercase; cursor: pointer; text-align: left; }
  .nav-group-head:hover { color: var(--text-heading); }
  .nav-group-head .chev { display: inline-block; width: 0.8em; transition: transform .15s; }
  .nav-group-head[aria-expanded="true"] .chev { transform: rotate(90deg); }
  .nav-group-items[hidden] { display: none; }
  .nav-link { display: block; padding: 0.42rem 0.7rem 0.42rem 1.55rem; border-radius: 6px; color: var(--text);
    text-decoration: none; font-size: 0.95rem; }
  .nav-link:hover { background: var(--bg-hover); }
  .nav-link[aria-current="page"] { background: var(--accent-soft); color: var(--text-heading); font-weight: 600;
    box-shadow: inset 3px 0 0 var(--accent); }
  .nav-link:focus-visible, .nav-group-head:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 1px; }
  .main { min-width: 0; display: flex; flex-direction: column; }
  .top { display: flex; align-items: center; gap: 0.75rem; padding: 0.7rem 1.5rem; border-bottom: 1px solid var(--border);
    background: var(--bg-card); position: sticky; top: 0; z-index: 30; }
  .crumbs { font-size: 0.95rem; color: var(--text-muted); min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .crumbs b { color: var(--text-heading); }
  .nav-toggle { display: none; }
  .content { width: 100%; max-width: 68rem; padding: 1.25rem 1.5rem 7rem; }
  .page-head { margin: 0 0 1rem; }
  .page-head h1 { font-size: 1.45rem; margin: 0 0 0.25rem; }
  .page-head p { margin: 0; color: var(--text-dim); max-width: 70ch; }
  .page details.sec, .page .card { background: var(--bg-card); }
  .page details.sec > summary { cursor: default; }
  .page details.sec > summary::before { content: none; }
  .page details.sec > summary .icon { margin-right: 0.5rem; }
  .bar { left: var(--nav-w); }
  .bar .inner { max-width: 68rem; margin: 0; padding: 0 0.25rem; }
  @media (max-width: 52rem) {
    .shell { grid-template-columns: minmax(0, 1fr); }
    .side { position: fixed; inset: 0 auto 0 0; width: min(18rem, 85vw); z-index: 45; transform: translateX(-100%);
      transition: transform .2s; }
    body.nav-open .side { transform: none; box-shadow: 0 0 0 100vmax var(--overlay); }
    .nav-toggle { display: inline-flex; }
    .bar { left: 0; }
    .top, .content { padding-left: 1rem; padding-right: 1rem; }
  }
  @media (prefers-reduced-motion: reduce) { .side, .nav-group-head .chev { transition: none; } }

  /* unsaved changes */
  .nav-link.dirty::after { content: ""; display: inline-block; width: 0.5rem; height: 0.5rem; border-radius: 50%;
    background: var(--warn-pill-text); margin-left: 0.5rem; vertical-align: 0.1rem; }
  /* Only the changes text gives way when space runs out; the buttons keep
     their size and never wrap (a long list of changes used to squeeze them
     into two-line, double-height buttons). */
  .bar .inner > button { flex: 0 0 auto; white-space: nowrap; }
  .bar-changes { flex: 0 1 auto; font-size: 0.9rem; color: var(--text-muted); min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  /* Phones: the buttons share the first line, the changes text gets its own. */
  @media (max-width: 36rem) {
    .bar { padding: 0.6rem 1rem; }
    .bar .inner { flex-wrap: wrap; row-gap: 0.4rem; }
    .bar .inner .spacer { display: none; }
    .bar .inner > button { flex: 1 1 auto; }
    .bar-changes { order: 9; flex: 1 0 100%; }
  }
  .bar.dirty .bar-changes { color: var(--warn-pill-text); font-weight: 600; }
  .bar.dirty { border-top-color: var(--warn-border); }

  /* dashboard */
  .dash { display: grid; gap: 1rem; }
  .dash .card { margin: 0; }
  .dash h3 { margin: 0 0 0.75rem; font-size: 1rem; }
  .svc-pills { display: flex; flex-wrap: wrap; gap: 0.5rem; }
  .svc { display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.85rem; font-weight: 600;
    padding: 0.25rem 0.75rem; border-radius: 999px; border: 1px solid var(--border); background: var(--bg-sub); color: var(--text-muted); }
  .svc::before { content: ""; width: 0.5rem; height: 0.5rem; border-radius: 50%; background: currentColor; }
  .svc.up { color: var(--ok-pill-text); background: var(--ok-bg); border-color: var(--ok-border); }
  .svc.down { color: var(--danger-pill-text); background: var(--danger-bg); border-color: var(--danger-border); }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr)); gap: 1rem; }
  .kpi { background: var(--bg-card); border: 1px solid var(--border); border-radius: 10px; padding: 0.9rem 1rem; }
  .kpi .k { font-size: 0.85rem; color: var(--text-muted); }
  .kpi .v { font-size: 1.75rem; font-weight: 700; color: var(--text-heading); font-variant-numeric: tabular-nums; line-height: 1.2; }
  .kpi .s { font-size: 0.85rem; color: var(--text-dim); }
  .dash-two { display: grid; grid-template-columns: minmax(0, 3fr) minmax(0, 2fr); gap: 1rem; }
  @media (max-width: 60rem) { .dash-two { grid-template-columns: minmax(0, 1fr); } }
  .attn { list-style: none; margin: 0; padding: 0; }
  .attn li { display: grid; grid-template-columns: 0.25rem minmax(0, 1fr) auto; gap: 0.75rem; align-items: center;
    padding: 0.6rem 0; border-top: 1px solid var(--border); }
  .attn li:first-child { border-top: 0; padding-top: 0; }
  .attn .stripe { align-self: stretch; border-radius: 2px; background: var(--ok-pill-text); }
  .attn .stripe.warn { background: var(--warn-pill-text); }
  .attn .stripe.bad { background: var(--danger-pill-text); }
  .attn b { color: var(--text-heading); }
  .attn p { margin: 0.1rem 0 0; font-size: 0.85rem; color: var(--text-dim); }
  .meters { display: grid; gap: 0.6rem; }
  .meters .mrow { display: grid; grid-template-columns: 6rem minmax(0, 1fr) 6.5rem; gap: 0.6rem; align-items: center; font-size: 0.9rem; }
  .meters .mrow .meter { margin: 0; }
  .meters .mrow span:last-child { text-align: right; color: var(--text-dim); font-variant-numeric: tabular-nums; }
  .blocks { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; }
  .blocks div { padding: 0.3rem 0; border-top: 1px solid var(--border); overflow-wrap: anywhere; }
  .blocks div:first-child { border-top: 0; }
  .blocks .src { color: var(--text-muted); margin-right: 0.5rem; }

  /* address lists as tables */
  .ltools { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; margin: 0 0 0.6rem; }
  .ltools input[type=text] { width: auto; flex: 1 1 10rem; min-width: 0; }
  .ltools .grow { flex: 2 1 14rem; }
  .ltable-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 8px; }
  .ltable { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  .ltable th, .ltable td { text-align: left; padding: 0.45rem 0.75rem; border-bottom: 1px solid var(--border); vertical-align: middle; }
  .ltable tr:last-child td { border-bottom: 0; }
  .ltable th { font-size: 0.78rem; text-transform: uppercase; letter-spacing: .05em; color: var(--text-muted); }
  .ltable td.addr { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; white-space: nowrap; }
  .ltable td.note { color: var(--text-dim); overflow-wrap: anywhere; }
  .ltable td.act { text-align: right; width: 1%; white-space: nowrap; }
  .lmeta { font-size: 0.85rem; color: var(--text-muted); margin: 0.4rem 0 0; }
  .lst td { padding: 0.35rem 0.4rem; }
  .lst input[type=text], .lst input[type=number], .lst select { width: 100%; min-width: 0; box-sizing: border-box; }
  .lst .c-name { min-width: 9rem; } .lst .c-host { min-width: 9rem; }
  .lst .c-type { min-width: 8.5rem; } .lst .c-port { width: 6.5rem; } .lst .c-max { width: 5.5rem; }
  .lst .c-on, .lst .c-pp { width: 1%; text-align: center; }
  .lst td.c-state { white-space: nowrap; }
`;

// Sets data-theme on <html> before the body paints, from a saved choice or
// (first visit) the browser's prefers-color-scheme, so there is never a
// flash of the wrong theme. Defined once and interpolated into every page
// function below via ${THEME_INIT_JS} - it is a plain, already-fully-parsed
// string value at that point, not literal source text, so none of the
// backslash-doubling rules for text written directly inside a page's own
// template literal apply to it (see the appPage GOTCHA comment elsewhere in
// this file for why that distinction matters).
const THEME_INIT_JS = `(function () {
  try {
    var t = localStorage.getItem("bbsfw-theme");
    if (!t) t = (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) ? "light" : "dark";
    if (t === "light") document.documentElement.setAttribute("data-theme", "light");
  } catch (e) {}
})();`;

function loginPage(opts = {}) {
  const err = opts.error ? `<div class="notice err">${htmlEscape(opts.error)}</div>` : '';
  const nonce = htmlEscape(opts.nonce || '');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BBSFirewall - Config Editor</title>
<link rel="icon" href="/favicon.ico">
<style>${THEME_CSS}${BASE_CSS}</style>
<script nonce="${nonce}">${THEME_INIT_JS}</script>
</head>
<body>
<div class="wrap" style="max-width:420px;margin-top:9vh">
  <div class="brand"><img class="logo logo-dark" src="/assets/logo.svg" alt="BBSFirewall">
    <img class="logo logo-light" src="/assets/logo-light.svg" alt="BBSFirewall"><span class="tag">config editor</span></div>
  <div class="card">
    ${err}
    <form method="POST" action="login" autocomplete="off">
      <div class="field">
        <label for="u">Username</label>
        <input id="u" name="username" type="text" autocomplete="username" autofocus required>
      </div>
      <div class="field">
        <label for="p">Password</label>
        <input id="p" name="password" type="password" autocomplete="current-password" required>
      </div>
      <button class="primary" type="submit" style="width:100%">Sign in</button>
    </form>
  </div>
  <p class="statline">This session is restricted to trusted hosts.</p>
  <p class="footer-credit">Created with love <span class="heart">&#10084;&#65039;</span> by Mark Laudenbach in Iowa, USA.<br>
    <a href="https://github.com/SysopNetwork/BBSFirewall" target="_blank" rel="noopener noreferrer">github.com/SysopNetwork/BBSFirewall</a></p>
</div>
</body>
</html>`;
}

// Shown after a correct password when the account has MFA enabled but this
// session hasn't verified it yet — the router only lets a session in this
// state reach POST /api/security/mfa/verify-login and POST /logout, so this
// page (and its own small inline script) is the only thing such a session
// can otherwise be served.
function mfaPage(opts = {}) {
  const csrf = htmlEscape(opts.csrf || '');
  const nonce = htmlEscape(opts.nonce || '');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BBSFirewall - Config Editor</title>
<link rel="icon" href="/favicon.ico">
<style>${THEME_CSS}${BASE_CSS}</style>
<script nonce="${nonce}">${THEME_INIT_JS}</script>
</head>
<body>
<div class="wrap" style="max-width:420px;margin-top:9vh">
  <div class="brand"><img class="logo logo-dark" src="/assets/logo.svg" alt="BBSFirewall">
    <img class="logo logo-light" src="/assets/logo-light.svg" alt="BBSFirewall"><span class="tag">config editor</span></div>
  <div class="card">
    <div id="notice"></div>
    <p class="muted" style="margin-top:0">Enter the 6-digit code from your authenticator app, or one of your backup codes.</p>
    <div class="field">
      <label for="mfa-code">Code</label>
      <input id="mfa-code" type="text" inputmode="numeric" autocomplete="one-time-code" autofocus>
    </div>
    <button class="primary" id="mfa-submit" type="button" style="width:100%">Verify</button>
  </div>
  <p class="statline">This session is restricted to trusted hosts.</p>
  <p class="footer-credit">Created with love <span class="heart">&#10084;&#65039;</span> by Mark Laudenbach in Iowa, USA.<br>
    <a href="https://github.com/SysopNetwork/BBSFirewall" target="_blank" rel="noopener noreferrer">github.com/SysopNetwork/BBSFirewall</a></p>
</div>
<script nonce="${nonce}">
const CSRF = "${csrf}";
const codeInput = document.getElementById("mfa-code");
const noticeEl = document.getElementById("notice");
function esc(s) { return String(s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function showError(msg) { noticeEl.innerHTML = '<div class="notice err">' + esc(msg) + '</div>'; }
let busy = false;
async function submit() {
  if (busy) return;
  const raw = codeInput.value.trim();
  if (!raw) return;
  busy = true;
  const body = raw.includes("-") ? { backupCode: raw } : { code: raw };
  try {
    const res = await fetch("api/security/mfa/verify-login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.ok) {
      location.href = "/";
      return;
    }
    if (res.status === 401) { location.href = "login"; return; }
    showError(data.error || "Verification failed.");
    codeInput.value = "";
    codeInput.focus();
  } catch (e) {
    showError("Request failed: " + e.message);
  } finally {
    busy = false;
  }
}
document.getElementById("mfa-submit").addEventListener("click", submit);
codeInput.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
</script>
</body>
</html>`;
}

// Forced MFA enrollment (v1.4): served instead of appPage() when
// session.mfaSetupRequired is true (see onRequest's gate) — a master_admin
// marked this account's `mfaRequired` policy on, and it hasn't set up MFA
// yet. Deliberately simpler than the full Security Settings enrollment flow
// (no QR code — that library is vendored directly into appPage()'s own
// script below, and duplicating ~300 lines of it into a second standalone
// page isn't worth the risk given this file's own backslash-doubling
// GOTCHA): shows the manual secret and an otpauth:// link instead, which
// every authenticator app also supports.
function mfaSetupRequiredPage(opts = {}) {
  const csrf = htmlEscape(opts.csrf || '');
  const nonce = htmlEscape(opts.nonce || '');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BBSFirewall - Config Editor</title>
<link rel="icon" href="/favicon.ico">
<style>${THEME_CSS}${BASE_CSS}</style>
<script nonce="${nonce}">${THEME_INIT_JS}</script>
</head>
<body>
<div class="wrap" style="max-width:460px;margin-top:6vh">
  <div class="brand"><img class="logo logo-dark" src="/assets/logo.svg" alt="BBSFirewall">
    <img class="logo logo-light" src="/assets/logo-light.svg" alt="BBSFirewall"><span class="tag">config editor</span></div>
  <div class="card">
    <div id="notice"></div>
    <h3 style="margin-top:0">Two-factor authentication required</h3>
    <p class="muted">An administrator has required MFA on this account. Set it up now to continue — you cannot use the config editor until this is done.</p>
    <div id="setup-step">
      <p class="muted">Loading…</p>
    </div>
  </div>
  <p class="statline">This session is restricted to trusted hosts.</p>
  <p class="footer-credit">Created with love <span class="heart">&#10084;&#65039;</span> by Mark Laudenbach in Iowa, USA.<br>
    <a href="https://github.com/SysopNetwork/BBSFirewall" target="_blank" rel="noopener noreferrer">github.com/SysopNetwork/BBSFirewall</a></p>
</div>
<script nonce="${nonce}">
const CSRF = "${csrf}";
const stepEl = document.getElementById("setup-step");
const noticeEl = document.getElementById("notice");
function esc(s) { return String(s).replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
function showError(msg) { noticeEl.innerHTML = '<div class="notice err">' + esc(msg) + '</div>'; }
async function post(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: JSON.stringify(body || {}),
  });
  let data = null;
  try { data = await res.json(); } catch (e) {}
  return { ok: res.ok, status: res.status, data };
}
function renderCodeStep(secret, otpauthUrl) {
  stepEl.innerHTML =
    '<div class="field"><label>Secret (enter into your authenticator app)</label>' +
    '<div class="kv"><div><span class="muted" style="word-break:break-all">' + esc(secret) + '</span></div></div></div>' +
    '<p class="muted"><a href="' + esc(otpauthUrl) + '">Open in authenticator app</a> (works on the same device).</p>' +
    '<div class="field"><label for="setup-code">6-digit code</label>' +
    '<input id="setup-code" type="text" inputmode="numeric" autocomplete="one-time-code" autofocus></div>' +
    '<button class="primary" id="setup-confirm" type="button" style="width:100%">Verify &amp; continue</button>';
  const codeInput = document.getElementById("setup-code");
  let busy = false;
  async function confirm() {
    if (busy) return;
    const code = codeInput.value.trim();
    if (!code) return;
    busy = true;
    const r = await post("api/security/mfa/confirm", { code: code });
    if (r.ok && r.data && r.data.ok) { renderBackupCodes(r.data.backupCodes); return; }
    if (r.status === 401 && r.data && r.data.error === "MFA setup is required before continuing.") { location.href = "login"; return; }
    showError((r.data && r.data.error) || "Invalid code.");
    codeInput.value = "";
    codeInput.focus();
    busy = false;
  }
  document.getElementById("setup-confirm").addEventListener("click", confirm);
  codeInput.addEventListener("keydown", (e) => { if (e.key === "Enter") confirm(); });
}
function renderBackupCodes(codes) {
  stepEl.innerHTML =
    '<p class="muted">MFA is now enabled. Save these backup codes somewhere safe — each works once, and this is the only time they will be shown.</p>' +
    '<div class="backup-codes">' + codes.map((c) => "<div>" + esc(c) + "</div>").join("") + "</div>" +
    '<label class="toggle-row" style="margin-top:14px"><input type="checkbox" id="codes-ack"> I have saved these codes</label>' +
    '<button class="primary" id="codes-done" type="button" style="width:100%;margin-top:12px" disabled>Continue</button>';
  document.getElementById("codes-ack").addEventListener("change", (e) => { document.getElementById("codes-done").disabled = !e.target.checked; });
  document.getElementById("codes-done").addEventListener("click", () => { location.href = "/"; });
}
(async function start() {
  const r = await post("api/security/mfa/setup", {});
  if (r.ok && r.data && r.data.ok) { renderCodeStep(r.data.secret, r.data.otpauthUrl); return; }
  if (r.status === 401) { location.href = "login"; return; }
  stepEl.innerHTML = "";
  showError((r.data && r.data.error) || "Could not start MFA setup.");
})();
</script>
</body>
</html>`;
}

function appPage(opts = {}) {
  const csrf = htmlEscape(opts.csrf || '');
  const user = htmlEscape(opts.username || '');
  const nonce = htmlEscape(opts.nonce || '');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BBSFirewall - Config Editor</title>
<link rel="icon" href="/favicon.ico">
<style>${THEME_CSS}${BASE_CSS}${SHELL_CSS}</style>
<script nonce="${nonce}">${THEME_INIT_JS}</script>
</head>
<body>
<div class="shell">
<nav class="side" id="side" aria-label="Sections">
  <div class="brand">
    <span class="brand-home" id="brand-home" role="button" tabindex="0" title="Back to the first page">
      <img class="logo logo-dark" src="/assets/logo.svg" alt="BBSFirewall">
      <img class="logo logo-light" src="/assets/logo-light.svg" alt="BBSFirewall">
    </span>
    <span class="tag">config editor</span>
    <span class="tag" id="hdr-ver"></span>
  </div>
  <div id="nav"></div>
</nav>
<div class="main">
  <header class="top">
    <button class="small nav-toggle" id="nav-toggle" type="button" aria-controls="side" aria-expanded="false">Menu</button>
    <div class="crumbs" id="crumbs"></div>
    <span class="spacer"></span>
    <button class="theme-toggle" id="theme-toggle" type="button" title="Toggle light/dark theme"></button>
    <div class="user-menu" id="user-menu">
      <button class="user-menu-trigger" id="user-menu-trigger" type="button" aria-haspopup="true" aria-expanded="false">
        ${user}<span class="caret">&#9662;</span>
      </button>
      <div class="user-menu-panel hidden" id="user-menu-panel" role="menu">
        <button type="button" id="menu-security" role="menuitem">Security Settings</button>
        <button type="button" id="menu-logout" role="menuitem">Log out</button>
      </div>
    </div>
  </header>

  <main class="content">
  <div id="notice"></div>
  <div id="pages"></div>

  <!-- Building blocks. buildPages()/placeSettings() move each one into its
       page in the menu; nothing is shown from here directly. -->
  <div id="staging" hidden>
  <div id="dash" class="dash">
    <div class="card"><h3>Services</h3><div class="svc-pills" id="dash-services"><span class="muted">Loading…</span></div></div>
    <div class="kpis" id="dash-kpis"></div>
    <div class="dash-two">
      <div class="card"><h3>Needs attention</h3><ul class="attn" id="dash-attn"></ul></div>
      <div class="card"><h3>Server</h3><div class="meters" id="dash-meters"></div></div>
    </div>
    <div class="card">
      <div class="row" style="margin-bottom:0.75rem"><h3 style="margin:0">Blocked today</h3><span class="spacer"></span>
        <a href="#logs" data-page="logs">All logs</a></div>
      <div class="blocks" id="dash-blocks"><span class="muted">Loading…</span></div>
    </div>
  </div>
  <div id="listeners-block" class="card">
    <p class="muted" style="margin-top:0">Each row opens one more incoming port and forwards it to its own BBS or door
      server. Every caller goes through the same checks as the main ports, counted per caller IP across all
      ports. Saving applies these changes straight away, with no restart, and callers already connected stay
      connected. If the same Save also changes settings, the listeners wait for the restart.</p>
    <div class="ltable-wrap"><table class="ltable lst">
      <thead><tr><th class="c-on">On</th><th>Name</th><th>Type</th><th>Port</th><th>Backend host</th><th>Backend port</th>
        <th class="c-pp" title="Send a PROXY Protocol header so the backend sees the caller's real IP">PROXY</th>
        <th title="Most callers at once on this port. 0 = only the global MAX_CONNECTIONS">Max</th><th>Status</th><th></th></tr></thead>
      <tbody id="lst-body"></tbody>
    </table></div>
    <div class="row" style="margin-top:0.75rem">
      <button class="small" type="button" id="lst-add">Add listener</button>
      <span class="lmeta" id="lst-meta"></span>
    </div>
    <p class="help muted">Telnet and RLogin listeners can also be reached from the fTelnet web terminal: use the
      listener's port (or its backend port) as the Port in the fTelnet embed. SSH terminate uses the main SSH host key.
      With UFW management on, these ports are opened for everyone, like the main ports.</p>
  </div>
  <div id="tab-settings">
    <div id="settings-sections"></div>
  </div>

  <div id="tab-lists" class="hidden">
    ${[
      ['whitelist', 'Whitelist', true],
      ['blocklist', 'Blocklist', true],
      ['trustedhosts', 'Trusted Hosts', false],
      ['triggers', 'Triggers', false],
      ['apihosts', 'API Trusted Hosts', false],
      ['statushosts', 'Status Endpoint Trusted Hosts', false],
    ].map(([n, label, addIp]) => `
    <details class="sec" data-list="${n}">
      <summary>${label}<span class="sec-count" id="path-${n}"></span></summary>
      <div class="sec-body">
        ${addIp ? `<div class="row" style="margin-bottom:8px">
          <button class="small" type="button" data-add-ip="${n}" data-cidr="">Add my IP</button>
          <button class="small" type="button" data-add-ip="${n}" data-cidr="24">Add my IP /24</button>
          <button class="small" type="button" data-add-ip="${n}" data-cidr="29">Add my IP /29</button>
        </div>` : ''}
        <textarea id="ta-${n}" aria-label="${label} contents" spellcheck="false"></textarea>
        <div class="help muted" id="hint-${n}"></div>
        <div id="warn-${n}"></div>
      </div>
    </details>`).join('')}
  </div>

  <div id="tab-tools" class="hidden">
    <div class="card tool-card" id="tools-geoip-card">
      <h3 style="margin-top:0">${toolsIcon('globe')}GeoIP database (country blocking)</h3>
      <div class="kv" id="geoip-kv"></div>
      <div class="row" style="margin-top:10px">
        <button class="primary" id="btn-geoip-dl">Download database</button>
        <button id="btn-geoip-up">Update database</button>
      </div>
      <div class="help muted">Needs <code>MAXMIND_LICENSE_KEY</code> set and saved in the settings above.</div>
      <div class="console hidden" id="geoip-out"></div>
    </div>

    <div class="card tool-card" id="tools-sshkey-card">
      <h3 style="margin-top:0">${toolsIcon('key')}SSH host key (terminate mode)</h3>
      <div class="kv" id="sshkey-kv"></div>
      <div class="row" style="margin-top:10px">
        <button class="primary" id="btn-sshkey">Generate host key</button>
        <label class="row" style="font-weight:400;gap:6px;margin:0">
          <input type="checkbox" id="sshkey-ed25519" style="width:auto"> ed25519 instead of RSA
        </label>
        <label class="row" style="font-weight:400;gap:6px;margin:0">
          <input type="checkbox" id="sshkey-overwrite" style="width:auto"> overwrite if one exists
        </label>
      </div>
      <div class="help muted">Only needed when <code>SSH_MODE=terminate</code>. RSA is the safest choice for old BBS clients.</div>
      <div class="help hidden" id="sshkey-master-note">Only a Global Admin account can replace the host key.</div>
      <div class="console hidden" id="sshkey-out"></div>
    </div>

    <div class="card tool-card" id="tools-cert-card">
      <h3 style="margin-top:0">${toolsIcon('lock')}TLS certificates (Let's Encrypt)</h3>
      <div class="kv" id="cert-kv"></div>
      <div class="row" style="margin-top:10px">
        <button class="primary" id="btn-cert-editor">Issue cert for this editor</button>
        <button id="btn-cert-redirect">Issue cert for web redirect</button>
        <button id="btn-cert-ftelnet">Issue cert for fTelnet</button>
      </div>
      <div class="help muted">Set the cert domain (and optional email) in the Config Editor, Web Redirect or
        fTelnet Web Terminal settings and Save first. Port 80 must be reachable and DNS must point here. Certbot is installed
        automatically if missing.</div>
      <div class="console hidden" id="cert-out"></div>
    </div>

    <div class="card tool-card" id="tools-update-card">
      <h3 style="margin-top:0">${toolsIcon('refresh')}Updates</h3>
      <div class="kv" id="update-kv"></div>
      <div class="row" style="margin-top:10px">
        <button id="btn-update-check">Check for updates</button>
        <button class="primary hidden" id="btn-update-apply">Update now</button>
        <button id="btn-update-verify" type="button">Verify installed files</button>
      </div>
      <div id="update-verify-out"></div>
      <div class="help muted" id="update-note"></div>
      <div class="console hidden" id="update-notes-out"></div>
      <div id="update-backups-wrap" class="hidden" style="margin-top:14px">
        <div style="font-weight:600;margin-bottom:6px">Backups</div>
        <div id="update-backups-list" class="kv"></div>
      </div>
    </div>

    <div class="card tool-card hidden" id="tools-ufwcheck-card">
      <h3 style="margin-top:0">${toolsIcon('shield')}Firewall check</h3>
      <p class="muted" style="margin-top:0">A read-only look at this host's own ufw setup: is it on, is
        incoming traffic denied by default, and do other rules open ports wider than intended. Fixes need
        you to type FIX, and are refused if they could cut off SSH or your own access to this editor.
        BBSFirewall never turns ufw on or off. Global Admin only.</p>
      <div class="row"><button id="btn-fwcheck" type="button">Run check</button>
        <span class="lmeta" id="fwcheck-meta"></span></div>
      <ul class="attn" id="fwcheck-list" style="margin-top:12px"></ul>
      <div id="fwcheck-rules"></div>
    </div>

    <div class="card tool-card hidden" id="tools-ufw-card">
      <h3 style="margin-top:0">${toolsIcon('shield')}Host firewall (UFW)</h3>
      <div class="kv" id="ufw-kv"></div>
      <div class="kv" id="ufw-auto-kv"></div>
      <div class="kv" id="ufw-rate-kv"></div>
      <div class="row" style="margin-top:10px">
        <button id="btn-ufw-preview">Preview changes</button>
        <button class="danger" id="btn-ufw-apply" disabled>Apply changes</button>
      </div>
      <div class="help muted">Preview is read-only. Apply requires typing "APPLY" to confirm, and
        always re-checks the live state first. With Auto-apply on, the same changes are made at startup
        and after each Save. Enable it in the settings above. Global Admin only.</div>
      <div id="ufw-diff-out" class="hidden" style="margin-top:12px"></div>
      <hr style="border-color:var(--border);margin:18px 0">
      <div style="font-weight:600;margin-bottom:6px">Kernel block push</div>
      <div class="kv" id="ufw-blocks-kv"></div>
      <div class="row" style="margin-top:10px">
        <button id="btn-ufw-blocks-refresh">Refresh status</button>
        <button id="btn-ufw-blocks-sync">Sync now</button>
        <button class="danger" id="btn-ufw-blocks-remove">Remove pushed rules</button>
      </div>
      <div class="help muted">Blocklist entries and trigger auto-blocks mirrored into ufw as
        <code>deny from</code> rules (tagged <code>bbsfw-auto</code>). Syncs automatically when
        blocks change; "Sync now" just runs that early. Enable it in the settings above.</div>
      <div id="ufw-blocks-out" style="margin-top:12px"></div>
      <hr style="border-color:var(--border);margin:18px 0">
      <div class="row">
        <button id="btn-ufw-log">View recent blocks</button>
      </div>
      <div class="help muted">Connections ufw drops at the kernel level never reach BBSFirewall, so
        they would otherwise be invisible here too — this reads the last part of the host's own
        <code>/var/log/ufw.log</code>, unmodified.</div>
      <div id="ufw-log-out" class="console hidden" style="margin-top:12px"></div>
    </div>

    <div class="card tool-card hidden" id="tools-reboot-card">
      <h3 style="margin-top:0">${toolsIcon('power')}Danger zone — full server reboot</h3>
      <div class="kv" id="reboot-kv"></div>
      <div class="row" style="margin-top:10px">
        <button class="danger" id="btn-reboot">Reboot server</button>
      </div>
      <div class="help muted">Reboots the whole host, not just BBSFirewall — all telnet/SSH connections
        drop and the box is unreachable for several minutes with no way to confirm success from here.
        Use it to unstick a box that "Restart firewall" hasn't fixed. Global Admin only.</div>
    </div>
  </div>

  <div id="tab-performance" class="hidden">
    <div class="card">
      <div class="row">
        <h3 style="margin:0">Live server stats</h3>
        <span class="spacer"></span>
        <label class="row" style="font-weight:400;gap:6px;margin:0">
          <input type="checkbox" id="perf-auto" checked style="width:auto"> auto-refresh
        </label>
        <button class="small" id="perf-refresh">Refresh now</button>
      </div>
      <div class="grid" id="perf-grid" style="margin-top:14px"></div>
      <div class="statline" id="perf-when"></div>
    </div>
    <div class="card">
      <h3 style="margin-top:0">Network interfaces</h3>
      <div class="kv" id="perf-net"></div>
    </div>
    <div class="card">
      <h3 style="margin-top:0">Firewall</h3>
      <div class="kv" id="perf-fw"></div>
    </div>
  </div>

  <div id="tab-logs" class="hidden">
    <div class="card">
      <h3 style="margin-top:0">Search logs</h3>
      <form class="logsearch-form" id="logsearch-form" autocomplete="off">
        <div class="field grow"><label for="logsearch-q">Search for</label>
          <input id="logsearch-q" type="text" placeholder='e.g. 203.0.113.9   "rate limit"   -debug'></div>
        <div class="field"><label for="logsearch-proxy">Type</label>
          <select id="logsearch-proxy"><option value="">All</option></select></div>
        <div class="field"><label for="logsearch-level">Level</label>
          <select id="logsearch-level">
            <option value="">Any</option><option value="BLOCKED">Blocked</option><option value="ERROR">Error</option>
            <option value="WARN">Warn</option><option value="CONNECTION">Connection</option>
            <option value="INFO">Info</option><option value="DEBUG">Debug</option>
          </select></div>
        <div class="field"><label for="logsearch-from">From</label><input id="logsearch-from" type="date"></div>
        <div class="field"><label for="logsearch-to">To</label><input id="logsearch-to" type="date"></div>
        <button type="submit" id="logsearch-go">Search</button>
        <button type="button" id="logsearch-clear">Clear</button>
      </form>
      <div class="help muted">Every word must appear in the line (any case). Use "quotes" for an exact phrase and
        a leading minus to exclude (<code>-debug</code>). Newest matches first. Click a file name to open it at that line.</div>
      <div class="row" style="margin-top:10px">
        <div class="help muted" id="logsearch-meta" style="margin:0"></div>
        <span class="spacer"></span>
        <button class="small hidden" id="logsearch-download" type="button">Download results</button>
      </div>
      <div class="console logsearch-results hidden" id="logsearch-out"></div>
    </div>
    <div class="card">
      <div class="row">
        <h3 style="margin:0">Log files</h3>
        <span class="spacer"></span>
        <button class="small hidden" id="logs-download-all">Download all (.zip)</button>
        <button class="small" id="logs-refresh">Refresh</button>
      </div>
      <div class="help muted" id="logs-note" style="margin-top:8px"></div>
      <div class="logtable-wrap" id="logs-table" style="margin-top:10px"></div>
    </div>
    <div class="card hidden" id="logs-view-card">
      <div class="row">
        <h3 style="margin:0" id="logs-view-title">Log file</h3>
        <span class="spacer"></span>
        <button class="small" id="logs-view-download">Download</button>
        <button class="small" id="logs-view-close">Close</button>
      </div>
      <div class="help muted" id="logs-view-meta"></div>
      <div class="logview-filter">
        <input id="logs-view-filter" type="text" placeholder="Filter these lines (same syntax as search)" autocomplete="off">
        <span class="lv-chips" id="logs-view-levels"></span>
        <label class="lv-follow hidden" id="logs-view-follow-wrap"><input type="checkbox" id="logs-view-follow"> Follow (live)</label>
        <span class="muted" id="logs-view-count"></span>
      </div>
      <div class="lv-more hidden" id="logs-view-older-wrap"><button class="small" id="logs-view-older">Load older lines</button></div>
      <div class="console logview" id="logs-view-content"></div>
      <div class="lv-more hidden" id="logs-view-newer-wrap"><button class="small" id="logs-view-newer">Load newer lines</button></div>
    </div>
  </div>

  </div>

  <p class="statline" id="statline"></p>
  <p class="footer-credit">Created with love <span class="heart">&#10084;&#65039;</span> by Mark Laudenbach in Iowa, USA.<br>
    <a href="https://github.com/SysopNetwork/BBSFirewall" target="_blank" rel="noopener noreferrer">github.com/SysopNetwork/BBSFirewall</a></p>
  </main>
</div>
</div>

<div class="bar">
  <div class="inner">
    <button class="primary" id="btn-save">Save changes</button>
    <button class="hidden" id="btn-discard" type="button">Discard</button>
    <span class="bar-changes" id="bar-changes">No unsaved changes</span>
    <span class="spacer"></span>
    <button id="btn-restart">Restart firewall</button>
  </div>
</div>

<div id="modal-root"></div>

<script nonce="${nonce}">
const CSRF = "${csrf}";
const $ = (s) => document.querySelector(s);
const el = (t, c, h) => { const e = document.createElement(t); if (c) e.className = c; if (h != null) e.innerHTML = h; return e; };
let DATA = null;
let perfTimer = null;

// Small inline-SVG section/card icons, keyed by an id (ENV_SCHEMA's icon
// field for Settings sections; hardcoded per-card below for the static Tools
// tab). Schema-driven lookup rather than name-keyed, so renaming a section
// doesn't silently lose its icon. Genuinely simple single-stroke outlines —
// decoration, not the load-bearing part of the release.
function svgIcon(inner) {
  return '<svg class="icon" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" ' +
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + inner + "</svg>";
}
const ICONS = {
  network: svgIcon('<circle cx="10" cy="10" r="2"/><circle cx="4" cy="4" r="1.6"/><circle cx="16" cy="4" r="1.6"/><circle cx="10" cy="17" r="1.6"/><path d="M10 8L5.2 5.2M10 8l4.8-2.8M10 12v3.3"/>'),
  limit: svgIcon('<path d="M10 3l7 4-7 4-7-4 7-4z"/><path d="M3 11l7 4 7-4"/><path d="M3 15l7 4 7-4"/>'),
  globe: svgIcon('<circle cx="10" cy="10" r="7"/><path d="M3 10h14M10 3c2.5 2 2.5 12 0 14M10 3c-2.5 2-2.5 12 0 14"/>'),
  list: svgIcon('<path d="M6 5h10M6 10h10M6 15h10"/><circle cx="2.5" cy="5" r="1"/><circle cx="2.5" cy="10" r="1"/><circle cx="2.5" cy="15" r="1"/>'),
  gauge: svgIcon('<path d="M3 15a7 7 0 0114 0"/><path d="M10 15L13.5 8.5"/><circle cx="10" cy="15" r="1"/>'),
  alert: svgIcon('<path d="M10 3l8.5 14.5H1.5L10 3z"/><path d="M10 8.5v4"/><circle cx="10" cy="14.5" r="0.9"/>'),
  exchange: svgIcon('<path d="M4 7h11M15 7l-3-3M15 7l-3 3"/><path d="M16 13H5M5 13l3 3M5 13l3-3"/>'),
  redirect: svgIcon('<path d="M8 5H4v11h11v-4"/><path d="M11 4h5v5"/><path d="M16 4L8.5 11.5"/>'),
  lock: svgIcon('<rect x="4.5" y="9" width="11" height="8" rx="1.5"/><path d="M6.5 9V6.5a3.5 3.5 0 017 0V9"/>'),
  key: svgIcon('<circle cx="6" cy="14" r="3"/><path d="M8.2 11.8L16 4M13 7l2 2M15.5 4.5l2 2"/>'),
  file: svgIcon('<path d="M6 3h6l4 4v10H6z"/><path d="M12 3v4h4"/><path d="M8 11h6M8 14h6"/>'),
  terminal: svgIcon('<rect x="3" y="4" width="14" height="12" rx="1.5"/><path d="M6 8l3 3-3 3M11 14h4"/>'),
  refresh: svgIcon('<path d="M4 10a6 6 0 0110-4.2M16 10a6 6 0 01-10 4.2"/><path d="M14 3v3h-3M6 17v-3h3"/>'),
  sun: svgIcon('<circle cx="10" cy="10" r="4"/><path d="M10 2.5v2.5M10 15v2.5M3.5 3.5l1.8 1.8M14.7 14.7l1.8 1.8M2.5 10h2.5M15 10h2.5M3.5 16.5l1.8-1.8M14.7 5.3l1.8-1.8"/>'),
  moon: svgIcon('<path d="M16.2 12.3A6.8 6.8 0 117.7 3.8a5.3 5.3 0 008.5 8.5z"/>'),
  shield: svgIcon('<path d="M10 2.5l6 2.2v4.8c0 4-2.5 7-6 8-3.5-1-6-4-6-8V4.7z"/>'),
};

const HINTS = {
  whitelist: "One IP or CIDR per line. Listed IPs bypass every firewall rule.",
  blocklist: "One IP or CIDR per line. Listed IPs are refused permanently. Auto-block (blocklist mode) appends here.",
  trustedhosts: "IPv4/IPv6, one IP or CIDR per line. Only these hosts may reach this editor. Empty = nobody, after the next restart.",
  triggers: "One pattern per line. Plain text is a case-insensitive substring; /regex/flags is a JS regex. Hex and control-character escapes are supported in plain patterns for binary probes (see triggers.txt.example). A caller who sends a match in its first bytes is auto-blocked — enable it in the Auto-Block Triggers section. Applies live on save.",
  apihosts: "IPv4/IPv6, one IP or CIDR per line. Source IPs allowed to call the management API. Empty = any IP may call (the API key still applies). Independent of trustedhosts.txt above. Applies live on save.",
  statushosts: "IPv4/IPv6, one IP or CIDR per line. Source IPs allowed to call the unauthenticated GET /status endpoint (for uptime monitors like Uptime Kuma) — there is no API key on this one, so empty = NOBODY may call it, same fail-closed rule as Trusted Hosts above. Independent of trustedhosts.txt and API Trusted Hosts. Applies live on save.",
};

function esc(s) { return String(s == null ? "" : s).replace(/[&<>"'\`]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "\`": "&#96;" }[c])); }

function notice(kind, msg) {
  $("#notice").innerHTML = msg ? '<div class="notice ' + kind + '">' + esc(msg) + "</div>" : "";
  if (msg) window.scrollTo({ top: 0, behavior: "smooth" });
}

function fmtBytes(n) {
  if (n == null) return "n/a";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toFixed(1)) + " " + u[i];
}
function fmtMbit(bytesPerSec) {
  if (bytesPerSec == null) return "n/a";
  return ((bytesPerSec * 8) / 1e6).toFixed(2) + " Mbit/s";
}
function fmtDur(sec) {
  if (sec == null) return "n/a";
  sec = Math.floor(sec);
  const d = Math.floor(sec / 86400); sec -= d * 86400;
  const h = Math.floor(sec / 3600); sec -= h * 3600;
  const m = Math.floor(sec / 60); sec -= m * 60;
  return [d && d + "d", h && h + "h", m && m + "m", sec + "s"].filter(Boolean).join(" ");
}

/* ---------- Settings tab ---------- */

function fieldControl(f) {
  const id = "f_" + f.key;
  const val = f.value == null ? "" : String(f.value);
  const ph = f.placeholder ? ' placeholder="' + esc(f.placeholder) + '"' : "";
  if (f.type === "bool") {
    return '<select id="' + id + '" data-key="' + f.key + '">' +
      '<option value="true"' + (val === "true" ? " selected" : "") + ">true</option>" +
      '<option value="false"' + (val === "true" ? "" : " selected") + ">false</option></select>";
  }
  if (f.type === "enum") {
    return '<select id="' + id + '" data-key="' + f.key + '">' +
      f.options.map((o) => "<option" + (o === val ? " selected" : "") + ">" + esc(o) + "</option>").join("") +
      "</select>";
  }
  if (f.type === "secret") {
    // The server never sends a secret's actual value (see buildConfigPayload's
    // redaction) - val is always "". hasValue only says whether one exists,
    // so the placeholder communicates state without revealing anything: leave
    // this blank on Save to keep whatever is already there, or type a new
    // value to replace it.
    const secretPh = f.hasValue ? "unchanged - leave blank to keep the current key" : "not set";
    return '<div class="pw-wrap"><input id="' + id + '" data-key="' + f.key + '" type="password" value=""' +
      ' placeholder="' + esc(secretPh) + '"><button type="button" class="pw-toggle">show</button></div>';
  }
  const inputType = (f.type === "port" || f.type === "int") ? "number" : "text";
  return '<input id="' + id + '" data-key="' + f.key + '" type="' + inputType + '" value="' + esc(val) + '"' + ph + ">";
}

// Section open/closed state survives re-renders (e.g. after Save reloads DATA) —
// only cleared by a full page load. Empty on first render, so every section
// starts collapsed; a section stays open across saves once the admin opens it.
const OPEN_SECTIONS = new Set();

function renderSettings() {
  const host = $("#settings-sections");
  host.innerHTML = "";
  for (const sec of DATA.sections) {
    const details = el("details", "sec");
    if (OPEN_SECTIONS.has(sec.name)) details.open = true;
    details.innerHTML = '<summary>' + (ICONS[sec.icon] || "") + esc(sec.name) +
      '<span class="sec-count">' + sec.fields.length + (sec.fields.length === 1 ? " setting" : " settings") + "</span></summary>";
    details.addEventListener("toggle", () => {
      if (details.open) OPEN_SECTIONS.add(sec.name); else OPEN_SECTIONS.delete(sec.name);
    });

    const body = el("div", "sec-body");
    if (sec.help) body.appendChild(el("div", "sec-help", esc(sec.help)));
    for (const f of sec.fields) {
      const div = el("div", "field" + (f.required || f.enabled ? "" : " optional-off") + (f.masterOnly ? " master-only" : ""));
      let head;
      if (f.required) {
        head = '<label for="f_' + f.key + '">' + esc(f.label) + ' <span class="muted">(' + f.key + ")</span></label>";
      } else {
        head = '<div class="toggle-row"><input type="checkbox" id="en_' + f.key + '" data-en="' + f.key + '"' +
          (f.enabled ? " checked" : "") + '><label for="en_' + f.key + '" style="margin:0">' +
          esc(f.label) + ' <span class="muted">(' + f.key + ")</span></label></div>";
      }
      let extra = f.help ? '<div class="help">' + esc(f.help) + "</div>" : "";
      if (f.masterOnly && !isMasterAdmin()) extra += '<div class="help">Only a Global Admin account can change this.</div>';
      if (f.helpLong) {
        extra += '<details class="more"><summary>more</summary><div class="body">' + esc(f.helpLong) + "</div></details>";
      }
      div.innerHTML = head + fieldControl(f) + extra;
      body.appendChild(div);
    }
    details.appendChild(body);
    details.dataset.section = sec.name;
    host.appendChild(details);
  }
  host.querySelectorAll("[data-en]").forEach((cb) => {
    const sync = () => {
      const wrap = cb.closest(".field");
      const ctrl = wrap.querySelector("[data-key]");
      ctrl.disabled = !cb.checked;
      wrap.classList.toggle("optional-off", !cb.checked);
    };
    cb.addEventListener("change", sync);
    sync();
  });
  // Read-only for a Firewall Admin - the server refuses these changes anyway.
  if (!isMasterAdmin()) {
    host.querySelectorAll(".field.master-only input, .field.master-only select, .field.master-only button")
      .forEach((c) => { c.disabled = true; });
  }
  placeSettings();
}

function isMasterAdmin() {
  return !!(DATA && DATA.status && DATA.status.role === "master_admin");
}

/* ---------- list-file tabs ---------- */

function renderFiles() {
  for (const name of ["whitelist", "blocklist", "trustedhosts", "triggers", "apihosts", "statushosts"]) {
    const info = (DATA.files || {})[name] || {};
    $("#ta-" + name).value = info.content || "";
    $("#ta-" + name).readOnly = !!info.masterOnly && !isMasterAdmin();
    $("#path-" + name).textContent = info.path ? "(" + info.path + (info.exists ? "" : " - not created yet") + ")" : "";
    $("#hint-" + name).textContent = HINTS[name] || "";
  }
  checkTrustedHosts();
  checkApiHosts();
  checkStatusHosts();
  renderListTables();
}

function checkTrustedHosts() {
  const lines = $("#ta-trustedhosts").value.split(/\\r?\\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  $("#warn-trustedhosts").innerHTML = lines.length === 0
    ? '<div class="notice warn">This list has no entries. Saving it will lock every host out of the editor after the next restart.</div>'
    : "";
}

function checkApiHosts() {
  const lines = $("#ta-apihosts").value.split(/\\r?\\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  $("#warn-apihosts").innerHTML = lines.length === 0
    ? '<div class="notice">Empty list: any source IP may call the management API (the API key is still required).</div>'
    : "";
}

function checkStatusHosts() {
  const lines = $("#ta-statushosts").value.split(/\\r?\\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  $("#warn-statushosts").innerHTML = lines.length === 0
    ? '<div class="notice warn">This list has no entries. Saving it will block every caller from GET /status — there is no API key fallback on this endpoint.</div>'
    : "";
}

/* ---------- "Add my IP" quick-add buttons (whitelist/blocklist) ---------- */

function isIPv4(ip) { return /^\\d{1,3}(\\.\\d{1,3}){3}$/.test(ip); }
function ipv4ToInt(ip) { return ip.split(".").reduce((a, o) => (a << 8) + parseInt(o, 10), 0) >>> 0; }
function intToIPv4(n) { return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join("."); }
function cidrNetwork(ip, bits) {
  const n = ipv4ToInt(ip);
  const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
  return intToIPv4(n & mask) + "/" + bits;
}

// IPv6 CIDR truncation isn't implemented (not worth the bit-math for a
// convenience button) - IPv6 callers only get the bare-IP button; the /24 and
// /29 buttons are hidden for them, see updateAddIpButtons().
function updateAddIpButtons() {
  const ip = (DATA.status || {}).ip || "";
  const v4 = isIPv4(ip);
  document.querySelectorAll("[data-add-ip]").forEach((b) => {
    if (b.dataset.cidr && !v4) b.classList.add("hidden");
    else b.classList.remove("hidden");
  });
}

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-add-ip]");
  if (!btn) return;
  const name = btn.dataset.addIp;
  const cidrRaw = btn.dataset.cidr;
  const ip = (DATA.status || {}).ip;
  if (!ip) { notice("err", "Your IP address isn't available yet — reload the page."); return; }
  let line = ip;
  if (cidrRaw) {
    if (!isIPv4(ip)) return; // CIDR buttons are hidden for IPv6 callers; guard anyway
    line = cidrNetwork(ip, parseInt(cidrRaw, 10));
  }
  const ta = $("#ta-" + name);
  const lines = ta.value.split(/\\r?\\n/).map((l) => l.trim());
  if (lines.includes(line)) { notice("ok", line + " is already in the list."); return; }
  ta.value = (ta.value && !ta.value.endsWith("\\n") ? ta.value + "\\n" : ta.value) + line + "\\n";
  ta.dispatchEvent(new Event("input", { bubbles: true }));
  notice("ok", "Added " + line + " — click Save to apply.");
});

/* ---------- username / password generators (Add admin account, Security Settings) ---------- */

// Short, unambiguous words only - no ambiguity between similar-looking words
// when read aloud or typed by hand. Not security-sensitive (a username isn't
// a secret), so plain Math.random() is fine here - only genPassword() below
// needs a CSPRNG.
const GEN_WORDS = ["amber", "arbor", "aspen", "atlas", "birch", "blaze", "bloom", "brook", "cedar",
  "clover", "comet", "coral", "crest", "dawn", "delta", "drift", "ember", "falcon", "fern", "flint",
  "forge", "frost", "glade", "grove", "harbor", "haven", "hazel", "heron", "hollow", "hunter", "indigo",
  "ivory", "jasper", "juniper", "lark", "linen", "lotus", "lumen", "lunar", "maple", "meadow", "mesa",
  "mist", "moss", "nova", "oak", "onyx", "opal", "orchid", "otter", "pearl", "pebble", "pine", "plume",
  "quartz", "quiet", "raven", "reed", "ridge", "river", "robin", "rowan", "sage", "shale", "shore",
  "silver", "slate", "sparrow", "spruce", "storm", "summit", "swift", "tide", "timber", "topaz",
  "trail", "vale", "violet", "willow", "wren", "zephyr"];

function genUsername() {
  const w1 = GEN_WORDS[Math.floor(Math.random() * GEN_WORDS.length)];
  const w2 = GEN_WORDS[Math.floor(Math.random() * GEN_WORDS.length)];
  const n = Math.floor(Math.random() * 90) + 10; // 10-99
  return w1 + "-" + w2 + n;
}

// Security-sensitive - always crypto.getRandomValues(), never Math.random().
// Charset deliberately drops visually-confusable characters (0/O, 1/l/I) so a
// generated password that has to be read off screen and typed somewhere else
// (a legacy MFA app, a phone) doesn't invite transcription errors.
function genPassword(len) {
  len = len || 20;
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+";
  const arr = new Uint32Array(len);
  crypto.getRandomValues(arr);
  let out = "";
  for (let i = 0; i < len; i++) out += chars[arr[i] % chars.length];
  return out;
}

// Wires a "Generate" button that fills the username-like text field fieldId.
function wireUsernameGenerator(btnId, fieldId) {
  const btn = $(btnId);
  if (btn) btn.addEventListener("click", () => { $(fieldId).value = genUsername(); });
}

// Wires a "Generate password" button that fills BOTH password fields with the
// same value, reveals them (type="text", since a masked field the admin can't
// read is useless right after generating it - they still need to hand this
// password to whoever will use it), and best-effort copies it to the
// clipboard. Every call site is inside a modal that has a #sec-notice div, so
// this always reports through secNotice(), not the global notice() bar (whose
// (kind, msg) argument order is reversed from secNotice's (msg, kind) anyway).
function wirePasswordGenerator(btnId, pwId, pw2Id) {
  const btn = $(btnId);
  if (!btn) return;
  btn.addEventListener("click", async () => {
    const pw = genPassword(20);
    $(pwId).value = pw;
    $(pwId).type = "text";
    if (pw2Id) { $(pw2Id).value = pw; $(pw2Id).type = "text"; }
    try {
      await navigator.clipboard.writeText(pw);
      secNotice("Generated password filled in and copied to clipboard.", "ok");
    } catch (e) {
      secNotice("Generated password filled in - copy it now (clipboard access was blocked).", "warn");
    }
  });
}

/* ---------- Tools tab ---------- */

function pill(ok, textOk, textBad, warn) {
  const cls = ok ? "good" : (warn ? "warn" : "bad");
  return '<span class="pill ' + cls + '">' + esc(ok ? textOk : textBad) + "</span>";
}

const FTELNET_CERT_SOURCES = { ftelnet: "its own certificate (certs/ftelnet)", redirect: "the web redirect certificate",
  custom: "the file set in FTELNET_CERT_PATH", none: "no certificate found, so wss:// is refused" };

function renderTools() {
  const h = DATA.health || {};
  const g = h.geoip || {};
  $("#geoip-kv").innerHTML =
    "<div><b>Database</b>" + (g.exists ? esc(fmtBytes(g.sizeBytes)) + ", " + g.ageDays + " day(s) old" : pill(false, "", "not downloaded")) + "</div>" +
    "<div><b>License key</b>" + pill(!!g.licenseKeySet, "set", "not set") + "</div>" +
    "<div><b>Path</b><span class='muted'>" + esc(g.dbPath || "") + "</span></div>";

  const s = h.sshHostKey || {};
  $("#sshkey-kv").innerHTML =
    "<div><b>Host key</b>" + (s.exists ? pill(true, (s.type || "present"), "") : pill(false, "", "not created", true)) + "</div>" +
    (s.fingerprint ? "<div><b>Fingerprint</b><span class='muted'>" + esc(s.fingerprint) + "</span></div>" : "") +
    "<div><b>Path</b><span class='muted'>" + esc(s.path || "") + "</span></div>" +
    "<div><b>SSH_MODE</b><span class='muted'>" + esc(h.sshMode || "off") + "</span></div>";

  const c = h.certs || {};
  const certRow = (label, ci, domain) => {
    if (!ci) return "";
    let v;
    if (!ci.exists) v = pill(false, "", "not present", true);
    else v = esc((ci.selfSigned ? "self-signed" : "CA") + (ci.daysLeft != null ? ", " + ci.daysLeft + "d left" : "")) +
      (ci.subject ? " <span class='muted'>" + esc(ci.subject) + "</span>" : "");
    return "<div><b>" + esc(label) + "</b>" + v + "</div>" +
      "<div><b>&nbsp;&nbsp;domain</b><span class='muted'>" + esc(domain || "(not set)") + "</span></div>";
  };
  $("#cert-kv").innerHTML =
    "<div><b>certbot</b>" + pill(!!h.certbotInstalled, "installed", "not installed (auto-installs on issue)", true) + "</div>" +
    certRow("This editor", c.editor, (h.domains || {}).editor) +
    certRow("Web redirect", c.redirect, (h.domains || {}).redirect) +
    certRow("fTelnet (wss://)", c.ftelnet, (h.domains || {}).ftelnet) +
    (c.ftelnet ? "<div><b>&nbsp;&nbsp;using</b><span class='muted'>" + esc(FTELNET_CERT_SOURCES[c.ftelnet.source] || "") + "</span></div>" : "");

  renderRebootKv(h);
}

// Separate from the rest of renderTools() so the reboot confirmation modal
// can call it again with a freshly-fetched health payload right before an
// admin decides whether to proceed - the card's copy on page load can be
// stale by the time they actually click the button.
function renderRebootKv(h) {
  const kv = $("#reboot-kv");
  if (!kv) return;
  if (!h.rebootEnabled) {
    kv.innerHTML = "<div class='muted'>Disabled. Turn on \\"Allow full server reboot\\" in " +
      "System &rsaquo; Admin access (and restart) to enable this.</div>";
    $("#btn-reboot").disabled = true;
    return;
  }
  $("#btn-reboot").disabled = false;
  const p = h.pm2Startup || {};
  kv.innerHTML =
    "<div><b>pm2 boot service</b>" + pill(!!p.enabled, esc(p.unit || "enabled"), "not found / not enabled", true) + "</div>" +
    "<div><b>&nbsp;&nbsp;running now</b>" + pill(!!p.active, "active", "not active", true) + "</div>" +
    "<div><b>&nbsp;&nbsp;app saved (pm2 save)</b>" +
      (p.appSaved === true ? pill(true, "yes", "")
        : p.appSaved === false ? pill(false, "", "no - run \\"pm2 save\\"", true)
        : "<span class='muted'>could not check</span>") +
    "</div>" +
    "<div><b>Platform</b><span class='muted'>" + esc(h.platform || "") + "</span></div>" +
    (!p.enabled || !p.active
      ? "<div class='notice warn' style='margin-top:8px'>Reboot would be blocked right now - the pm2 " +
        "boot service isn't both enabled and running. Run \\"pm2 startup\\" (follow its printed command) " +
        "and \\"pm2 save\\" on the host first.</div>"
      : "");
}

// Reads a Settings-tab field's current submitted value straight out of DATA
// (not a live API call) - used for cheap "is this feature on" checks that
// don't need to hit the server, like whether to enable the UFW Preview
// button. Returns "" for a disabled/missing/unknown field.
function schemaFieldValue(key) {
  for (const sec of (DATA && DATA.sections) || []) {
    const f = sec.fields.find((f) => f.key === key);
    if (f) return f.enabled ? f.value : "";
  }
  return "";
}

function renderUfwKv() {
  const kv = $("#ufw-kv");
  if (!kv) return;
  const enabled = schemaFieldValue("UFW_ENABLED") === "true";
  $("#ufw-diff-out").classList.add("hidden");
  $("#ufw-log-out").classList.add("hidden");
  if (!enabled) {
    kv.innerHTML = "<div class='muted'>Disabled. Turn on \\"Enable UFW rule management\\" in " +
      "the settings above (and set the Admin SSH port) to use this.</div>";
    $("#btn-ufw-preview").disabled = true;
    $("#btn-ufw-log").disabled = true;
    // Pushed rules can outlive UFW_ENABLED being turned off - still show them.
    refreshUfwBlocks();
    return;
  }
  $("#btn-ufw-preview").disabled = false;
  $("#btn-ufw-log").disabled = false;
  kv.innerHTML = "<div class='muted'>Click Preview to check the current state - this reads live " +
    "from the host, nothing is cached.</div>";
  refreshUfwBlocks();
}

/* ---- kernel block push (ufw-blocks.js) ---- */

function kvLine(label, value) {
  return "<div><b>" + esc(label) + "</b><span>" + esc(value) + "</span></div>";
}

function renderUfwBlocks(d) {
  const kv = $("#ufw-blocks-kv");
  const out = $("#ufw-blocks-out");
  let rows = kvLine("Status", d.enabled ? "On" : "Off");
  if (d.available === false) rows += kvLine("ufw", "not installed");
  else if (d.ufwActive === false) rows += kvLine("ufw", "installed but not enabled");
  if (typeof d.pushedNow === "number") rows += kvLine("Rules in ufw now", String(d.pushedNow));
  if (d.running && d.progress) rows += kvLine("Syncing", d.progress.done + " / " + d.progress.total + " changes");
  const last = d.last;
  if (last) {
    rows += kvLine("Last sync", fmtDate(last.at) + (last.ok ? "" : " (with problems)"));
    if (!last.error) {
      rows += kvLine("Last changes", "+" + last.added + " added, -" + last.removed + " removed");
      rows += kvLine("Wanted", last.desired + " of max " + d.maxRules);
    }
  }
  kv.innerHTML = rows;

  let html = "";
  if (last && last.error) html += "<div class='notice err'>" + esc(last.error) + "</div>";
  if (last && last.errors && last.errors.length) {
    html += "<div class='notice err'>" + last.errors.length + " ufw command(s) failed:<br>" +
      last.errors.map(esc).join("<br>") + "</div>";
  }
  if (last && last.skippedOverCap) {
    html += "<div class='notice warn'>" + last.skippedOverCap + " block(s) not pushed - over the " + d.maxRules +
      "-rule limit. BBSFirewall still blocks them itself; raise Max pushed block rules to push more.</div>";
  }
  if (last && last.skippedIpv6) {
    html += "<div class='notice warn'>" + last.skippedIpv6 + " IPv6 block(s) not pushed - this host's ufw has IPv6 disabled.</div>";
  }
  if (last && last.skippedProtected && last.skippedProtected.length) {
    html += "<div class='notice warn'>Never pushed, to protect your own access:<br>" +
      last.skippedProtected.map((p) => esc(p.source) + " - " + esc(p.reason)).join("<br>") + "</div>";
  }
  if (!d.enabled && d.pushedNow) {
    html += "<div class='notice warn'>Block push is off, but " + d.pushedNow + " previously pushed rule(s) are still " +
      "in ufw and still blocking. Use Remove pushed rules to clear them.</div>";
  }
  out.innerHTML = html;

  $("#btn-ufw-blocks-sync").disabled = !d.enabled || !!d.running;
  $("#btn-ufw-blocks-remove").disabled = !!d.enabled || !d.pushedNow;
}

let ufwBlocksPoll = null;
// Auto-apply status (UFW_AUTO_APPLY), from the same poll as the block push.
function renderUfwAuto(a) {
  const kv = $("#ufw-auto-kv");
  if (!kv) return;
  if (!a || !a.enabled) { kv.innerHTML = kvLine("Auto-apply", "Off"); return; }
  let rows = kvLine("Auto-apply", a.running || a.pending ? "On (applying changes…)" : "On");
  const last = a.last;
  if (!last) rows += kvLine("Last run", "not yet");
  else {
    rows += kvLine("Last run", fmtDate(last.at) + " (" + last.reason + ")");
    rows += kvLine(last.ok ? "Result" : "Not applied", last.message);
  }
  kv.innerHTML = rows;
}

// Kernel connection-rate limit (UFW_RATE_LIMIT_*), from the same poll.
function renderUfwRate(r) {
  const kv = $("#ufw-rate-kv");
  if (!kv) return;
  if (!r || !r.enabled) { kv.innerHTML = kvLine("Kernel rate limit", "Off"); return; }
  let rows = kvLine("Kernel rate limit", r.perMinute + " new connections a minute per address (burst " + r.burst + ") on port " +
    (r.ports.length ? r.ports.join(", ") : "none"));
  const d = r.dropped || {};
  if (d.v4 != null || d.v6 != null) rows += kvLine("Dropped since ufw loaded", (d.v4 || 0) + (d.v6 || 0) + " connection attempts");
  const last = r.last;
  if (r.running) rows += kvLine("Last run", "applying…");
  else if (last) rows += kvLine(last.ok ? "Last run" : "Not applied", fmtDate(last.at) + " (" + last.reason + ")" + (last.ok ? "" : ": " + last.error));
  kv.innerHTML = rows;
}

async function refreshUfwBlocks() {
  const kv = $("#ufw-blocks-kv");
  if (!kv) return;
  if (ufwBlocksPoll) { clearTimeout(ufwBlocksPoll); ufwBlocksPoll = null; }
  try {
    const res = await fetch("api/ufw/blocks", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    const d = await res.json();
    if (!res.ok || d.error) { $("#ufw-blocks-out").innerHTML = "<div class='notice err'>" + esc(d.error || ("HTTP " + res.status)) + "</div>"; return; }
    renderUfwBlocks(d);
    renderUfwAuto(d.autoApply);
    renderUfwRate(d.rateLimit);
    // A first sync of a big blocklist can take a while, and an auto-apply run
    // starts a few seconds after a Save - keep polling until both are done.
    const auto = d.autoApply || {};
    if (d.running || auto.running || auto.pending) ufwBlocksPoll = setTimeout(refreshUfwBlocks, 2000);
  } catch (e) {
    $("#ufw-blocks-out").innerHTML = "<div class='notice err'>Request failed: " + esc(e.message) + "</div>";
  }
}

async function runUfwBlocksSync() {
  $("#btn-ufw-blocks-sync").disabled = true;
  const r = await api("api/ufw/blocks/sync", {});
  const d = r.data || {};
  if (!r.ok) notice("err", d.error || "Sync failed.");
  // The server runs the sync in the background; poll for its progress.
  setTimeout(refreshUfwBlocks, 500);
}

function confirmUfwBlocksRemove() {
  modalOpen(
    '<h3 style="margin-top:0">Remove pushed block rules?</h3>' +
    '<p class="muted">Deletes every <code>bbsfw-auto</code> rule from ufw. Those addresses are still blocked by ' +
    "BBSFirewall itself if they are on the Blocklist - only the kernel-level copy goes away.</p>" +
    '<div class="field"><label for="ufwb-confirm-input">Type <b>REMOVE</b> to confirm</label>' +
    '<input id="ufwb-confirm-input" type="text" autocomplete="off"></div>' +
    '<div id="ufwb-modal-notice"></div>' +
    '<div class="row" style="margin-top:18px;justify-content:flex-end">' +
    '<button id="ufwb-cancel" type="button">Cancel</button>' +
    '<button class="danger" id="ufwb-go" type="button" disabled>Remove</button></div>'
  );
  const input = $("#ufwb-confirm-input");
  const goBtn = $("#ufwb-go");
  input.addEventListener("input", () => { goBtn.disabled = input.value !== "REMOVE"; });
  $("#ufwb-cancel").addEventListener("click", () => ($("#modal-root").innerHTML = ""));
  goBtn.addEventListener("click", async () => {
    goBtn.disabled = true;
    goBtn.textContent = "Removing...";
    const r = await api("api/ufw/blocks/remove", { confirm: input.value });
    const d = r.data || {};
    if (!r.ok || d.error) {
      const mn = $("#ufwb-modal-notice");
      if (mn) mn.innerHTML = '<div class="notice err">' + esc(d.error || "Remove failed.") + "</div>";
      goBtn.disabled = false;
      goBtn.textContent = "Remove";
      return;
    }
    $("#modal-root").innerHTML = "";
    notice(d.ok ? "ok" : "err", "Removed " + d.removed + " rule(s)" +
      (d.errors && d.errors.length ? "; " + d.errors.length + " failed: " + d.errors.join("; ") : "."));
    refreshUfwBlocks();
  });
}

$("#btn-ufw-blocks-refresh").addEventListener("click", refreshUfwBlocks);
$("#btn-ufw-blocks-sync").addEventListener("click", runUfwBlocksSync);
$("#btn-ufw-blocks-remove").addEventListener("click", confirmUfwBlocksRemove);

function ufwRuleLine(r) {
  return "<div class='console' style='margin:0 0 4px;padding:6px 10px'>" +
    esc(r.action) + " " + esc(r.to) + (r.ipv6 ? " (v6)" : "") + " from " + esc(r.from) + "</div>";
}

// Only ever used to decide whether to SHOW the Apply button as enabled - the
// server recomputes everything fresh from live state when Apply is actually
// clicked (see computeUfwState()'s own comment), so a stale value here can't
// cause a stale apply, only a stale button state that a re-click of Preview
// fixes.
let lastUfwHadChanges = false;

async function runUfwPreview() {
  const btn = $("#btn-ufw-preview");
  const applyBtn = $("#btn-ufw-apply");
  const out = $("#ufw-diff-out");
  btn.disabled = true;
  applyBtn.disabled = true;
  lastUfwHadChanges = false;
  out.classList.remove("hidden");
  out.innerHTML = "<div class='muted'>Checking...</div>";
  try {
    const res = await fetch("api/ufw/preview", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    const d = await res.json();
    if (!res.ok || d.error) {
      out.innerHTML = "<div class='notice err'>" + esc(d.error || ("HTTP " + res.status)) + "</div>";
      return;
    }
    const ipv6Note = d.ipv6Supported === false
      ? "<div class='notice warn'>This host's ufw has IPv6 support disabled (IPV6=yes is not set in " +
        "/etc/default/ufw) - IPv6 rules are skipped entirely rather than added and left unenforced.</div>"
      : "";
    if (d.inSync) {
      out.innerHTML = ipv6Note + "<div class='notice ok'>In sync - " + d.current.length + " BBSFirewall-managed rule(s), no changes needed.</div>";
      return;
    }
    let html = ipv6Note;
    if (d.adminRuleOk === false) {
      html += "<div class='notice err'>The admin SSH port (" + esc(d.adminSshPort) +
        ") would end up with NO allow/limit rule - check Trusted Hosts is not empty. Apply is blocked until this is fixed.</div>";
    }
    const lockout = d.sshdLockout || [];
    if (lockout.length) {
      html += "<div class='notice err'>This would remove the only rule for " +
        esc(Array.from(new Set(lockout.map((r) => r.to))).join(", ")) +
        ", where sshd is listening right now. Move sshd to the new admin port first. Apply is blocked until then.</div>";
    } else if (d.sshdPorts === null && d.diff.toRemove.length) {
      html += "<div class='notice warn'>Could not check which ports sshd is listening on (the ss command failed). " +
        "Make sure none of the removals below is the port you manage this server over.</div>";
    }
    html += "<div class='notice warn'>" + (d.diff.toAdd.length + d.diff.toRemove.length) + " change(s) would apply.</div>";
    if (d.diff.toAdd.length) {
      html += "<div style='font-weight:600;margin:8px 0 4px'>Would add</div>" + d.diff.toAdd.map(ufwRuleLine).join("");
    }
    if (d.diff.toRemove.length) {
      html += "<div style='font-weight:600;margin:8px 0 4px'>Would remove</div>" + d.diff.toRemove.map(ufwRuleLine).join("");
    }
    out.innerHTML = html;
    lastUfwHadChanges = d.adminRuleOk !== false && !lockout.length;
    applyBtn.disabled = !lastUfwHadChanges;
  } catch (e) {
    out.innerHTML = "<div class='notice err'>Request failed: " + esc(e.message) + "</div>";
  } finally {
    btn.disabled = false;
  }
}
const btnUfwPreview = $("#btn-ufw-preview");
if (btnUfwPreview) btnUfwPreview.addEventListener("click", runUfwPreview);

function confirmUfwApply() {
  modalOpen(
    '<h3 style="margin-top:0">Apply UFW changes?</h3>' +
    '<p class="muted">This changes the live firewall rules on this host right now. The admin SSH ' +
    "port is protected by a server-side safety check, but review the diff above before confirming - " +
    "this is not reversible with a click.</p>" +
    '<div class="field"><label for="ufw-confirm-input">Type <b>APPLY</b> to confirm</label>' +
    '<input id="ufw-confirm-input" type="text" autocomplete="off"></div>' +
    '<div id="ufw-modal-notice"></div>' +
    '<div class="row" style="margin-top:18px;justify-content:flex-end">' +
    '<button id="ufw-cancel" type="button">Cancel</button>' +
    '<button class="danger" id="ufw-go" type="button" disabled>Apply now</button></div>'
  );
  const input = $("#ufw-confirm-input");
  const goBtn = $("#ufw-go");
  input.addEventListener("input", () => { goBtn.disabled = input.value !== "APPLY"; });
  $("#ufw-cancel").addEventListener("click", () => ($("#modal-root").innerHTML = ""));
  goBtn.addEventListener("click", async () => {
    goBtn.disabled = true;
    const r = await api("api/ufw/apply", { confirm: input.value });
    const d = r.data || {};
    if (!(r.ok && d.ok)) {
      const mn = $("#ufw-modal-notice");
      if (mn) mn.innerHTML = '<div class="notice err">' + esc(d.error || "Apply failed.") + "</div>";
      goBtn.disabled = false;
      return;
    }
    $("#modal-root").innerHTML = "";
    notice("ok", d.applied ? "UFW rules updated." : (d.message || "Nothing to apply."));
    runUfwPreview();
  });
}
/* ---------- installed-file check ---------- */
// Compares this install's files with the signed file list of the release it
// claims to be (GET /api/update/verify). Read-only.
async function runUpdateVerify() {
  const btn = $("#btn-update-verify");
  const out = $("#update-verify-out");
  btn.disabled = true;
  out.innerHTML = '<p class="muted">Checking against the signed release…</p>';
  try {
    const res = await fetch("api/update/verify", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    const d = await res.json().catch(() => ({}));
    if (!res.ok) { out.innerHTML = '<div class="notice err">' + esc(d.error || ("Check failed (HTTP " + res.status + ")")) + "</div>"; return; }
    if (d.ok) {
      out.innerHTML = '<div class="notice ok">All ' + esc(d.checked) + " files of v" + esc(d.version) +
        " match the signed release (" + esc(d.keyName) + " key " + esc(d.keyId) + ").</div>";
      return;
    }
    const list = (label, xs) => (xs && xs.length ? "<p><b>" + esc(label) + ":</b> " + xs.map(esc).join(", ") + "</p>" : "");
    out.innerHTML = '<div class="notice ' + (d.verifiable ? "err" : "warn") + '">' + esc(d.error || "Could not check.") + "</div>" +
      (d.verifiable ? list("Missing", d.missing) + list("Altered", d.changed) : "");
  } catch (e) {
    out.innerHTML = '<div class="notice err">Check failed: ' + esc(e.message) + "</div>";
  } finally {
    btn.disabled = false;
  }
}
$("#btn-update-verify").addEventListener("click", runUpdateVerify);

/* ---------- firewall check ---------- */
// The last /api/ufw/check report (Global Admin only). The Dashboard's
// "Needs attention" list reads its failing checks.
let FWCHECK = null;
let fwCheckRunning = false;
const FW_FIX_LABELS = { "default-deny": "Set default deny", logging: "Turn logging on" };

async function runFwCheck() {
  if (fwCheckRunning) return;
  fwCheckRunning = true;
  const btn = $("#btn-fwcheck");
  btn.disabled = true;
  $("#fwcheck-meta").textContent = "Checking…";
  try {
    const res = await fetch("api/ufw/check", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    const d = await res.json().catch(() => ({}));
    if (!res.ok) { $("#fwcheck-meta").textContent = d.error || ("Check failed (HTTP " + res.status + ")"); return; }
    FWCHECK = d;
    renderFwCheck();
    renderAttention();
  } catch (e) {
    $("#fwcheck-meta").textContent = "Check failed: " + e.message;
  } finally {
    fwCheckRunning = false;
    btn.disabled = false;
  }
}

function fwRuleTable(list, title) {
  if (!list.length) return "";
  const canFix = FWCHECK.managementEnabled;
  return '<h4 style="margin:16px 0 6px">' + esc(title) + "</h4>" +
    '<div class="ltable-wrap"><table class="ltable"><thead><tr><th></th><th>To</th><th>Action</th><th>From</th><th>Why it is listed</th></tr></thead><tbody>' +
    list.map((r) => "<tr><td class='c-on'>" +
      (r.removable && canFix ? '<input type="checkbox" data-fwrule="' + esc(r.key) + '" aria-label="Select rule">' : "") +
      "</td><td class='addr'>" + esc(r.to + (r.ipv6 ? " (v6)" : "")) + "</td><td>" + esc(r.action) +
      "</td><td class='addr'>" + esc(r.from) + "</td><td class='note'>" +
      '<span class="pill ' + (r.level === "bad" ? "bad" : "warn") + '">' + (r.level === "bad" ? "risk" : "check") + "</span> " +
      esc(r.why) + (r.comment ? " (comment: " + esc(r.comment) + ")" : "") + "</td></tr>").join("") +
    "</tbody></table></div>";
}

function renderFwCheck() {
  const d = FWCHECK;
  if (!d) return;
  const bad = d.checks.filter((c) => c.level === "bad").length;
  const warn = d.checks.filter((c) => c.level === "warn").length;
  $("#fwcheck-meta").textContent = bad ? bad + " problem(s), " + warn + " to review"
    : warn ? warn + " item(s) to review" : "All checks pass.";
  const canFix = d.managementEnabled;
  $("#fwcheck-list").innerHTML = d.checks.map((c) => {
    const btn = c.fix && FW_FIX_LABELS[c.fix] && canFix
      ? '<button class="small" type="button" data-fwfix="' + esc(c.fix) + '">' + esc(FW_FIX_LABELS[c.fix]) + "</button>" : "<span></span>";
    const stripe = c.level === "bad" ? "bad" : c.level === "warn" ? "warn" : "";
    return '<li><span class="stripe ' + stripe + '"></span><div><b>' + esc(c.title) + "</b>" +
      (c.detail ? "<p>" + esc(c.detail) + "</p>" : "") + "</div>" + btn + "</li>";
  }).join("");
  const r = d.rules || { managed: [], open: [] };
  const any = r.managed.length + r.open.length > 0;
  $("#fwcheck-rules").innerHTML =
    fwRuleTable(r.managed, "Other rules on ports BBSFirewall manages") +
    fwRuleTable(r.open, "Other ports open to everyone") +
    (any && canFix ? '<div class="row" style="margin-top:10px"><button class="danger" type="button" id="btn-fwcheck-remove" disabled>Remove selected rules</button></div>' : "") +
    (any && !canFix ? '<p class="help muted">Turn on UFW management (UFW_ENABLED) to remove rules from here.</p>' : "");
}

function fwSelectedRules() {
  return Array.from(document.querySelectorAll("#fwcheck-rules input[data-fwrule]:checked")).map((i) => i.dataset.fwrule);
}

function confirmFwFix(action, rules) {
  const what = action === "remove-rules" ? "Remove " + rules.length + " ufw rule(s) from this host?"
    : action === "default-deny" ? "Set ufw to deny incoming traffic by default?" : "Turn ufw logging on (low)?";
  const more = action === "default-deny"
    ? "Every port without an allow rule becomes unreachable at once. The server refuses this if SSH, the admin SSH port or your own access to this editor would be cut off."
    : action === "remove-rules"
      ? "The server refuses this if SSH, the admin SSH port or your own access to this editor would be cut off. A removed rule is not restored automatically."
      : "Blocked packets are written to the host's ufw log (rate-limited).";
  modalOpen(
    '<h3 style="margin-top:0">' + esc(what) + "</h3>" +
    '<p class="muted">' + esc(more) + "</p>" +
    '<div class="field"><label for="fw-confirm-input">Type <b>FIX</b> to confirm</label>' +
    '<input id="fw-confirm-input" type="text" autocomplete="off"></div>' +
    '<div id="fw-modal-notice"></div>' +
    '<div class="row" style="margin-top:18px;justify-content:flex-end">' +
    '<button id="fw-cancel" type="button">Cancel</button>' +
    '<button class="danger" id="fw-go" type="button" disabled>Apply fix</button></div>'
  );
  const input = $("#fw-confirm-input");
  const goBtn = $("#fw-go");
  input.addEventListener("input", () => { goBtn.disabled = input.value !== "FIX"; });
  $("#fw-cancel").addEventListener("click", () => ($("#modal-root").innerHTML = ""));
  goBtn.addEventListener("click", async () => {
    goBtn.disabled = true;
    const r = await api("api/ufw/check/fix", { action, rules, confirm: input.value });
    const d = r.data || {};
    if (!(r.ok && d.ok)) {
      const mn = $("#fw-modal-notice");
      if (mn) mn.innerHTML = '<div class="notice err">' + esc(d.error || "Fix failed.") + "</div>";
      goBtn.disabled = false;
      return;
    }
    $("#modal-root").innerHTML = "";
    notice("ok", d.changes && d.changes.length ? "Done: " + d.changes.join("; ") + "." : "Nothing needed changing.");
    runFwCheck();
  });
}

$("#btn-fwcheck").addEventListener("click", runFwCheck);
$("#tools-ufwcheck-card").addEventListener("click", (e) => {
  const f = e.target.closest && e.target.closest("[data-fwfix]");
  if (f) { confirmFwFix(f.dataset.fwfix, []); return; }
  if (e.target.id === "btn-fwcheck-remove") {
    const sel = fwSelectedRules();
    if (sel.length) confirmFwFix("remove-rules", sel);
  }
});
$("#tools-ufwcheck-card").addEventListener("change", (e) => {
  if (!e.target.dataset || e.target.dataset.fwrule == null) return;
  const b = $("#btn-fwcheck-remove");
  if (b) b.disabled = fwSelectedRules().length === 0;
});

const btnUfwApply = $("#btn-ufw-apply");
if (btnUfwApply) btnUfwApply.addEventListener("click", () => { if (lastUfwHadChanges) confirmUfwApply(); });

async function runUfwLog() {
  const btn = $("#btn-ufw-log");
  const out = $("#ufw-log-out");
  btn.disabled = true;
  out.classList.remove("hidden");
  out.textContent = "Loading...";
  try {
    const res = await fetch("api/ufw/log", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    const d = await res.json();
    if (!res.ok || d.error) {
      out.textContent = d.error || ("HTTP " + res.status);
    } else if (!d.exists) {
      out.textContent = "No /var/log/ufw.log found on this host - nothing logged yet, or ufw logging is off.";
    } else {
      out.textContent = (d.truncated ? "(showing the most recent part only)\\n\\n" : "") + (d.content.trim() || "(empty)");
    }
  } catch (e) {
    out.textContent = "Request failed: " + e.message;
  } finally {
    btn.disabled = false;
  }
}
const btnUfwLog = $("#btn-ufw-log");
if (btnUfwLog) btnUfwLog.addEventListener("click", runUfwLog);

async function runTool(btn, outSel, url, body) {
  const out = $(outSel);
  out.classList.remove("hidden");
  out.textContent = "Working... this can take a minute.";
  document.querySelectorAll(".tool-card button").forEach((b) => (b.disabled = true));
  try {
    const r = await api(url, body);
    const d = r.data || {};
    out.textContent = (d.output || d.error || ("HTTP " + r.status)).trim();
    if (r.ok && d.ok) {
      notice("ok", "Done.");
      await loadHealth();
    } else {
      notice("err", d.error || "Action failed — see the output on this page.");
    }
  } catch (e) {
    out.textContent = "Request failed: " + e.message;
  } finally {
    document.querySelectorAll(".tool-card button").forEach((b) => (b.disabled = false));
  }
}

/* ---------- Updates ---------- */

// Own endpoint (not folded into /api/health) since it calls out to GitHub —
// a slow/unreachable GitHub should never hold up the rest of the Tools tab.
async function loadUpdateInfo() {
  try {
    const res = await fetch("api/update/check", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    // A failed GitHub check (502) still carries the local backups list, so
    // rollback stays available when GitHub is unreachable.
    const d = await res.json().catch(() => null);
    if (!d) return;
    DATA.update = d;
    renderUpdate();
    renderAttention();
  } catch (e) { /* Tools tab just keeps showing its last-known state */ }
}

function renderUpdate() {
  const u = DATA.update;
  const applyBtn = $("#btn-update-apply");
  const note = $("#update-note");
  const notesOut = $("#update-notes-out");
  const backupsWrap = $("#update-backups-wrap");
  const backupsList = $("#update-backups-list");

  if (!u) {
    $("#update-kv").innerHTML = "<div><b>Current version</b><span class='muted'>v" +
      esc((DATA.status || {}).version || "?") + "</span></div>";
    applyBtn.classList.add("hidden");
    note.textContent = "";
    notesOut.classList.add("hidden");
    backupsWrap.classList.add("hidden");
    return;
  }

  $("#update-kv").innerHTML =
    "<div><b>Current version</b><span class='muted'>v" + esc(u.currentVersion || "?") + "</span></div>" +
    "<div><b>Latest release</b>" + (u.error
      ? pill(false, "", "check failed", true)
      : (u.updateAvailable ? pill(false, "", "v" + esc(u.latestVersion) + " available", true) : pill(true, "up to date", ""))) + "</div>";

  if (u.error) {
    note.textContent = "Could not check GitHub: " + u.error;
  } else if (!u.platformSupported) {
    note.textContent = u.updateAvailable
      ? "v" + u.latestVersion + " is available, but self-update is only supported on Linux hosts — update this install manually."
      : "Self-update is only supported on Linux hosts.";
  } else if (!u.tarAvailable) {
    note.textContent = 'The "tar" command was not found on this host — self-update needs it.';
  } else {
    note.textContent = "";
  }

  // Installing a release or restoring a backup is Global Admin only (the
  // server refuses it too).
  const master = isMasterAdmin();
  if (!master) {
    note.textContent = (note.textContent ? note.textContent + " " : "") +
      "Only a Global Admin account can install updates or roll back.";
  }

  const canApply = !!(master && u.updateAvailable && !u.error && u.platformSupported && u.tarAvailable);
  applyBtn.classList.toggle("hidden", !canApply);
  applyBtn.textContent = "Update to v" + (u.latestVersion || "?");

  if (u.releaseNotes) {
    notesOut.textContent = u.releaseNotes.trim();
    notesOut.classList.remove("hidden");
  } else {
    notesOut.classList.add("hidden");
  }

  // Always shown to a Global Admin, so rollback is discoverable before the
  // first update has made a backup.
  const backups = u.backups || [];
  backupsWrap.classList.toggle("hidden", !master);
  if (backups.length) {
    backupsList.innerHTML = backups.map((name) =>
      "<div class='row' style='justify-content:space-between'><span class='muted'>" + esc(name) + "</span>" +
      "<button class='small' data-rollback='" + esc(name) + "'>Roll back to this</button></div>"
    ).join("");
  } else {
    // A <p>, not a <div>: .kv lays out each <div> as a flex label/value row
    // and pads <b> into a label column, which splits a sentence apart.
    backupsList.innerHTML = "<p class='help muted' style='margin:0'>No backups yet. <b>Update now</b> saves a " +
      "backup of the running version first, and it will be listed here with a <b>Roll back to this</b> " +
      "button. Code copied onto the server by hand is not backed up here.</p>";
  }
}

$("#btn-update-check").addEventListener("click", async () => {
  $("#btn-update-check").disabled = true;
  await loadUpdateInfo();
  $("#btn-update-check").disabled = false;
  if (!DATA.update || DATA.update.error) notice("err", (DATA.update && DATA.update.error) || "Could not check for updates.");
  else notice("ok", DATA.update.updateAvailable ? "Update available." : "Up to date.");
});

// Same .modal-bg/.modal pattern (and the same "stay signed in" checkbox) as
// the restart confirmation below — apply/rollback both restart on success.
function confirmUpdateModal(title, warning, actionLabel, onGo) {
  const root = $("#modal-root");
  root.innerHTML =
    '<div class="modal-bg"><div class="modal">' +
    "<h3 style='margin-top:0'>" + esc(title) + "</h3>" +
    "<p class='muted'>" + esc(warning) + "</p>" +
    "<label class='row' style='font-weight:400;gap:8px'>" +
    "<input type='checkbox' id='upd-keep-session' checked style='width:auto'> Stay signed in after restart</label>" +
    "<div class='row' style='margin-top:18px;justify-content:flex-end'>" +
    "<button id='upd-cancel'>Cancel</button>" +
    "<button class='danger' id='upd-go'>" + esc(actionLabel) + "</button></div>" +
    "</div></div>";
  $("#upd-cancel").onclick = () => (root.innerHTML = "");
  $("#upd-go").onclick = () => {
    const keep = $("#upd-keep-session").checked;
    root.innerHTML = "";
    onGo(keep);
  };
}

async function runUpdateAction(url, body, workingMsg) {
  notice("warn", workingMsg);
  document.querySelectorAll(".tool-card button").forEach((b) => (b.disabled = true));
  const r = await api(url, body);
  const d = r.data || {};
  if (!(r.ok && d.ok)) {
    document.querySelectorAll(".tool-card button").forEach((b) => (b.disabled = false));
    notice("err", d.error || "Action failed.");
    await loadUpdateInfo();
    return;
  }
  if (!d.restarting) {
    document.querySelectorAll(".tool-card button").forEach((b) => (b.disabled = false));
    notice("ok", d.message || "Done.");
    await loadUpdateInfo();
    return;
  }
  if (!d.keepSession) {
    notice("ok", d.message || "Restarting — you will be signed out.");
    setTimeout(() => (location.href = "login"), 3000);
    return;
  }
  notice("ok", d.message || "Restarting…");
  waitForReconnect();
}

$("#btn-update-apply").addEventListener("click", () => {
  const u = DATA.update || {};
  confirmUpdateModal(
    "Update BBSFirewall to v" + (u.latestVersion || "?") + "?",
    "Active telnet/SSH connections will drop and the firewall restarts. A backup of the current version is made automatically and restored if anything fails.",
    "Update now",
    (keep) => runUpdateAction("api/update/apply", { keepSession: keep }, "Updating…")
  );
});

$("#update-backups-list").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-rollback]");
  if (!btn) return;
  const name = btn.dataset.rollback;
  confirmUpdateModal(
    "Roll back to " + name + "?",
    "This restores that backup's code, reinstalls its dependencies, and restarts the firewall. Active connections will drop.",
    "Roll back now",
    (keep) => runUpdateAction("api/update/rollback", { backup: name, keepSession: keep }, "Rolling back…")
  );
});

/* ---------- Performance tab ---------- */

function meterClass(pct) { return pct >= 90 ? "meter crit" : pct >= 75 ? "meter warn" : "meter"; }

function statCard(k, v, sub, pct) {
  let m = "";
  if (pct != null) m = '<div class="' + meterClass(pct) + '"><i style="width:' + Math.max(0, Math.min(100, pct)) + '%"></i></div>';
  return '<div class="stat"><div class="k">' + esc(k) + '</div><div class="v">' + esc(v) + "</div>" +
    (sub ? '<div class="sub">' + esc(sub) + "</div>" : "") + m + "</div>";
}

async function refreshPerf() {
  let d;
  try {
    const r = await fetch("api/stats", { headers: { "X-CSRF-Token": CSRF } });
    if (r.status === 401) { location.href = "login"; return; }
    d = await r.json();
  } catch (e) { $("#perf-when").textContent = "stats unavailable: " + e.message; return; }

  const host = d.host || {}; const proc = d.process || {};
  const memUsed = host.memTotalBytes - host.memFreeBytes;
  const memPct = host.memTotalBytes ? Math.round((memUsed / host.memTotalBytes) * 100) : null;
  const cpuPct = host.cpu && host.cpu.percent != null ? host.cpu.percent : null;
  const load1 = (host.loadavg || [])[0];
  const loadPct = host.cpu && host.cpu.cores ? Math.round((load1 / host.cpu.cores) * 100) : null;

  const cards = [
    statCard("CPU", cpuPct == null ? "sampling…" : cpuPct + " %",
      (host.cpu && host.cpu.cores ? host.cpu.cores + " cores" : "") + (host.cpu && host.cpu.model ? " · " + host.cpu.model : ""), cpuPct),
    statCard("Load avg", (host.loadavg || []).join("  "), "1 / 5 / 15 min", loadPct),
    statCard("Memory", fmtBytes(memUsed) + " / " + fmtBytes(host.memTotalBytes), "free " + fmtBytes(host.memFreeBytes), memPct),
    statCard("Process RSS", fmtBytes(proc.rssBytes), "heap " + fmtBytes(proc.heapUsedBytes) + " / " + fmtBytes(proc.heapTotalBytes)),
    statCard("Active connections", d.firewall ? d.firewall.activeTotal : "n/a",
      d.firewall ? ("accepted " + d.firewall.totals.accepted + " · rejected " + d.firewall.totals.rejected) : ""),
    statCard("Uptime", fmtDur(host.procUptimeSec), "host up " + fmtDur(host.osUptimeSec)),
  ];
  if (d.disk) {
    const dPct = d.disk.totalBytes ? Math.round((d.disk.usedBytes / d.disk.totalBytes) * 100) : null;
    cards.push(statCard("Disk", fmtBytes(d.disk.usedBytes) + " / " + fmtBytes(d.disk.totalBytes), "free " + fmtBytes(d.disk.freeBytes), dPct));
  }
  const rate = (d.firewall && d.firewall.rate) || {};
  const cur = rate.current || {}; const max = rate.max || {};
  const curTotal = (cur.fromClient || 0) + (cur.fromBackend || 0);
  const maxTotal = (max.fromClient || 0) + (max.fromBackend || 0);
  cards.push(statCard("Bandwidth", fmtMbit(curTotal),
    "peak " + fmtMbit(maxTotal) + " · avg " + (d.firewall && d.firewall.avgMbit != null ? d.firewall.avgMbit.toFixed(2) + " Mbit/s" : "n/a")));
  if (d.firewall && d.firewall.bytes) {
    cards.push(statCard("Data transferred", fmtBytes((d.firewall.bytes.fromClient || 0) + (d.firewall.bytes.fromBackend || 0)),
      "in " + fmtBytes(d.firewall.bytes.fromClient) + " · out " + fmtBytes(d.firewall.bytes.fromBackend)));
  }
  if (d.folder) {
    cards.push(statCard("Folder size", fmtBytes(d.folder.totalBytes), "BBSFirewall directory, excludes node_modules"));
  }
  if (d.logsBytes != null) {
    cards.push(statCard("Log files", fmtBytes(d.logsBytes), "all rotated per-proxy logs"));
  }
  cards.push(statCard("Node", host.nodeVersion || "?", host.platform || ""));
  $("#perf-grid").innerHTML = cards.join("");

  if (d.network && Object.keys(d.network).length) {
    $("#perf-net").innerHTML = Object.entries(d.network).map(([iface, r]) =>
      "<div><b>" + esc(iface) + "</b>&#8595; " + fmtBytes(r.rxBytesPerSec) + "/s &nbsp; &#8593; " + fmtBytes(r.txBytesPerSec) + "/s</div>"
    ).join("");
  } else {
    $("#perf-net").innerHTML = "<div class='muted'>" + (d.network ? "sampling…" : "per-interface rates need Linux /proc") + "</div>";
  }

  const fw = d.firewall || {}; const ipf = fw.ipfilter || {};
  $("#perf-fw").innerHTML =
    "<div><b>Active total</b>" + (fw.activeTotal != null ? fw.activeTotal : "n/a") + "</div>" +
    "<div><b>By proxy</b><span class='muted'>" + esc(JSON.stringify(fw.active || {})) + "</span></div>" +
    "<div><b>Accepted / rejected</b>" + (fw.totals ? fw.totals.accepted + " / " + fw.totals.rejected : "n/a") + "</div>" +
    "<div><b>Whitelist / blocklist</b>" + (ipf.whitelistSize != null ? ipf.whitelistSize + " / " + ipf.blocklistSize : "n/a") + "</div>" +
    "<div><b>Temp-blocked IPs</b>" + (ipf.temporarilyBlockedIPs != null ? ipf.temporarilyBlockedIPs : "n/a") + "</div>" +
    "<div><b>Tracked IPs</b>" + (ipf.trackedIPs != null ? ipf.trackedIPs : "n/a") + "</div>" +
    "<div><b>Trigger patterns</b>" + (ipf.triggerCount != null ? ipf.triggerCount : "n/a") + "</div>" +
    "<div><b>Auto-blocked (triggers)</b>" + (ipf.autoBlocked != null ? ipf.autoBlocked : "n/a") +
      (fw.totals && fw.totals.triggerBlocks != null ? " (" + fw.totals.triggerBlocks + " hits)" : "") + "</div>";

  $("#perf-when").textContent = "updated " + new Date().toLocaleTimeString();
}

function perfLoop(on) {
  if (perfTimer) { clearInterval(perfTimer); perfTimer = null; }
  if (on) { refreshPerf(); perfTimer = setInterval(refreshPerf, 4000); }
}

/* ---------- Logs tab ---------- */

function fmtDate(iso) {
  if (!iso) return "";
  try { return new Date(iso).toLocaleString(); } catch (e) { return iso; }
}

function fileWord(n) { return n + " file" + (n === 1 ? "" : "s"); }

// Grouping below is purely cosmetic (client-side) — /api/logs still returns one
// flat list. LOG_RETENTION_DAYS can be set far past 30 (up to 3650), so a board
// left running a long time can build up a tail of old files well past the usual
// 30-day window; splitting those into per-month buckets keeps the common case
// (everything within 30 days) looking exactly like a short flat list per type,
// and only grows a "folder" for old files when there's actually a long tail.
const LOG_RECENT_DAYS = 30;

// Reuses the same icon language as the Settings sections (network = telnet,
// terminal = SSH, redirect = web redirect, file = generic/fallback).
const LOG_TYPE_ICONS = { telnet: "network", ssh: "terminal", "ssh-passthrough": "terminal", ftelnet: "network", rlogin: "network", web: "redirect", ufw: "shield" };

// Plain display names for the raw proxy/folder names, same "label by name, not
// filename" convention as the Lists tab sections.
const LOG_TYPE_LABELS = { telnet: "Telnet", ssh: "SSH", "ssh-passthrough": "SSH Passthrough", ftelnet: "fTelnet", rlogin: "RLogin", web: "Web Redirect",
  ufw: "Host Firewall (UFW)", "config-editor": "Config Editor" };
function logTypeLabel(proxy) { return LOG_TYPE_LABELS[proxy] || proxy; }

function monthLabel(monthKey) {
  const [y, m] = monthKey.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, 1)).toLocaleDateString(undefined, { year: "numeric", month: "long", timeZone: "UTC" });
}

function groupLogFiles(files) {
  const cutoff = new Date(Date.now() - LOG_RECENT_DAYS * 86400000).toISOString().slice(0, 10);
  const byProxy = new Map();
  for (const f of files) {
    if (!byProxy.has(f.proxy)) byProxy.set(f.proxy, []);
    byProxy.get(f.proxy).push(f);
  }
  const groups = [];
  for (const [proxy, list] of byProxy) {
    list.sort((a, b) => b.date.localeCompare(a.date));
    const recent = list.filter((f) => f.date >= cutoff);
    const byMonth = new Map();
    for (const f of list) {
      if (f.date >= cutoff) continue;
      const key = f.date.slice(0, 7);
      if (!byMonth.has(key)) byMonth.set(key, []);
      byMonth.get(key).push(f);
    }
    const months = [...byMonth.entries()].sort((a, b) => b[0].localeCompare(a[0]))
      .map(([key, monthFiles]) => ({ label: monthLabel(key), files: monthFiles }));
    groups.push({
      proxy, recent, months,
      count: list.length,
      totalSize: list.reduce((n, f) => n + f.size, 0),
    });
  }
  groups.sort((a, b) => a.proxy.localeCompare(b.proxy));
  return groups;
}

function logRow(f) {
  return '<tr><td title="' + esc(f.file) + '">' + esc(f.file) + "</td><td>" + esc(fmtBytes(f.size)) + "</td><td>" + esc(fmtDate(f.mtime)) + '</td><td class="c-act">' +
    '<button class="small" data-log-view data-proxy="' + esc(f.proxy) + '" data-file="' + esc(f.file) + '">View</button> ' +
    '<button class="small" data-log-dl data-proxy="' + esc(f.proxy) + '" data-file="' + esc(f.file) + '">Download</button>' +
    // Deleting logs is Global Admin only (the server refuses it too).
    (isMasterAdmin() ? ' <button class="small danger" data-log-del data-proxy="' + esc(f.proxy) + '" data-file="' + esc(f.file) + '">Delete</button>' : "") +
    "</td></tr>";
}

function logTable(list) {
  if (!list.length) return "";
  return '<div class="logtable-wrap"><table class="logtable logfiles">' +
    '<colgroup><col class="c-file"><col class="c-size"><col class="c-mod"><col class="c-act"></colgroup>' +
    "<thead><tr><th>File</th><th>Size</th><th>Modified</th><th></th></tr></thead>" +
    "<tbody>" + list.map(logRow).join("") + "</tbody></table></div>";
}

function renderLogsTable(files) {
  if (!files.length) {
    $("#logs-table").innerHTML = '<div class="muted">No log files found.</div>';
    return;
  }
  const groups = groupLogFiles(files);
  $("#logs-table").innerHTML = groups.map((g) => {
    const icon = ICONS[LOG_TYPE_ICONS[g.proxy]] || ICONS.file;
    const monthsHtml = g.months.map((m) =>
      '<details class="sec-sub">' +
        "<summary>" + esc(m.label) + '<span class="sec-count">' + fileWord(m.files.length) + "</span></summary>" +
        '<div class="sec-body">' + logTable(m.files) + "</div>" +
      "</details>"
    ).join("");
    return '<details class="sec" open>' +
      "<summary>" + icon + esc(logTypeLabel(g.proxy)) +
      '<span class="sec-count">' + fileWord(g.count) + " · " + esc(fmtBytes(g.totalSize)) + "</span>" +
      "</summary>" +
      '<div class="sec-body">' +
        (g.recent.length ? logTable(g.recent) : '<div class="muted">No files in the last ' + LOG_RECENT_DAYS + ' days.</div>') +
        (g.months.length ? '<div class="log-older-label">Older than ' + LOG_RECENT_DAYS + ' days</div>' + monthsHtml : "") +
      "</div>" +
    "</details>";
  }).join("");
}

async function refreshLogs() {
  $("#logs-table").innerHTML = '<div class="muted">Loading…</div>';
  let r, d;
  try {
    r = await fetch("api/logs", { headers: { "X-CSRF-Token": CSRF } });
    if (r.status === 401) { location.href = "login"; return; }
    d = await r.json();
  } catch (e) {
    $("#logs-table").innerHTML = '<div class="notice err">' + esc(e.message) + "</div>";
    return;
  }
  if (!r.ok) {
    $("#logs-table").innerHTML = '<div class="notice err">' + esc(d.error || "Failed to load logs.") + "</div>";
    return;
  }
  const files = d.files || [];
  const types = new Set(files.map((f) => f.proxy)).size;
  const totalSize = files.reduce((n, f) => n + f.size, 0);
  const stats = files.length ? " — " + types + " type" + (types === 1 ? "" : "s") + " · " +
    fileWord(files.length) + " · " + fmtBytes(totalSize) + " total" : "";
  $("#logs-note").textContent = (d.enabled
    ? "Directory: " + d.dir
    : "File logging is currently off (LOG_FILE_ENABLED in Settings) — no new files are being written. Existing files below can still be viewed or deleted.")
    + stats;
  renderLogsTable(files);
  fillLogSearchTypes(files);
  $("#logs-download-all").classList.toggle("hidden", !files.length);
}

function fillLogSearchTypes(files) {
  const sel = $("#logsearch-proxy");
  const current = sel.value;
  const types = [...new Set(files.map((f) => f.proxy))].sort();
  sel.innerHTML = '<option value="">All</option>' +
    types.map((t) => '<option value="' + esc(t) + '">' + esc(logTypeLabel(t)) + "</option>").join("");
  if (types.includes(current)) sel.value = current;
}

/* ---- search + filter (shared query syntax with file-logger.js parseQuery) ---- */

// No backslash escapes anywhere in this block (character loop instead of a
// regex, fromCharCode instead of escape sequences): this client code is emitted through a
// template literal, where escapes are easy to silently corrupt.
const NL = String.fromCharCode(10);
const TAB = String.fromCharCode(9);
function isSpace(ch) { return ch === " " || ch === TAB; }
function parseLogQuery(q) {
  const include = [];
  const exclude = [];
  const str = String(q || "");
  let i = 0;
  while (i < str.length) {
    while (i < str.length && isSpace(str[i])) i++;
    if (i >= str.length) break;
    let neg = false;
    if (str[i] === "-" && i + 1 < str.length && !isSpace(str[i + 1])) { neg = true; i++; }
    let term;
    if (str[i] === '"') {
      const end = str.indexOf('"', i + 1);
      term = end === -1 ? str.slice(i + 1) : str.slice(i + 1, end);
      i = end === -1 ? str.length : end + 1;
    } else {
      const start = i;
      while (i < str.length && !isSpace(str[i])) i++;
      term = str.slice(start, i);
    }
    term = term.toLowerCase();
    if (term) (neg ? exclude : include).push(term);
  }
  return { include, exclude };
}

function logLineMatches(line, parsed) {
  const lower = line.toLowerCase();
  for (const t of parsed.include) if (!lower.includes(t)) return false;
  for (const t of parsed.exclude) if (lower.includes(t)) return false;
  return true;
}

// Escape-then-mark without ever running the terms as a pattern: find every
// case-insensitive occurrence, merge overlaps, escape each piece separately.
function highlightTerms(text, terms) {
  const lower = text.toLowerCase();
  const ranges = [];
  for (const t of terms) {
    if (!t) continue;
    let at = lower.indexOf(t);
    while (at !== -1) { ranges.push([at, at + t.length]); at = lower.indexOf(t, at + t.length); }
  }
  if (!ranges.length) return esc(text);
  ranges.sort((a, b) => a[0] - b[0]);
  const merged = [ranges[0].slice()];
  for (const r of ranges.slice(1)) {
    const last = merged[merged.length - 1];
    if (r[0] <= last[1]) last[1] = Math.max(last[1], r[1]); else merged.push(r.slice());
  }
  let out = "";
  let pos = 0;
  for (const [a, b] of merged) {
    out += esc(text.slice(pos, a)) + '<mark class="loghl">' + esc(text.slice(a, b)) + "</mark>";
    pos = b;
  }
  return out + esc(text.slice(pos));
}

/* ---- file viewer: paged (Load older/newer), live Follow, jump to a line ---- */

const LOG_LEVELS = ["BLOCKED", "ERROR", "WARN", "CONNECTION", "INFO", "DEBUG"];
const LOG_VIEW_MAX_LINES = 60000; // past this, Download is the better tool
const LOG_FOLLOW_MS = 3000;

// One open file. lines[i] = { n: line number or null, text }.
let LV = null;
let lvFollowTimer = null;
let lvHiddenLevels = new Set();

// "[2026-09-28T01:00:00.000Z] [BLOCKED] msg" -> "BLOCKED" (or "" if not shaped like ours).
function lineLevel(text) {
  const a = text.indexOf("] [");
  if (a === -1 || a > 40) return "";
  const b = text.indexOf("]", a + 3);
  return b === -1 ? "" : text.slice(a + 3, b);
}

function splitLines(content) {
  const arr = (content || "").split(NL);
  if (arr.length && arr[arr.length - 1] === "") arr.pop();
  return arr;
}

function toLineObjs(content, firstLine) {
  return splitLines(content).map((text, i) => ({ n: firstLine ? firstLine + i : null, text }));
}

function renderLevelChips() {
  $("#logs-view-levels").innerHTML = LOG_LEVELS.map((lv) =>
    '<label class="lv-chip lv-' + lv + '"><input type="checkbox" data-lv-level="' + lv + '"' +
    (lvHiddenLevels.has(lv) ? "" : " checked") + "> " + lv.charAt(0) + lv.slice(1).toLowerCase() + "</label>"
  ).join("");
}

function renderLogView(opts) {
  const el = $("#logs-view-content");
  if (!LV) { el.innerHTML = ""; return; }
  const parsed = parseLogQuery($("#logs-view-filter").value);
  const terms = parsed.include.concat(LV.terms || []);
  const filtering = parsed.include.length || parsed.exclude.length || lvHiddenLevels.size;
  const shown = LV.lines.filter((l) => {
    const lvl = lineLevel(l.text);
    if (lvl && lvHiddenLevels.has(lvl)) return false;
    return !(parsed.include.length || parsed.exclude.length) || logLineMatches(l.text, parsed);
  });
  const wasAtBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - 20;
  const prevHeight = el.scrollHeight;
  const prevTop = el.scrollTop;
  el.innerHTML = shown.length
    ? shown.map((l) => {
        const lvl = lineLevel(l.text);
        const target = LV.targetLine && l.n === LV.targetLine;
        return '<div class="lv-row' + (lvl ? " lv-" + esc(lvl) : "") + (target ? " lv-target" : "") + '"' +
          (target ? ' id="lv-target-row"' : "") + '><span class="lv-n">' + (l.n || "") + '</span><span class="lv-t">' +
          highlightTerms(l.text, terms) + "</span></div>";
      }).join("")
    : '<div class="lv-row"><span class="lv-t muted">' + (LV.lines.length ? "No lines match." : "(empty)") + "</span></div>";
  $("#logs-view-count").textContent = filtering
    ? shown.length + " of " + LV.lines.length + " lines"
    : LV.lines.length + " lines";
  $("#logs-view-older-wrap").classList.toggle("hidden", LV.atStart || LV.lines.length >= LOG_VIEW_MAX_LINES);
  $("#logs-view-newer-wrap").classList.toggle("hidden", LV.end >= LV.size || $("#logs-view-follow").checked);

  const how = (opts && opts.scroll) || "";
  if (how === "target") {
    const row = $("#lv-target-row");
    if (row) el.scrollTop = row.offsetTop - el.clientHeight / 2;
  } else if (how === "bottom" || (how === "follow" && wasAtBottom)) {
    el.scrollTop = el.scrollHeight;
  } else if (how === "keep-after-prepend") {
    el.scrollTop = prevTop + (el.scrollHeight - prevHeight);
  }
}

function updateLogViewMeta() {
  if (!LV) return;
  let m = fmtBytes(LV.size);
  if (!LV.atStart || LV.end < LV.size) m += " — showing part of the file (" + fmtBytes(LV.end - LV.start) + ")";
  if (LV.lines.length >= LOG_VIEW_MAX_LINES) m += " — use Download for the rest";
  $("#logs-view-meta").textContent = m;
}

async function fetchLogView(params) {
  const r = await fetch("api/logs/view?proxy=" + encodeURIComponent(LV.proxy) + "&file=" + encodeURIComponent(LV.file) + params,
    { headers: { "X-CSRF-Token": CSRF } });
  if (r.status === 401) { location.href = "login"; throw new Error("signed out"); }
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || ("HTTP " + r.status));
  return d;
}

function stopFollow() {
  if (lvFollowTimer) { clearTimeout(lvFollowTimer); lvFollowTimer = null; }
}

async function followTick() {
  lvFollowTimer = null;
  if (!LV || !$("#logs-view-follow").checked || $("#logs-view-card").classList.contains("hidden")) return;
  const mine = LV;
  try {
    const d = await fetchLogView("&after=" + LV.end);
    if (LV !== mine) return;
    if (d.reset) { await viewLogFile(LV.proxy, LV.file); return; }
    LV.size = d.size;
    if (d.content) {
      const lastN = LV.lines.length ? LV.lines[LV.lines.length - 1].n : null;
      LV.lines = LV.lines.concat(toLineObjs(d.content, lastN ? lastN + 1 : null));
      LV.end = d.end;
      if (LV.lines.length > LOG_VIEW_MAX_LINES) {
        LV.lines = LV.lines.slice(LV.lines.length - LOG_VIEW_MAX_LINES);
        LV.atStart = false; // older lines were dropped from view
      }
      renderLogView({ scroll: "follow" });
      updateLogViewMeta();
    }
  } catch (e) {
    $("#logs-view-meta").textContent = "Follow paused: " + e.message;
    $("#logs-view-follow").checked = false;
    return;
  }
  lvFollowTimer = setTimeout(followTick, LOG_FOLLOW_MS);
}

async function loadOlderLogLines() {
  if (!LV || LV.atStart) return;
  const btn = $("#logs-view-older");
  btn.disabled = true;
  try {
    const d = await fetchLogView("&before=" + LV.start);
    LV.lines = toLineObjs(d.content, d.firstLine).concat(LV.lines);
    LV.start = d.start;
    LV.atStart = d.atStart;
    renderLogView({ scroll: "keep-after-prepend" });
    updateLogViewMeta();
  } catch (e) {
    notice("err", "Could not load older lines: " + e.message);
  } finally {
    btn.disabled = false;
  }
}

async function loadNewerLogLines() {
  if (!LV || LV.end >= LV.size) return;
  const btn = $("#logs-view-newer");
  btn.disabled = true;
  try {
    const d = await fetchLogView("&after=" + LV.end);
    const lastN = LV.lines.length ? LV.lines[LV.lines.length - 1].n : null;
    LV.lines = LV.lines.concat(toLineObjs(d.content, lastN ? lastN + 1 : null));
    LV.end = d.end;
    LV.size = d.size;
    renderLogView();
    updateLogViewMeta();
  } catch (e) {
    notice("err", "Could not load newer lines: " + e.message);
  } finally {
    btn.disabled = false;
  }
}

function downloadLogFile(proxy, file) {
  // An attachment response downloads without navigating away from the page.
  location.href = "api/logs/download?proxy=" + encodeURIComponent(proxy) + "&file=" + encodeURIComponent(file);
}

function saveTextAs(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

let lastSearchResult = null;

async function runLogSearch() {
  const params = new URLSearchParams();
  const q = $("#logsearch-q").value.trim();
  if (q) params.set("q", q);
  for (const [k, sel] of [["proxy", "#logsearch-proxy"], ["level", "#logsearch-level"], ["from", "#logsearch-from"], ["to", "#logsearch-to"]]) {
    if ($(sel).value) params.set(k, $(sel).value);
  }
  const out = $("#logsearch-out");
  const meta = $("#logsearch-meta");
  const btn = $("#logsearch-go");
  btn.disabled = true;
  meta.textContent = "Searching…";
  out.classList.add("hidden");
  try {
    const r = await fetch("api/logs/search?" + params.toString(), { headers: { "X-CSRF-Token": CSRF } });
    if (r.status === 401) { location.href = "login"; return; }
    const d = await r.json();
    if (!r.ok) { meta.innerHTML = '<span class="notice err">' + esc(d.error || ("HTTP " + r.status)) + "</span>"; return; }
    let m = (d.limitReached ? "Showing the newest " + d.matches.length + " matches (limit " + d.limit + ") — narrow the search to see older ones. "
      : d.matches.length + " match" + (d.matches.length === 1 ? "" : "es") + ". ") +
      "Searched " + d.filesScanned + " of " + fileWord(d.filesTotal) + " (" + fmtBytes(d.bytesScanned) + ") in " + (d.ms / 1000).toFixed(1) + "s.";
    if (d.bytesCapReached) m += " Stopped at the per-search size cap — add a date range or type to reach older files.";
    meta.textContent = m;
    lastSearchResult = d.matches.length ? { q, matches: d.matches } : null;
    $("#logsearch-download").classList.toggle("hidden", !lastSearchResult);
    if (!d.matches.length) return;
    const terms = (d.terms && d.terms.include) || [];
    out.innerHTML = d.matches.map((h) =>
      '<div class="logsearch-hit"><span class="logsearch-src" data-log-open data-proxy="' + esc(h.proxy) + '" data-file="' + esc(h.file) + '" data-line="' + h.line + '">' +
      esc(h.file) + ":" + h.line + "</span>" + highlightTerms(h.text, terms) + "</div>"
    ).join("");
    out.classList.remove("hidden");
  } catch (e) {
    meta.textContent = "Request failed: " + e.message;
  } finally {
    btn.disabled = false;
  }
}

// opts.line: open a window around that line (a search hit) instead of the
// file's tail; opts.terms: extra words to highlight (the search's terms).
async function viewLogFile(proxy, file, opts) {
  stopFollow();
  const o = opts || {};
  $("#logs-view-card").classList.remove("hidden");
  $("#logs-view-title").textContent = proxy + "/" + file;
  $("#logs-view-meta").textContent = "Loading…";
  $("#logs-view-count").textContent = "";
  $("#logs-view-follow").checked = false;
  // Follow only makes sense on the file still being written (today, UTC).
  const today = new Date().toISOString().slice(0, 10);
  $("#logs-view-follow-wrap").classList.toggle("hidden", file.indexOf(today) === -1);
  renderLevelChips();
  LV = { proxy, file, lines: [], start: 0, end: 0, size: 0, atStart: true, targetLine: o.line || null, terms: o.terms || [] };
  const mine = LV;
  renderLogView();
  try {
    const d = await fetchLogView(o.line ? "&line=" + o.line : "");
    if (LV !== mine) return; // another file was opened meanwhile
    LV.lines = toLineObjs(d.content, d.firstLine);
    LV.start = d.start;
    LV.end = d.end;
    LV.size = d.size;
    LV.atStart = d.atStart;
    renderLogView({ scroll: o.line ? "target" : "bottom" });
    updateLogViewMeta();
  } catch (e) {
    if (LV === mine) $("#logs-view-meta").textContent = "Request failed: " + e.message;
  }
}

function confirmDeleteLog(proxy, file) {
  const root = $("#modal-root");
  root.innerHTML =
    '<div class="modal-bg"><div class="modal">' +
    "<h3 style='margin-top:0'>Delete log file?</h3>" +
    "<p class='muted'>" + esc(proxy + "/" + file) + " will be permanently deleted. This cannot be undone.</p>" +
    "<div class='row' style='margin-top:18px;justify-content:flex-end'>" +
    "<button id='logdel-cancel'>Cancel</button>" +
    "<button class='danger' id='logdel-go'>Delete</button></div>" +
    "</div></div>";
  $("#logdel-cancel").onclick = () => (root.innerHTML = "");
  $("#logdel-go").onclick = async () => {
    root.innerHTML = "";
    const r = await api("api/logs/delete", { proxy, file });
    const d = r.data || {};
    if (r.ok && d.ok) {
      notice("ok", "Deleted " + proxy + "/" + file + ".");
      if ($("#logs-view-title").textContent === proxy + "/" + file) { stopFollow(); LV = null; $("#logs-view-card").classList.add("hidden"); }
      refreshLogs();
    } else {
      notice("err", d.error || "Delete failed.");
    }
  };
}

document.addEventListener("click", (e) => {
  const v = e.target.closest && e.target.closest("[data-log-view]");
  if (v) { $("#logs-view-filter").value = ""; viewLogFile(v.dataset.proxy, v.dataset.file); return; }
  const dl = e.target.closest && e.target.closest("[data-log-dl]");
  if (dl) { downloadLogFile(dl.dataset.proxy, dl.dataset.file); return; }
  const o = e.target.closest && e.target.closest("[data-log-open]");
  if (o) {
    // Open AT the hit with context around it; the search words stay
    // highlighted but nothing is filtered out, so the surrounding lines show.
    $("#logs-view-filter").value = "";
    const terms = parseLogQuery($("#logsearch-q").value).include;
    $("#logs-view-card").scrollIntoView({ behavior: "smooth" });
    viewLogFile(o.dataset.proxy, o.dataset.file, { line: parseInt(o.dataset.line, 10), terms });
    return;
  }
  const del = e.target.closest && e.target.closest("[data-log-del]");
  if (del) confirmDeleteLog(del.dataset.proxy, del.dataset.file);
});

/* ---------- shared ---------- */

function collect() {
  const env = {};
  document.querySelectorAll("#tab-settings [data-key], #pages [data-key]").forEach((ctrl) => {
    const key = ctrl.dataset.key;
    const cb = document.getElementById("en_" + key);
    env[key] = { value: ctrl.value, enabled: cb ? cb.checked : true, required: !cb };
  });
  return {
    env,
    files: {
      whitelist: $("#ta-whitelist").value,
      blocklist: $("#ta-blocklist").value,
      trustedhosts: $("#ta-trustedhosts").value,
      triggers: $("#ta-triggers").value,
      apihosts: $("#ta-apihosts").value,
      statushosts: $("#ta-statushosts").value,
    },
    // Each list as this page loaded it: the server only rewrites the lists
    // that were edited, and keeps lines added on disk since (auto-blocks).
    filesBase: Object.fromEntries(Object.entries(DATA.files || {}).map(([k, v]) => [k, v.content || ""])),
    // Additional listeners, and listeners.json as this page loaded it (the
    // server refuses the save if the file changed on disk since).
    listeners: listenerPayload(),
    listenersBase: (DATA.listeners && DATA.listeners.base) || "",
  };
}

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: JSON.stringify(body || {}),
  });
  let data = null;
  try { data = await res.json(); } catch (e) {}
  return { ok: res.ok, status: res.status, data };
}

// /api/health is served separately from /api/config: it's the one endpoint
// that shells out (ssh-keygen / openssl / certbot) to build the Tools tab's
// data, and bundling it into /api/config used to hold up the Settings
// sections and the header version behind however long those probes took.
async function loadHealth() {
  try {
    const res = await fetch("api/health", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    if (!res.ok) return;
    DATA.health = await res.json();
    renderTools();
    renderAttention();
  } catch (e) { /* Tools tab just keeps showing its last-known state */ }
}

// Retries instead of failing once: right after a restart the page can load
// while the old process is still exiting, so the first /api/config can be
// refused or cut off — which used to leave an empty page (no settings, no
// version) until a manual reload.
const LOAD_MAX_ATTEMPTS = 8;

// fetch() with a time limit. A request on a connection to a process that has
// already exited can hang for most of a minute when the host firewall drops
// packets for closed connections; aborting it also discards that connection,
// so the next attempt opens a fresh one.
async function fetchWithTimeout(url, opts, ms) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, Object.assign({}, opts, { signal: ctrl.signal }));
  } finally {
    clearTimeout(timer);
  }
}

async function load(attempt) {
  const n = attempt || 1;
  let data = null;
  let why = "";
  try {
    const res = await fetchWithTimeout("api/config", { headers: { "X-CSRF-Token": CSRF }, cache: "no-store" }, 8000);
    if (res.status === 401) { location.href = "login"; return; }
    if (res.ok) data = await res.json(); else why = "HTTP " + res.status;
  } catch (e) {
    why = e.message;
  }
  if (!data) {
    if (n < LOAD_MAX_ATTEMPTS) {
      notice("warn", "Waiting for the firewall to answer…");
      setTimeout(() => load(n + 1), Math.min(750 * n, 4000));
    } else {
      notice("err", "Could not load settings (" + why + "). Reload the page to try again.");
    }
    return;
  }
  if (n > 1) notice("ok", "Connected.");
  DATA = data;
  // Version first, so a render problem below can never also hide which build this is.
  const st0 = DATA.status || {};
  $("#hdr-ver").textContent = "v" + (st0.version || "?");
  renderSettings();
  renderFiles();
  renderTools();
  resetListeners();
  const st = DATA.status || {};
  $("#hdr-ver").textContent = "v" + (st.version || "?");
  $("#statline").textContent = "BBSFirewall v" + (st.version || "?") + " · pid " + st.pid +
    " · uptime " + st.uptimeHuman +
    " · pm2: " + (st.pm2 ? "available" : "not detected") + " · .env: " + st.envPath;
  updateAddIpButtons();
  $("#tools-reboot-card").classList.toggle("hidden", st.role !== "master_admin");
  $("#tools-ufw-card").classList.toggle("hidden", st.role !== "master_admin");
  $("#tools-ufwcheck-card").classList.toggle("hidden", st.role !== "master_admin");
  if (st.role === "master_admin" && !FWCHECK) runFwCheck(); // feeds the Dashboard too
  $("#btn-sshkey").disabled = st.role !== "master_admin";
  $("#btn-update-verify").disabled = st.role !== "master_admin";
  $("#sshkey-master-note").classList.toggle("hidden", st.role === "master_admin");
  renderUfwKv();
  renderUpdate();
  BASELINE = snapshotForm();
  updateDirty();
  if (currentPage === "dashboard") refreshDash();
  loadHealth(); // don't await — Tools-tab data can arrive after the rest of the page
  loadUpdateInfo(); // same — hits GitHub, must not hold up the rest of the page
}

/* ---------- unsaved changes ---------- */
// The form as last loaded or saved. Every edit is compared against it, so
// typing a value back to what it was clears the warning too.
let BASELINE = null;
let DIRTY_PAGES = new Set();
const LIST_LABELS = { whitelist: "Whitelist", blocklist: "Blocklist", trustedhosts: "Trusted Hosts", triggers: "Triggers",
  apihosts: "API Trusted Hosts", statushosts: "Status Endpoint Trusted Hosts" };

function snapshotForm() {
  const c = collect();
  return { env: c.env, files: c.files, listeners: JSON.stringify(LST) };
}

function pageOfSection(name) {
  const p = PAGES.find((x) => x.slots.includes("settings:" + name));
  return p ? p.id : "other";
}
function pageOfList(name) {
  const p = PAGES.find((x) => x.slots.includes("list:" + name));
  return p ? p.id : "other";
}

function pendingChanges() {
  if (!BASELINE || !DATA) return [];
  const now = snapshotForm();
  const out = [];
  for (const sec of DATA.sections || []) {
    for (const f of sec.fields) {
      const a = BASELINE.env[f.key];
      const b = now.env[f.key];
      if (!a || !b) continue;
      if (a.value !== b.value || a.enabled !== b.enabled) out.push({ label: f.label, page: pageOfSection(sec.name) });
    }
  }
  for (const n of Object.keys(now.files)) {
    if (now.files[n] !== BASELINE.files[n]) out.push({ label: LIST_LABELS[n] || n, page: pageOfList(n) });
  }
  if (now.listeners !== BASELINE.listeners) out.push({ label: "Additional listeners", page: "listeners" });
  return out;
}

let dirtyQueued = false;
function updateDirty() {
  dirtyQueued = false;
  const ch = pendingChanges();
  DIRTY_PAGES = new Set(ch.map((c) => c.page));
  const bar = $(".bar");
  bar.classList.toggle("dirty", ch.length > 0);
  $("#btn-discard").classList.toggle("hidden", ch.length === 0);
  $("#bar-changes").textContent = ch.length === 0 ? "No unsaved changes"
    : ch.length + (ch.length === 1 ? " unsaved change: " : " unsaved changes: ") + ch.map((c) => c.label).join(", ");
  $("#bar-changes").title = ch.map((c) => c.label).join(", ");
  renderNav();
}
function queueDirty() {
  if (dirtyQueued) return;
  dirtyQueued = true;
  setTimeout(updateDirty, 0);
}
document.addEventListener("input", (e) => { if (e.target.closest && e.target.closest("#pages")) queueDirty(); });
document.addEventListener("change", (e) => { if (e.target.closest && e.target.closest("#pages")) queueDirty(); });

$("#btn-discard").addEventListener("click", () => {
  if (!DATA) return;
  renderSettings();
  renderFiles();
  resetListeners();
  updateAddIpButtons();
  updateDirty();
  notice("ok", "Changes discarded.");
});

window.addEventListener("beforeunload", (e) => {
  if (pendingChanges().length) { e.preventDefault(); e.returnValue = ""; }
});

/* ---------- address lists as tables ---------- */
// The textarea stays the single source of truth (Save sends it as before);
// the table is a view of it. Remove and Add edit the text and fire "input",
// so the trusted-host checks and the unsaved-changes bar see the change.
const TABLE_LISTS = ["whitelist", "blocklist", "trustedhosts", "apihosts", "statushosts"];
const LIST_ROW_LIMIT = 300;
const LIST_MODE_KEY = "bbsfw-list-text";

function listTextModes() {
  try { return new Set(JSON.parse(localStorage.getItem(LIST_MODE_KEY) || "[]")); } catch (e) { return new Set(); }
}
function saveListTextModes(set) {
  try { localStorage.setItem(LIST_MODE_KEY, JSON.stringify(Array.from(set))); } catch (e) { /* per-viewer convenience only */ }
}

function parseListLines(text) {
  return text.split(NL).map((raw, i) => {
    const hash = raw.indexOf("#");
    const addr = (hash === -1 ? raw : raw.slice(0, hash)).trim();
    const note = hash === -1 ? "" : raw.slice(hash + 1).trim();
    return { i, addr, note };
  }).filter((r) => r.addr);
}

function ensureListTools(n) {
  const ta = $("#ta-" + n);
  if (!ta || $("#lt-" + n)) return;
  const box = el("div");
  box.id = "lt-" + n;
  box.innerHTML =
    '<div class="ltools">' +
      '<input type="text" id="lt-filter-' + n + '" placeholder="Filter" aria-label="Filter ' + esc(LIST_LABELS[n]) + '">' +
      '<button class="small" type="button" data-list-text="' + n + '">Edit as text</button>' +
    "</div>" +
    '<div class="ltools lt-add">' +
      '<input type="text" id="lt-addr-' + n + '" placeholder="IP or CIDR, e.g. 203.0.113.0/24" aria-label="Address to add">' +
      '<input type="text" class="grow" id="lt-note-' + n + '" placeholder="Note (optional)" aria-label="Note">' +
      '<button class="small" type="button" data-list-add="' + n + '">Add</button>' +
    "</div>" +
    '<div class="ltable-wrap"><table class="ltable"><thead><tr><th>Address</th><th>Note</th><th></th></tr></thead>' +
      '<tbody id="lt-body-' + n + '"></tbody></table></div>' +
    '<p class="lmeta" id="lt-meta-' + n + '"></p>';
  ta.parentNode.insertBefore(box, ta);
  $("#lt-filter-" + n).addEventListener("input", () => renderListTable(n));
  $("#lt-addr-" + n).addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addListEntry(n); } });
  $("#lt-note-" + n).addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addListEntry(n); } });
  ta.addEventListener("input", () => renderListTable(n));
}

function renderListTables() {
  for (const n of TABLE_LISTS) { ensureListTools(n); renderListTable(n); }
}

function renderListTable(n) {
  const ta = $("#ta-" + n);
  const body = $("#lt-body-" + n);
  if (!ta || !body) return;
  const textMode = listTextModes().has(n);
  const readOnly = ta.readOnly;
  $("#lt-" + n).querySelector(".ltable-wrap").classList.toggle("hidden", textMode);
  $("#lt-" + n).querySelector(".lt-add").classList.toggle("hidden", textMode || readOnly);
  $("#lt-filter-" + n).classList.toggle("hidden", textMode);
  ta.classList.toggle("hidden", !textMode);
  $("#lt-" + n).querySelector("[data-list-text]").textContent = textMode ? "Show as table" : "Edit as text";
  const meta = $("#lt-meta-" + n);
  if (textMode) { meta.textContent = ""; return; }

  const rows = parseListLines(ta.value);
  const f = $("#lt-filter-" + n).value.trim().toLowerCase();
  const shown = f ? rows.filter((r) => (r.addr + " " + r.note).toLowerCase().includes(f)) : rows;
  body.innerHTML = shown.slice(0, LIST_ROW_LIMIT).map((r) =>
    "<tr><td class='addr'>" + esc(r.addr) + "</td><td class='note'>" + esc(r.note) + "</td><td class='act'>" +
    (readOnly ? "" : "<button class='small' type='button' data-list-del='" + n + "' data-line='" + r.i + "'>Remove</button>") +
    "</td></tr>").join("") ||
    "<tr><td colspan='3' class='muted'>" + (rows.length ? "No entries match the filter." : "No entries yet.") + "</td></tr>";
  meta.textContent = rows.length === 0 ? "" :
    (shown.length > LIST_ROW_LIMIT ? "Showing " + LIST_ROW_LIMIT + " of " + shown.length + " matching entries. Use the filter to narrow it down. "
      : (f ? shown.length + " of " + rows.length + " entries match. " : rows.length + (rows.length === 1 ? " entry. " : " entries. "))) +
    "Changes apply when you click Save.";
}

function setListText(n, text) {
  const ta = $("#ta-" + n);
  ta.value = text;
  ta.dispatchEvent(new Event("input", { bubbles: true }));
}

function addListEntry(n) {
  const addrEl = $("#lt-addr-" + n);
  const noteEl = $("#lt-note-" + n);
  const addr = addrEl.value.trim();
  const note = noteEl.value.trim();
  if (!addr) { addrEl.focus(); return; }
  if (addr.includes(" ") || addr.includes("#")) { notice("err", "Enter one IP address or CIDR range, without spaces."); addrEl.focus(); return; }
  const ta = $("#ta-" + n);
  if (parseListLines(ta.value).some((r) => r.addr === addr)) { notice("ok", addr + " is already in the list."); return; }
  const line = note ? addr + "  # " + note : addr;
  setListText(n, (ta.value && !ta.value.endsWith(NL) ? ta.value + NL : ta.value) + line + NL);
  addrEl.value = "";
  noteEl.value = "";
  addrEl.focus();
}

document.addEventListener("click", (e) => {
  const del = e.target.closest && e.target.closest("[data-list-del]");
  if (del) {
    const n = del.dataset.listDel;
    const lines = $("#ta-" + n).value.split(NL);
    lines.splice(parseInt(del.dataset.line, 10), 1);
    setListText(n, lines.join(NL));
    return;
  }
  const add = e.target.closest && e.target.closest("[data-list-add]");
  if (add) { addListEntry(add.dataset.listAdd); return; }
  const tog = e.target.closest && e.target.closest("[data-list-text]");
  if (tog) {
    const n = tog.dataset.listText;
    const set = listTextModes();
    if (set.has(n)) set.delete(n); else set.add(n);
    saveListTextModes(set);
    renderListTable(n);
  }
});

/* ---------- additional listeners ---------- */
// LST is the page's working copy of listeners.json, one object per row with
// every field as the form holds it (numbers as typed). The server normalizes
// and validates on Save; listenerPayload() only turns digit strings into
// numbers so an untouched row compares equal to the file.
let LST = [];
const LST_FIELDS = ["name", "type", "port", "backendHost", "backendPort", "maxConnections"];
const LST_BOOLS = ["enabled", "proxyProtocol"];

function lstRow(item) {
  const s = (v) => (v == null || (typeof v === "number" && isNaN(v)) ? "" : String(v));
  return { id: s(item.id), enabled: item.enabled !== false, name: s(item.name), type: s(item.type) || "telnet",
    port: s(item.port), backendHost: s(item.backendHost), backendPort: s(item.backendPort),
    proxyProtocol: item.proxyProtocol === true, maxConnections: s(item.maxConnections == null ? 0 : item.maxConnections) };
}

function isDigits(v) {
  if (!v.length) return false;
  for (const ch of v) if (ch < "0" || ch > "9") return false;
  return true;
}

function listenerPayload() {
  const num = (v) => (isDigits(String(v).trim()) ? parseInt(String(v).trim(), 10) : String(v).trim());
  return LST.map((r) => ({ id: r.id, name: r.name.trim(), enabled: r.enabled, type: r.type, port: num(r.port),
    backendHost: r.backendHost.trim(), backendPort: num(r.backendPort), proxyProtocol: r.proxyProtocol,
    maxConnections: String(r.maxConnections).trim() === "" ? 0 : num(r.maxConnections) }));
}

function resetListeners() {
  const L = DATA.listeners || { items: [] };
  LST = (L.items || []).map(lstRow);
  renderListeners();
}

function lstStatus(r) {
  const st = ((DATA.listeners && DATA.listeners.status) || []).find((x) => x.id === r.id);
  if (!r.enabled) return '<span class="muted">off</span>';
  if (!st) return '<span class="pill warn" title="Not running yet: save, or restart if settings changed too">not running</span>';
  if (st.up) return '<span class="pill good">listening</span>' + (st.active ? ' <span class="muted">' + st.active + " on</span>" : "");
  return '<span class="pill bad" title="' + esc(st.error || "") + '">' + esc(st.error ? "error" : st.state) + "</span>";
}

function renderListeners() {
  const body = $("#lst-body");
  if (!body) return;
  const L = DATA.listeners || {};
  const types = L.types || { telnet: "Telnet" };
  const max = L.max || 32;
  body.innerHTML = LST.map((r, i) => {
    const opts = Object.keys(types).map((t) => '<option value="' + esc(t) + '"' + (t === r.type ? " selected" : "") + ">" + esc(types[t]) + "</option>").join("");
    const txt = (f, cls, extra) => '<td class="' + cls + '"><input type="text" data-li="' + i + '" data-lf="' + f + '" value="' + esc(r[f]) + '"' + (extra || "") + "></td>";
    return '<tr data-row="' + i + '">' +
      '<td class="c-on"><input type="checkbox" data-li="' + i + '" data-lf="enabled" aria-label="Enabled"' + (r.enabled ? " checked" : "") + "></td>" +
      txt("name", "c-name", ' maxlength="40" aria-label="Name" placeholder="Door games"') +
      '<td class="c-type"><select data-li="' + i + '" data-lf="type" aria-label="Type">' + opts + "</select></td>" +
      txt("port", "c-port", ' inputmode="numeric" aria-label="Incoming port" placeholder="2323"') +
      txt("backendHost", "c-host", ' aria-label="Backend host" placeholder="127.0.0.1"') +
      txt("backendPort", "c-port", ' inputmode="numeric" aria-label="Backend port" placeholder="2324"') +
      '<td class="c-pp"><input type="checkbox" data-li="' + i + '" data-lf="proxyProtocol" aria-label="Send PROXY header"' + (r.proxyProtocol ? " checked" : "") + "></td>" +
      txt("maxConnections", "c-max", ' inputmode="numeric" aria-label="Max connections"') +
      '<td class="c-state">' + lstStatus(r) + "</td>" +
      '<td class="act"><button class="small" type="button" data-ldel="' + i + '">Remove</button></td></tr>';
  }).join("") || '<tr><td colspan="10" class="muted">No additional listeners. The main telnet, SSH and fTelnet ports are on their own pages.</td></tr>';
  $("#lst-add").disabled = LST.length >= max;
  $("#lst-meta").textContent = L.error ? "listeners.json could not be read: " + L.error + " Fix the file, or add listeners here and Save to replace it."
    : (LST.length ? LST.length + " of at most " + max + ". Changes apply when you click Save." : "");
}

// A listener binds a moment after Save, so its status is fetched again a bit
// later. Only the status cells are redrawn, never the inputs being edited.
async function refreshListenerStatus() {
  try {
    const res = await fetch("api/config", { headers: { "X-CSRF-Token": CSRF }, cache: "no-store" });
    if (!res.ok) return;
    const d = await res.json();
    if (!DATA.listeners || !d.listeners) return;
    DATA.listeners.status = d.listeners.status;
    LST.forEach((r, i) => {
      const cell = document.querySelector('#lst-body tr[data-row="' + i + '"] td.c-state');
      if (cell) cell.innerHTML = lstStatus(r);
    });
  } catch (e) { /* keep the last status */ }
}

function newListenerId() {
  let id;
  do { id = "l" + Math.random().toString(16).slice(2, 10); } while (LST.some((r) => r.id === id));
  return id;
}

$("#lst-body").addEventListener("input", (e) => {
  const t = e.target;
  if (!t.dataset || t.dataset.li == null) return;
  const r = LST[parseInt(t.dataset.li, 10)];
  if (!r) return;
  const f = t.dataset.lf;
  if (LST_BOOLS.includes(f)) r[f] = t.checked;
  else if (LST_FIELDS.includes(f)) r[f] = t.value;
});
$("#lst-body").addEventListener("change", (e) => {
  const t = e.target;
  if (!t.dataset || t.dataset.li == null) return;
  const r = LST[parseInt(t.dataset.li, 10)];
  if (!r) return;
  const f = t.dataset.lf;
  if (LST_BOOLS.includes(f)) r[f] = t.checked;
  else if (LST_FIELDS.includes(f)) r[f] = t.value;
  if (f === "enabled") renderListeners();
});
$("#lst-body").addEventListener("click", (e) => {
  const b = e.target.closest && e.target.closest("[data-ldel]");
  if (!b) return;
  LST.splice(parseInt(b.dataset.ldel, 10), 1);
  renderListeners();
  queueDirty();
});
$("#lst-add").addEventListener("click", () => {
  LST.push(lstRow({ id: newListenerId(), enabled: true, type: "telnet", backendHost: "127.0.0.1", maxConnections: 0 }));
  renderListeners();
  queueDirty();
  const inp = document.querySelector('#lst-body tr[data-row="' + (LST.length - 1) + '"] input[data-lf="name"]');
  if (inp) inp.focus();
});

/* ---------- dashboard ---------- */
let dashTimer = null;
let dashBlocksAt = 0;
let LAST_STATS = null;

function dashLoop(on) {
  if (dashTimer) { clearInterval(dashTimer); dashTimer = null; }
  if (on) { refreshDash(); dashTimer = setInterval(refreshDash, 10000); }
}

async function refreshDash() {
  if (!DATA) return;
  try {
    const r = await fetch("api/stats", { headers: { "X-CSRF-Token": CSRF } });
    if (r.status === 401) { location.href = "login"; return; }
    if (r.ok) LAST_STATS = await r.json();
  } catch (e) { /* keep the last numbers */ }
  renderDashStats();
  renderAttention();
  if (Date.now() - dashBlocksAt > 30000) { dashBlocksAt = Date.now(); refreshDashBlocks(); }
}

function renderDashStats() {
  const d = LAST_STATS;
  if (!d) return;
  const svcs = d.services || [];
  $("#dash-services").innerHTML = svcs.map((s) => {
    const cls = !s.enabled ? "off" : s.up ? "up" : "down";
    const ports = (s.ports || []).length ? " :" + s.ports.join(" / :") : "";
    const state = !s.enabled ? " · off" : s.up ? "" : " · not listening";
    return '<span class="svc ' + cls + '">' + esc(s.label + ports + (s.detail && s.enabled ? " " + s.detail : "") + state) + "</span>";
  }).join("") || '<span class="muted">Service status needs a newer server.</span>';

  const fw = d.firewall || {};
  const t = fw.totals || {};
  const ipf = fw.ipfilter || {};
  const kpi = (k, v, sub) => '<div class="kpi"><div class="k">' + esc(k) + '</div><div class="v">' + esc(v) + "</div>" +
    '<div class="s">' + esc(sub || "") + "</div></div>";
  $("#dash-kpis").innerHTML =
    kpi("Callers connected now", fw.activeTotal != null ? fw.activeTotal : "n/a",
      Object.entries(fw.active || {}).filter((x) => x[1] > 0).map((x) => x[0] + " " + x[1]).join(" · ") || "nobody online") +
    kpi("Connections since start", t.accepted != null ? t.accepted : "n/a", "refused at the cap: " + (t.rejected || 0)) +
    kpi("Trigger auto-blocks", t.triggerBlocks != null ? t.triggerBlocks : "n/a", "since start") +
    kpi("Blocklist", ipf.blocklistSize != null ? ipf.blocklistSize : "n/a",
      (ipf.temporarilyBlockedIPs ? ipf.temporarilyBlockedIPs + " more blocked for now" : "no temporary blocks"));

  const host = d.host || {};
  const memUsed = host.memTotalBytes - host.memFreeBytes;
  const memPct = host.memTotalBytes ? Math.round((memUsed / host.memTotalBytes) * 100) : null;
  const cpuPct = host.cpu && host.cpu.percent != null ? host.cpu.percent : null;
  const diskPct = d.disk && d.disk.totalBytes ? Math.round((d.disk.usedBytes / d.disk.totalBytes) * 100) : null;
  const rate = (fw.rate && fw.rate.current) || {};
  const meter = (label, pct, text) => '<div class="mrow"><span>' + esc(label) + "</span>" +
    (pct == null ? "<span></span>" : '<div class="' + meterClass(pct) + '"><i style="width:' + Math.max(0, Math.min(100, pct)) + '%"></i></div>') +
    "<span>" + esc(text) + "</span></div>";
  $("#dash-meters").innerHTML =
    meter("CPU", cpuPct, cpuPct == null ? "sampling" : cpuPct + " %") +
    meter("Memory", memPct, memPct == null ? "n/a" : memPct + " %") +
    meter("Disk", diskPct, diskPct == null ? "n/a" : diskPct + " %") +
    meter("Bandwidth", null, fmtMbit((rate.fromClient || 0) + (rate.fromBackend || 0))) +
    meter("Up", null, fmtDur(host.procUptimeSec));
}

function fieldValue(key) {
  for (const sec of DATA.sections || []) for (const f of sec.fields) if (f.key === key) return f.enabled === false ? "" : String(f.value || "");
  return "";
}

// Each check: [severity "bad"|"warn", title, explanation, page to fix it on].
function attentionItems() {
  const out = [];
  const st = DATA.status || {};
  const h = DATA.health;
  const u = DATA.update;
  if (LAST_STATS && LAST_STATS.services) {
    for (const s of LAST_STATS.services) {
      if (s.enabled && !s.up) out.push(["bad", s.label + " is not listening", "It is turned on but nothing answers on port " + (s.ports || []).join(", ") + ". Check the log for a port conflict or certificate error.", "logs"]);
    }
  }
  if (!st.mfaEnabled) out.push(["warn", "Your account has no two-factor login", "Anyone with your password can sign in. Turn on MFA in Security Settings (your name, top right).", null]);
  const level = fieldValue("LOG_FILE_LEVEL") || "connections";
  if (fieldValue("LOG_FILE_ENABLED") === "false" || level === "off" || level === "blocked") {
    out.push(["warn", "Admin sign-ins are not being logged", "File logging is off or set below 'connections', so sign-ins and admin changes never reach the log files.", "maint"]);
  }
  const th = (DATA.files && DATA.files.trustedhosts && DATA.files.trustedhosts.content) || "";
  if (parseListLines(th).some((r) => r.addr === "0.0.0.0/0" || r.addr === "::/0")) {
    out.push(["warn", "The config editor is open to every address", "Trusted Hosts contains 0.0.0.0/0 or ::/0. Limit it to the networks you manage from.", "access"]);
  }
  if (h) {
    const certs = [["Editor certificate", h.certs && h.certs.editor, true],
      ["Web redirect certificate", h.certs && h.certs.redirect, fieldValue("HTTPS_REDIRECT_ENABLED") === "true"],
      ["fTelnet certificate", h.certs && h.certs.ftelnet, fieldValue("FTELNET_ENABLED") === "true"]];
    for (const [name, c, needed] of certs) {
      if (!needed || !c) continue;
      if (!c.exists) out.push(["bad", name + " is missing", "No certificate file at " + c.path + ".", "certs"]);
      else if (c.daysLeft != null && c.daysLeft < 0) out.push(["bad", name + " has expired", "It expired " + (-c.daysLeft) + " days ago.", "certs"]);
      else if (c.daysLeft != null && c.daysLeft < 14) out.push(["warn", name + " expires in " + c.daysLeft + " days", "Automatic renewal should have run by now. Check it on the Certificates page.", "certs"]);
    }
    if (fieldValue("BLOCKED_COUNTRIES") && h.geoip && !h.geoip.exists) {
      out.push(["bad", "Country blocking has no database", "Countries are listed but the GeoIP database is not downloaded, so nobody is blocked by country.", "countries"]);
    }
    if ((fieldValue("SSH_MODE") || "off") === "terminate" && h.sshHostKey && !h.sshHostKey.exists) {
      out.push(["bad", "SSH has no host key", "SSH is set to terminate but no host key exists, so SSH cannot start.", "ssh"]);
    }
  }
  if (u && u.updateAvailable) out.push(["warn", "Version " + u.latestVersion + " is available", "You are running v" + (st.version || "?") + ".", "maint"]);
  // Firewall check (Global Admin only): each failing check, warnings folded into one line.
  if (FWCHECK && FWCHECK.checks) {
    for (const c of FWCHECK.checks) if (c.level === "bad") out.push(["bad", "Host firewall: " + c.title, c.detail || "", "ufw"]);
    const w = FWCHECK.checks.filter((c) => c.level === "warn");
    if (w.length) out.push(["warn", "Host firewall: " + w.length + " item(s) to review", w.map((c) => c.title).join("; "), "ufw"]);
  }
  return out;
}

function renderAttention() {
  const host = $("#dash-attn");
  if (!host || !DATA) return;
  const items = attentionItems();
  host.innerHTML = items.length ? items.map(([sev, title, text, page]) =>
    '<li><span class="stripe ' + sev + '"></span><div><b>' + esc(title) + "</b><p>" + esc(text) + "</p></div>" +
    (page ? '<a class="small" href="#' + page + '" data-page="' + page + '">Open</a>' : "<span></span>") + "</li>").join("")
    : '<li><span class="stripe"></span><div><b>Nothing needs you right now</b><p>Services are up, certificates are current and the basic safety checks pass.</p></div><span></span></li>';
  const link = document.querySelector('#nav a[data-page="dashboard"]');
  if (link) link.title = items.length ? items.length + " item(s) need attention" : "";
}

async function refreshDashBlocks() {
  const out = $("#dash-blocks");
  const today = new Date();
  const ymd = today.getFullYear() + "-" + String(today.getMonth() + 1).padStart(2, "0") + "-" + String(today.getDate()).padStart(2, "0");
  try {
    const r = await fetch("api/logs/search?level=BLOCKED&limit=10&from=" + ymd, { headers: { "X-CSRF-Token": CSRF } });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { out.innerHTML = '<span class="muted">' + esc(d.error || "Log search unavailable.") + "</span>"; return; }
    const m = d.matches || [];
    out.innerHTML = m.length ? m.map((x) =>
      '<div><span class="src">' + esc(logTypeLabel(x.proxy)) + "</span>" + esc(x.text) + "</div>").join("")
      : '<span class="muted">Nothing blocked today.</span>';
  } catch (e) {
    out.innerHTML = '<span class="muted">Log search unavailable.</span>';
  }
}

/* ---------- menu + pages ---------- */
// Every settings section, list file and tool card is built where it always
// was (inside #staging) and then moved into the page listed here. A slot is
// "settings:<ENV_SCHEMA section name>", "list:<list name>", "tool:<card id>"
// or "block:<element id>". "settings:*" / "tool:*" collect anything no other
// page claimed, so a section added to ENV_SCHEMA later still shows up (on the
// Other settings page) instead of silently disappearing.
const PAGE_GROUPS = [
  { name: "Overview", pages: [
    { id: "dashboard", title: "Dashboard", intro: "Is the board reachable, what is being blocked, and does anything need you?", slots: ["block:dash"] },
  ]},
  { name: "Firewall policy", pages: [
    { id: "lists", title: "Allow & block lists", intro: "Whitelisted addresses skip every check. Blocklisted addresses are refused as soon as they connect.",
      slots: ["list:whitelist", "list:blocklist", "settings:IP Lists"] },
    { id: "triggers", title: "Auto-block triggers", slots: ["settings:Auto-Block Triggers", "list:triggers"] },
    { id: "countries", title: "Country blocking", slots: ["settings:Country Blocking", "tool:tools-geoip-card"] },
    { id: "limits", title: "Limits & rate limiting", slots: ["settings:Connection Limits", "settings:Rate Limiting"] },
  ]},
  { name: "Services", pages: [
    { id: "telnet", title: "Telnet", intro: "The main listener and the BBS it forwards callers to.", slots: ["settings:Network"] },
    { id: "ssh", title: "SSH", slots: ["settings:SSH", "tool:tools-sshkey-card"] },
    { id: "listeners", title: "Additional listeners", intro: "More incoming ports, each forwarding to its own backend: a second BBS, a door server, an RLogin or SSH port.",
      slots: ["block:listeners-block"] },
    { id: "ftelnet", title: "fTelnet web terminal", slots: ["settings:fTelnet Web Terminal"] },
    { id: "web", title: "Web redirect", slots: ["settings:Web Redirect"] },
    { id: "proxy", title: "PROXY Protocol", slots: ["settings:PROXY Protocol"] },
  ]},
  { name: "Host firewall", pages: [
    { id: "ufw", title: "UFW rules", slots: ["tool:tools-ufwcheck-card", "settings:Host Firewall (UFW)", "tool:tools-ufw-card"] },
  ]},
  { name: "Monitor", pages: [
    { id: "stats", title: "System stats", slots: ["block:tab-performance"] },
    { id: "logs", title: "Logs", slots: ["block:tab-logs"] },
  ]},
  { name: "System", pages: [
    { id: "access", title: "Admin access", intro: "Who can reach this config editor.", slots: ["settings:Config Editor", "list:trustedhosts"] },
    { id: "api", title: "API & status", slots: ["settings:Management API", "list:apihosts", "list:statushosts"] },
    { id: "certs", title: "Certificates", slots: ["tool:tools-cert-card"] },
    { id: "maint", title: "Updates & maintenance", slots: ["tool:tools-update-card", "settings:Logging", "tool:tools-reboot-card"] },
    { id: "other", title: "Other settings", slots: ["settings:*", "tool:*"] },
  ]},
];
const PAGES = PAGE_GROUPS.flatMap((g) => g.pages.map((p) => Object.assign({ group: g.name }, p)));
const DEFAULT_PAGE = "dashboard";
let currentPage = null;

// A section shown as a page panel is always open; its header is a title, not a toggle.
function pinOpen(details) {
  details.open = true;
  const sum = details.querySelector("summary");
  if (sum && !sum.dataset.pinned) {
    sum.dataset.pinned = "1";
    sum.tabIndex = -1;
    sum.addEventListener("click", (e) => e.preventDefault());
    sum.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") e.preventDefault(); });
  }
}

function slotEl(page, slot) { return $("#page-" + page.id + " [data-slot='" + slot + "']"); }

function buildPages() {
  const host = $("#pages");
  for (const p of PAGES) {
    const sec = el("section", "page hidden");
    sec.id = "page-" + p.id;
    sec.setAttribute("aria-labelledby", "h-" + p.id);
    sec.innerHTML = '<div class="page-head"><h1 id="h-' + p.id + '">' + esc(p.title) + "</h1>" +
      (p.intro ? "<p>" + esc(p.intro) + "</p>" : "") + "</div>";
    for (const slot of p.slots) {
      const d = el("div");
      d.dataset.slot = slot;
      sec.appendChild(d);
    }
    host.appendChild(sec);
  }
  // Static pieces: lists, tool cards, whole blocks.
  const claimedTools = new Set();
  for (const p of PAGES) {
    for (const slot of p.slots) {
      const [kind, name] = [slot.slice(0, slot.indexOf(":")), slot.slice(slot.indexOf(":") + 1)];
      const target = slotEl(p, slot);
      if (kind === "list") {
        const d = document.querySelector("#staging details[data-list='" + name + "']") ||
          document.querySelector("#pages details[data-list='" + name + "']");
        if (d) { target.appendChild(d); pinOpen(d); }
      } else if (kind === "tool" && name !== "*") {
        const c = document.getElementById(name);
        if (c) { target.appendChild(c); claimedTools.add(name); }
      } else if (kind === "block") {
        const b = document.getElementById(name);
        if (b) { target.appendChild(b); b.classList.remove("hidden"); }
      }
    }
  }
  const restTools = PAGES.find((p) => p.slots.includes("tool:*"));
  document.querySelectorAll("#staging .tool-card").forEach((c) => {
    if (!claimedTools.has(c.id)) slotEl(restTools, "tool:*").appendChild(c);
  });
  renderNav();
}

// Called at the end of every renderSettings(): the sections are rebuilt on
// each load, so they are re-placed each time.
function placeSettings() {
  const sections = Array.from(document.querySelectorAll("#settings-sections > details.sec"));
  if (!$("#pages").children.length) return; // buildPages() not run yet
  document.querySelectorAll("#pages [data-slot^='settings:']").forEach((s) => { s.innerHTML = ""; });
  const claimed = new Set();
  for (const p of PAGES) {
    for (const slot of p.slots) {
      if (!slot.startsWith("settings:") || slot === "settings:*") continue;
      const d = sections.find((x) => x.dataset.section === slot.slice(9));
      if (d) { slotEl(p, slot).appendChild(d); pinOpen(d); claimed.add(d); }
    }
  }
  const rest = PAGES.find((p) => p.slots.includes("settings:*"));
  for (const d of sections) {
    if (!claimed.has(d)) { slotEl(rest, "settings:*").appendChild(d); pinOpen(d); }
  }
  renderNav();
}

// A page with nothing in it (e.g. UFW tools hidden for a Firewall Admin and
// no settings) is left out of the menu.
function pageHasContent(p) {
  const sec = $("#page-" + p.id);
  return !!sec && Array.from(sec.querySelectorAll("[data-slot]")).some((s) =>
    Array.from(s.children).some((c) => !c.classList.contains("hidden")));
}

const NAV_KEY = "bbsfw-nav-collapsed";
function collapsedGroups() {
  try { return new Set(JSON.parse(localStorage.getItem(NAV_KEY) || "[]")); } catch (e) { return new Set(); }
}
function saveCollapsedGroups(set) {
  try { localStorage.setItem(NAV_KEY, JSON.stringify(Array.from(set))); } catch (e) { /* per-viewer convenience only */ }
}

function renderNav() {
  const nav = $("#nav");
  const collapsed = collapsedGroups();
  nav.innerHTML = "";
  PAGE_GROUPS.forEach((g, gi) => {
    const pages = g.pages.filter((p) => pageHasContent(p) || p.id === currentPage);
    if (!pages.length) return;
    const holdsCurrent = pages.some((p) => p.id === currentPage);
    const open = holdsCurrent || !collapsed.has(g.name);
    const wrap = el("div", "nav-group");
    const head = el("button", "nav-group-head", '<span class="chev" aria-hidden="true">&#9656;</span>' + esc(g.name));
    head.type = "button";
    head.setAttribute("aria-expanded", open ? "true" : "false");
    head.setAttribute("aria-controls", "nav-g" + gi);
    const items = el("div", "nav-group-items");
    items.id = "nav-g" + gi;
    items.hidden = !open;
    for (const p of pages) {
      const a = el("a", "nav-link", esc(p.title));
      a.href = "#" + p.id;
      a.dataset.page = p.id;
      if (p.id === currentPage) a.setAttribute("aria-current", "page");
      if (DIRTY_PAGES.has(p.id)) { a.classList.add("dirty"); a.title = "Unsaved changes on this page"; }
      items.appendChild(a);
    }
    head.addEventListener("click", () => {
      const nowOpen = head.getAttribute("aria-expanded") !== "true";
      head.setAttribute("aria-expanded", nowOpen ? "true" : "false");
      items.hidden = !nowOpen;
      const set = collapsedGroups();
      if (nowOpen) set.delete(g.name); else set.add(g.name);
      saveCollapsedGroups(set);
    });
    wrap.appendChild(head);
    wrap.appendChild(items);
    nav.appendChild(wrap);
  });
}

function showPage(id) {
  const p = PAGES.find((x) => x.id === id) || PAGES.find((x) => x.id === DEFAULT_PAGE);
  currentPage = p.id;
  for (const x of PAGES) $("#page-" + x.id).classList.toggle("hidden", x.id !== p.id);
  $("#crumbs").innerHTML = esc(p.group) + " &rsaquo; <b>" + esc(p.title) + "</b>";
  document.title = p.title + " - BBSFirewall";
  renderNav();
  document.body.classList.remove("nav-open");
  $("#nav-toggle").setAttribute("aria-expanded", "false");
  perfLoop(p.id === "stats" && $("#perf-auto").checked);
  dashLoop(p.id === "dashboard");
  if (p.id === "logs") refreshLogs();
  if (p.id === "ufw" && DATA && (DATA.status || {}).role === "master_admin") runFwCheck();
  // Don't keep polling a followed log file from another page.
  else if ($("#logs-view-follow").checked) { $("#logs-view-follow").checked = false; stopFollow(); }
  window.scrollTo(0, 0);
}

// Old tab names, for code that still asks for a tab.
const TAB_TO_PAGE = { settings: "telnet", lists: "lists", tools: "maint", performance: "stats", logs: "logs" };
function activateTab(name) { showPage(TAB_TO_PAGE[name] || name); }

document.addEventListener("click", (e) => {
  const a = e.target.closest && e.target.closest("a[data-page]");
  if (!a) return;
  e.preventDefault();
  showPage(a.dataset.page);
  try { history.replaceState(null, "", "#" + a.dataset.page); } catch (err) { /* ignore */ }
});
window.addEventListener("hashchange", () => showPage(location.hash.slice(1)));
$("#nav-toggle").addEventListener("click", () => {
  const open = !document.body.classList.contains("nav-open");
  document.body.classList.toggle("nav-open", open);
  $("#nav-toggle").setAttribute("aria-expanded", open ? "true" : "false");
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && document.body.classList.contains("nav-open")) {
    document.body.classList.remove("nav-open");
    $("#nav-toggle").setAttribute("aria-expanded", "false");
  }
});

/* Brand logo: click / Enter / Space goes to the first page. */
const brandHome = $("#brand-home");
if (brandHome) {
  brandHome.addEventListener("click", () => showPage(DEFAULT_PAGE));
  brandHome.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); showPage(DEFAULT_PAGE); }
  });
}

buildPages();
showPage(location.hash.slice(1));

/* ---------- light/dark theme toggle ---------- */
// THEME_INIT_JS (in <head>, runs before paint) already set data-theme from a
// saved choice or prefers-color-scheme - this just keeps the toggle button's
// icon/title in sync and persists a manual choice for next time.
function currentTheme() { return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark"; }
function applyThemeButton() {
  const btn = $("#theme-toggle");
  if (!btn) return;
  const light = currentTheme() === "light";
  btn.innerHTML = light ? ICONS.sun : ICONS.moon;
  btn.title = light ? "Switch to dark theme" : "Switch to light theme";
}
function setTheme(t) {
  if (t === "light") document.documentElement.setAttribute("data-theme", "light");
  else document.documentElement.removeAttribute("data-theme");
  try { localStorage.setItem("bbsfw-theme", t); } catch (e) { /* per-viewer convenience only */ }
  applyThemeButton();
}
const themeToggleBtn = $("#theme-toggle");
if (themeToggleBtn) themeToggleBtn.addEventListener("click", () => setTheme(currentTheme() === "light" ? "dark" : "light"));
applyThemeButton();

document.addEventListener("input", (e) => {
  if (e.target && e.target.id === "ta-trustedhosts") checkTrustedHosts();
  if (e.target && e.target.id === "ta-apihosts") checkApiHosts();
  if (e.target && e.target.id === "ta-statushosts") checkStatusHosts();
});
document.addEventListener("click", (e) => {
  const b = e.target.closest && e.target.closest(".pw-toggle");
  if (!b) return;
  const inp = b.previousElementSibling;
  inp.type = inp.type === "password" ? "text" : "password";
  b.textContent = inp.type === "password" ? "show" : "hide";
});

/* ---------- actions ---------- */

$("#btn-save").addEventListener("click", async () => {
  notice("", "");
  $("#btn-save").disabled = true;
  const r = await api("api/save", collect());
  $("#btn-save").disabled = false;
  if (r.ok && r.data && r.data.ok) {
    // Lists apply as soon as they are saved; only settings (.env) need a restart.
    const lmsg = r.data.listenersApplied ? " Additional listeners updated."
      : r.data.listenersChanged ? " The additional listeners change with the restart." : "";
    notice("ok", r.data.envChanged === false
      ? "Saved. List changes are already in effect - no restart needed." + lmsg
      : "Saved." + (r.data.backup ? " Backup: " + r.data.backup + "." : "") +
        " Restart the firewall to apply the settings changes." + lmsg);
    await load();
    if (r.data.listenersApplied) setTimeout(refreshListenerStatus, 2500);
  } else {
    const d = r.data || {};
    notice("err", d.error || (d.errors || []).join("\\n") || ("Save failed (HTTP " + r.status + ")"));
  }
});

$("#btn-geoip-dl").addEventListener("click", () => runTool(null, "#geoip-out", "api/geoip", { action: "download" }));
$("#btn-geoip-up").addEventListener("click", () => runTool(null, "#geoip-out", "api/geoip", { action: "update" }));
$("#btn-sshkey").addEventListener("click", () => runTool(null, "#sshkey-out", "api/sshkey", {
  type: $("#sshkey-ed25519").checked ? "ed25519" : "rsa",
  overwrite: $("#sshkey-overwrite").checked,
}));
$("#btn-cert-editor").addEventListener("click", () => runTool(null, "#cert-out", "api/cert", { target: "editor" }));
$("#btn-cert-redirect").addEventListener("click", () => runTool(null, "#cert-out", "api/cert", { target: "redirect" }));
$("#btn-cert-ftelnet").addEventListener("click", () => runTool(null, "#cert-out", "api/cert", { target: "ftelnet" }));

$("#perf-refresh").addEventListener("click", refreshPerf);
$("#perf-auto").addEventListener("change", (e) => perfLoop(e.target.checked));


$("#logs-refresh").addEventListener("click", refreshLogs);
// Attachment response: downloads without leaving the page (see downloadLogFile).
$("#logs-download-all").addEventListener("click", () => { location.href = "api/logs/download-all"; });
$("#logsearch-form").addEventListener("submit", (e) => { e.preventDefault(); runLogSearch(); });
$("#logsearch-clear").addEventListener("click", () => {
  for (const sel of ["#logsearch-q", "#logsearch-proxy", "#logsearch-level", "#logsearch-from", "#logsearch-to"]) $(sel).value = "";
  $("#logsearch-meta").textContent = "";
  $("#logsearch-out").classList.add("hidden");
  $("#logsearch-download").classList.add("hidden");
  lastSearchResult = null;
});
$("#logs-view-filter").addEventListener("input", () => renderLogView());
$("#logs-view-close").addEventListener("click", () => { stopFollow(); LV = null; $("#logs-view-card").classList.add("hidden"); });
$("#logs-view-levels").addEventListener("change", (e) => {
  const lv = e.target.dataset && e.target.dataset.lvLevel;
  if (!lv) return;
  if (e.target.checked) lvHiddenLevels.delete(lv); else lvHiddenLevels.add(lv);
  renderLogView();
});
$("#logs-view-follow").addEventListener("change", (e) => {
  stopFollow();
  if (e.target.checked) {
    $("#logs-view-newer-wrap").classList.add("hidden");
    renderLogView({ scroll: "bottom" });
    followTick();
  } else {
    renderLogView();
  }
});
$("#logs-view-older").addEventListener("click", loadOlderLogLines);
$("#logs-view-newer").addEventListener("click", loadNewerLogLines);
$("#logs-view-download").addEventListener("click", () => { if (LV) downloadLogFile(LV.proxy, LV.file); });
$("#logsearch-download").addEventListener("click", () => {
  if (!lastSearchResult) return;
  const lines = lastSearchResult.matches.map((h) => h.proxy + "/" + h.file + ":" + h.line + "  " + h.text);
  saveTextAs("bbsfirewall-search-" + new Date().toISOString().slice(0, 10) + ".txt",
    "# BBSFirewall log search: " + lastSearchResult.q + NL + lines.join(NL) + NL);
});

/* ---------- restart with the keep-session choice ---------- */

$("#btn-restart").addEventListener("click", () => {
  const root = $("#modal-root");
  root.innerHTML =
    '<div class="modal-bg"><div class="modal">' +
    "<h3 style='margin-top:0'>Restart BBSFirewall?</h3>" +
    "<p class='muted'>Active telnet/SSH connections will drop. The firewall comes back in a few seconds.</p>" +
    "<label class='row' style='font-weight:400;gap:8px'>" +
    "<input type='checkbox' id='keep-session' checked style='width:auto'> Stay signed in after restart</label>" +
    "<div class='row' style='margin-top:18px;justify-content:flex-end'>" +
    "<button id='rs-cancel'>Cancel</button>" +
    "<button class='danger' id='rs-go'>Restart now</button></div>" +
    "</div></div>";
  $("#rs-cancel").onclick = () => (root.innerHTML = "");
  $("#rs-go").onclick = async () => {
    const keep = $("#keep-session").checked;
    root.innerHTML = "";
    notice("warn", "Restarting…");
    $("#btn-restart").disabled = true;
    const r = await api("api/restart", { keepSession: keep });
    const d = r.data || {};
    if (!(r.ok && d.ok)) {
      $("#btn-restart").disabled = false;
      notice("err", d.error || "Restart failed.");
      return;
    }
    if (!d.restarting) { notice("warn", d.message || "pm2 not available."); $("#btn-restart").disabled = false; return; }
    if (!d.keepSession) { notice("ok", "Restarting — you will be signed out."); setTimeout(() => (location.href = "login"), 3000); return; }
    waitForReconnect();
  };
});

// "Back" means a NEW process answered. The old one keeps serving already-open
// keep-alive connections for a few seconds while it shuts down (deliberately —
// see stopConfigEditorServer()), so a plain 200 used to trigger the reload
// against the dying process, whose page then lost its data mid-load.
async function waitForReconnect() {
  notice("warn", "Restarting — waiting for the editor to come back…");
  const oldPid = DATA && DATA.status ? DATA.status.pid : null;
  const deadline = Date.now() + 60000;
  await new Promise((r) => setTimeout(r, 3000));
  while (Date.now() < deadline) {
    try {
      const r = await fetchWithTimeout("api/config", { headers: { "X-CSRF-Token": CSRF }, cache: "no-store" }, 4000);
      if (r.status === 401) { location.href = "login"; return; }
      if (r.status === 200) {
        const d = await r.json();
        const pid = d && d.status ? d.status.pid : null;
        if (!oldPid || (pid && pid !== oldPid)) { notice("ok", "Reconnected."); location.reload(); return; }
      }
    } catch (e) { /* still down */ }
    await new Promise((r) => setTimeout(r, 1500));
  }
  notice("err", "Editor did not come back within 60s. Reload the page manually.");
  $("#btn-restart").disabled = false;
}

/* ---------- full server reboot (Global Admin only) ---------- */

$("#btn-reboot").addEventListener("click", async () => {
  const origLabel = $("#btn-reboot").textContent;
  $("#btn-reboot").disabled = true;
  $("#btn-reboot").textContent = "Checking pm2…";
  let p = (DATA.health && DATA.health.pm2Startup) || {};
  try {
    const res = await fetch("api/health", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    if (res.ok) {
      DATA.health = await res.json();
      renderRebootKv(DATA.health);
      p = DATA.health.pm2Startup || {};
    }
  } catch (e) { /* fall back to whatever we already had, warn below covers it */ }
  $("#btn-reboot").textContent = origLabel;
  $("#btn-reboot").disabled = !(DATA.health && DATA.health.rebootEnabled);

  const pm2Ok = !!(p.enabled && p.active);
  const warning = pm2Ok ? "" :
    '<div class="notice warn">The pm2 boot service isn’t confirmed enabled + running right now ' +
    '(boot service ' + (p.enabled ? "enabled" : "NOT enabled") + ', ' +
    (p.active ? "active" : "NOT active") + '). Rebooting will very likely be refused, or worse, ' +
    'the host may not bring BBSFirewall back up on its own. Run "pm2 startup" and "pm2 save" on the ' +
    'host, then try again.</div>';

  modalOpen(
    '<h3 style="margin-top:0">Reboot the entire server?</h3>' +
    '<p class="muted">This reboots the whole host, not just BBSFirewall. All telnet/SSH ' +
    'connections drop and the box is unreachable for several minutes. There is no way to ' +
    'confirm success from here — if the pm2 boot service is misconfigured, this can leave ' +
    'the box down until someone reaches it another way (console/SSH).</p>' +
    warning +
    '<div class="field"><label for="reboot-confirm-input">Type <b>REBOOT</b> to confirm</label>' +
    '<input id="reboot-confirm-input" type="text" autocomplete="off"></div>' +
    '<div id="reboot-modal-notice"></div>' +
    '<div class="row" style="margin-top:18px;justify-content:flex-end">' +
    '<button id="reboot-cancel" type="button">Cancel</button>' +
    '<button class="danger" id="reboot-go" type="button" disabled>Reboot now</button></div>'
  );
  const input = $("#reboot-confirm-input");
  const goBtn = $("#reboot-go");
  input.addEventListener("input", () => { goBtn.disabled = input.value !== "REBOOT"; });
  $("#reboot-cancel").addEventListener("click", () => ($("#modal-root").innerHTML = ""));
  goBtn.addEventListener("click", async () => {
    goBtn.disabled = true;
    const r = await api("api/reboot", { confirm: input.value });
    const d = r.data || {};
    if (!(r.ok && d.ok)) {
      const mn = $("#reboot-modal-notice");
      if (mn) mn.innerHTML = '<div class="notice err">' + esc(d.error || "Reboot failed.") + "</div>";
      goBtn.disabled = false;
      return;
    }
    $("#modal-root").innerHTML = "";
    notice("warn", d.message || "Rebooting the server…");
    $("#btn-reboot").disabled = true;
    waitForReconnectAfterReboot();
  });
});

async function waitForReconnectAfterReboot() {
  notice("warn", "Server is rebooting — this can take several minutes. Waiting…");
  const oldPid = DATA && DATA.status ? DATA.status.pid : null; // same new-process check as waitForReconnect()
  const deadline = Date.now() + 360000;
  await new Promise((r) => setTimeout(r, 15000));
  while (Date.now() < deadline) {
    try {
      const r = await fetchWithTimeout("api/config", { headers: { "X-CSRF-Token": CSRF }, cache: "no-store" }, 4000);
      if (r.status === 401) { location.href = "login"; return; }
      if (r.status === 200) {
        const d = await r.json();
        const pid = d && d.status ? d.status.pid : null;
        if (!oldPid || (pid && pid !== oldPid)) { notice("ok", "Reconnected."); location.reload(); return; }
      }
    } catch (e) { /* still down */ }
    await new Promise((r) => setTimeout(r, 5000));
  }
  notice("err", "Editor did not come back within 6 minutes. Check the box directly (console/SSH).");
  $("#btn-reboot").disabled = false;
}

async function doLogout() {
  await api("logout", {});
  location.href = "login";
}

/* ---------- header user menu ---------- */
const userMenuPanel = $("#user-menu-panel");
const userMenuTrigger = $("#user-menu-trigger");
function closeUserMenu() {
  userMenuPanel.classList.add("hidden");
  userMenuTrigger.setAttribute("aria-expanded", "false");
}
function toggleUserMenu() {
  const willOpen = userMenuPanel.classList.contains("hidden");
  userMenuPanel.classList.toggle("hidden", !willOpen);
  userMenuTrigger.setAttribute("aria-expanded", String(willOpen));
}
userMenuTrigger.addEventListener("click", (e) => { e.stopPropagation(); toggleUserMenu(); });
document.addEventListener("click", (e) => {
  if (!$("#user-menu").contains(e.target)) closeUserMenu();
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeUserMenu(); });
$("#menu-logout").addEventListener("click", () => { closeUserMenu(); doLogout(); });
$("#menu-security").addEventListener("click", () => { closeUserMenu(); openSecuritySettings(); });

/* ---------- vendored QR encoder (MFA setup) ----------
   QR Code Generator for JavaScript, Copyright (c) 2009 Kazuhiko Arase,
   http://www.d-project.com/, MIT licensed
   (http://www.opensource.org/licenses/mit-license.php). 'QR Code' is a
   registered trademark of DENSO WAVE INCORPORATED. Vendored and trimmed to
   byte-mode + auto-version only (no numeric/alphanumeric/Kanji modes, no
   image-rendering helpers) — verified module-for-module identical output
   against the untrimmed upstream library before inlining. */
var qrcode = function() {

  var qrcode = function(typeNumber, errorCorrectionLevel) {

    var PAD0 = 0xEC;
    var PAD1 = 0x11;

    var _typeNumber = typeNumber;
    var _errorCorrectionLevel = QRErrorCorrectionLevel[errorCorrectionLevel];
    var _modules = null;
    var _moduleCount = 0;
    var _dataCache = null;
    var _dataList = [];

    var _this = {};

    var makeImpl = function(test, maskPattern) {

      _moduleCount = _typeNumber * 4 + 17;
      _modules = function(moduleCount) {
        var modules = new Array(moduleCount);
        for (var row = 0; row < moduleCount; row += 1) {
          modules[row] = new Array(moduleCount);
          for (var col = 0; col < moduleCount; col += 1) {
            modules[row][col] = null;
          }
        }
        return modules;
      }(_moduleCount);

      setupPositionProbePattern(0, 0);
      setupPositionProbePattern(_moduleCount - 7, 0);
      setupPositionProbePattern(0, _moduleCount - 7);
      setupPositionAdjustPattern();
      setupTimingPattern();
      setupTypeInfo(test, maskPattern);

      if (_typeNumber >= 7) {
        setupTypeNumber(test);
      }

      if (_dataCache == null) {
        _dataCache = createData(_typeNumber, _errorCorrectionLevel, _dataList);
      }

      mapData(_dataCache, maskPattern);
    };

    var setupPositionProbePattern = function(row, col) {

      for (var r = -1; r <= 7; r += 1) {

        if (row + r <= -1 || _moduleCount <= row + r) continue;

        for (var c = -1; c <= 7; c += 1) {

          if (col + c <= -1 || _moduleCount <= col + c) continue;

          if ( (0 <= r && r <= 6 && (c == 0 || c == 6) )
              || (0 <= c && c <= 6 && (r == 0 || r == 6) )
              || (2 <= r && r <= 4 && 2 <= c && c <= 4) ) {
            _modules[row + r][col + c] = true;
          } else {
            _modules[row + r][col + c] = false;
          }
        }
      }
    };

    var getBestMaskPattern = function() {

      var minLostPoint = 0;
      var pattern = 0;

      for (var i = 0; i < 8; i += 1) {

        makeImpl(true, i);

        var lostPoint = QRUtil.getLostPoint(_this);

        if (i == 0 || minLostPoint > lostPoint) {
          minLostPoint = lostPoint;
          pattern = i;
        }
      }

      return pattern;
    };

    var setupTimingPattern = function() {

      for (var r = 8; r < _moduleCount - 8; r += 1) {
        if (_modules[r][6] != null) {
          continue;
        }
        _modules[r][6] = (r % 2 == 0);
      }

      for (var c = 8; c < _moduleCount - 8; c += 1) {
        if (_modules[6][c] != null) {
          continue;
        }
        _modules[6][c] = (c % 2 == 0);
      }
    };

    var setupPositionAdjustPattern = function() {

      var pos = QRUtil.getPatternPosition(_typeNumber);

      for (var i = 0; i < pos.length; i += 1) {

        for (var j = 0; j < pos.length; j += 1) {

          var row = pos[i];
          var col = pos[j];

          if (_modules[row][col] != null) {
            continue;
          }

          for (var r = -2; r <= 2; r += 1) {

            for (var c = -2; c <= 2; c += 1) {

              if (r == -2 || r == 2 || c == -2 || c == 2
                  || (r == 0 && c == 0) ) {
                _modules[row + r][col + c] = true;
              } else {
                _modules[row + r][col + c] = false;
              }
            }
          }
        }
      }
    };

    var setupTypeNumber = function(test) {

      var bits = QRUtil.getBCHTypeNumber(_typeNumber);

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[Math.floor(i / 3)][i % 3 + _moduleCount - 8 - 3] = mod;
      }

      for (var i = 0; i < 18; i += 1) {
        var mod = (!test && ( (bits >> i) & 1) == 1);
        _modules[i % 3 + _moduleCount - 8 - 3][Math.floor(i / 3)] = mod;
      }
    };

    var setupTypeInfo = function(test, maskPattern) {

      var data = (_errorCorrectionLevel << 3) | maskPattern;
      var bits = QRUtil.getBCHTypeInfo(data);

      // vertical
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 6) {
          _modules[i][8] = mod;
        } else if (i < 8) {
          _modules[i + 1][8] = mod;
        } else {
          _modules[_moduleCount - 15 + i][8] = mod;
        }
      }

      // horizontal
      for (var i = 0; i < 15; i += 1) {

        var mod = (!test && ( (bits >> i) & 1) == 1);

        if (i < 8) {
          _modules[8][_moduleCount - i - 1] = mod;
        } else if (i < 9) {
          _modules[8][15 - i - 1 + 1] = mod;
        } else {
          _modules[8][15 - i - 1] = mod;
        }
      }

      // fixed module
      _modules[_moduleCount - 8][8] = (!test);
    };

    var mapData = function(data, maskPattern) {

      var inc = -1;
      var row = _moduleCount - 1;
      var bitIndex = 7;
      var byteIndex = 0;
      var maskFunc = QRUtil.getMaskFunction(maskPattern);

      for (var col = _moduleCount - 1; col > 0; col -= 2) {

        if (col == 6) col -= 1;

        while (true) {

          for (var c = 0; c < 2; c += 1) {

            if (_modules[row][col - c] == null) {

              var dark = false;

              if (byteIndex < data.length) {
                dark = ( ( (data[byteIndex] >>> bitIndex) & 1) == 1);
              }

              var mask = maskFunc(row, col - c);

              if (mask) {
                dark = !dark;
              }

              _modules[row][col - c] = dark;
              bitIndex -= 1;

              if (bitIndex == -1) {
                byteIndex += 1;
                bitIndex = 7;
              }
            }
          }

          row += inc;

          if (row < 0 || _moduleCount <= row) {
            row -= inc;
            inc = -inc;
            break;
          }
        }
      }
    };

    var createBytes = function(buffer, rsBlocks) {

      var offset = 0;

      var maxDcCount = 0;
      var maxEcCount = 0;

      var dcdata = new Array(rsBlocks.length);
      var ecdata = new Array(rsBlocks.length);

      for (var r = 0; r < rsBlocks.length; r += 1) {

        var dcCount = rsBlocks[r].dataCount;
        var ecCount = rsBlocks[r].totalCount - dcCount;

        maxDcCount = Math.max(maxDcCount, dcCount);
        maxEcCount = Math.max(maxEcCount, ecCount);

        dcdata[r] = new Array(dcCount);

        for (var i = 0; i < dcdata[r].length; i += 1) {
          dcdata[r][i] = 0xff & buffer.getBuffer()[i + offset];
        }
        offset += dcCount;

        var rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);
        var rawPoly = qrPolynomial(dcdata[r], rsPoly.getLength() - 1);

        var modPoly = rawPoly.mod(rsPoly);
        ecdata[r] = new Array(rsPoly.getLength() - 1);
        for (var i = 0; i < ecdata[r].length; i += 1) {
          var modIndex = i + modPoly.getLength() - ecdata[r].length;
          ecdata[r][i] = (modIndex >= 0)? modPoly.getAt(modIndex) : 0;
        }
      }

      var totalCodeCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalCodeCount += rsBlocks[i].totalCount;
      }

      var data = new Array(totalCodeCount);
      var index = 0;

      for (var i = 0; i < maxDcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < dcdata[r].length) {
            data[index] = dcdata[r][i];
            index += 1;
          }
        }
      }

      for (var i = 0; i < maxEcCount; i += 1) {
        for (var r = 0; r < rsBlocks.length; r += 1) {
          if (i < ecdata[r].length) {
            data[index] = ecdata[r][i];
            index += 1;
          }
        }
      }

      return data;
    };

    var createData = function(typeNumber, errorCorrectionLevel, dataList) {

      var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, errorCorrectionLevel);

      var buffer = qrBitBuffer();

      for (var i = 0; i < dataList.length; i += 1) {
        var data = dataList[i];
        buffer.put(data.getMode(), 4);
        buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
        data.write(buffer);
      }

      // calc num max data.
      var totalDataCount = 0;
      for (var i = 0; i < rsBlocks.length; i += 1) {
        totalDataCount += rsBlocks[i].dataCount;
      }

      if (buffer.getLengthInBits() > totalDataCount * 8) {
        throw 'code length overflow. ('
          + buffer.getLengthInBits()
          + '>'
          + totalDataCount * 8
          + ')';
      }

      // end code
      if (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {
        buffer.put(0, 4);
      }

      // padding
      while (buffer.getLengthInBits() % 8 != 0) {
        buffer.putBit(false);
      }

      // padding
      while (true) {

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD0, 8);

        if (buffer.getLengthInBits() >= totalDataCount * 8) {
          break;
        }
        buffer.put(PAD1, 8);
      }

      return createBytes(buffer, rsBlocks);
    };

    // Byte mode only — this app only ever feeds it an otpauth:// URI.
    _this.addData = function(data) {
      var newData = qr8BitByte(data);
      _dataList.push(newData);
      _dataCache = null;
    };

    _this.isDark = function(row, col) {
      if (row < 0 || _moduleCount <= row || col < 0 || _moduleCount <= col) {
        throw row + ',' + col;
      }
      return _modules[row][col];
    };

    _this.getModuleCount = function() {
      return _moduleCount;
    };

    _this.make = function() {
      if (_typeNumber < 1) {
        var typeNumber = 1;

        for (; typeNumber < 40; typeNumber++) {
          var rsBlocks = QRRSBlock.getRSBlocks(typeNumber, _errorCorrectionLevel);
          var buffer = qrBitBuffer();

          for (var i = 0; i < _dataList.length; i++) {
            var data = _dataList[i];
            buffer.put(data.getMode(), 4);
            buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber) );
            data.write(buffer);
          }

          var totalDataCount = 0;
          for (var i = 0; i < rsBlocks.length; i++) {
            totalDataCount += rsBlocks[i].dataCount;
          }

          if (buffer.getLengthInBits() <= totalDataCount * 8) {
            break;
          }
        }

        _typeNumber = typeNumber;
      }

      makeImpl(false, getBestMaskPattern() );
    };

    return _this;
  };

  qrcode.stringToBytes = function(s) {
    var bytes = [];
    for (var i = 0; i < s.length; i += 1) {
      var c = s.charCodeAt(i);
      bytes.push(c & 0xff);
    }
    return bytes;
  };

  var QRMode = {
    MODE_NUMBER :    1 << 0,
    MODE_ALPHA_NUM : 1 << 1,
    MODE_8BIT_BYTE : 1 << 2,
    MODE_KANJI :     1 << 3
  };

  var QRErrorCorrectionLevel = {
    L : 1,
    M : 0,
    Q : 3,
    H : 2
  };

  var QRMaskPattern = {
    PATTERN000 : 0,
    PATTERN001 : 1,
    PATTERN010 : 2,
    PATTERN011 : 3,
    PATTERN100 : 4,
    PATTERN101 : 5,
    PATTERN110 : 6,
    PATTERN111 : 7
  };

  var QRUtil = function() {

    var PATTERN_POSITION_TABLE = [
      [],
      [6, 18],
      [6, 22],
      [6, 26],
      [6, 30],
      [6, 34],
      [6, 22, 38],
      [6, 24, 42],
      [6, 26, 46],
      [6, 28, 50],
      [6, 30, 54],
      [6, 32, 58],
      [6, 34, 62],
      [6, 26, 46, 66],
      [6, 26, 48, 70],
      [6, 26, 50, 74],
      [6, 30, 54, 78],
      [6, 30, 56, 82],
      [6, 30, 58, 86],
      [6, 34, 62, 90],
      [6, 28, 50, 72, 94],
      [6, 26, 50, 74, 98],
      [6, 30, 54, 78, 102],
      [6, 28, 54, 80, 106],
      [6, 32, 58, 84, 110],
      [6, 30, 58, 86, 114],
      [6, 34, 62, 90, 118],
      [6, 26, 50, 74, 98, 122],
      [6, 30, 54, 78, 102, 126],
      [6, 26, 52, 78, 104, 130],
      [6, 30, 56, 82, 108, 134],
      [6, 34, 60, 86, 112, 138],
      [6, 30, 58, 86, 114, 142],
      [6, 34, 62, 90, 118, 146],
      [6, 30, 54, 78, 102, 126, 150],
      [6, 24, 50, 76, 102, 128, 154],
      [6, 28, 54, 80, 106, 132, 158],
      [6, 32, 58, 84, 110, 136, 162],
      [6, 26, 54, 82, 110, 138, 166],
      [6, 30, 58, 86, 114, 142, 170]
    ];
    var G15 = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0);
    var G18 = (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0);
    var G15_MASK = (1 << 14) | (1 << 12) | (1 << 10) | (1 << 4) | (1 << 1);

    var _this = {};

    var getBCHDigit = function(data) {
      var digit = 0;
      while (data != 0) {
        digit += 1;
        data >>>= 1;
      }
      return digit;
    };

    _this.getBCHTypeInfo = function(data) {
      var d = data << 10;
      while (getBCHDigit(d) - getBCHDigit(G15) >= 0) {
        d ^= (G15 << (getBCHDigit(d) - getBCHDigit(G15) ) );
      }
      return ( (data << 10) | d) ^ G15_MASK;
    };

    _this.getBCHTypeNumber = function(data) {
      var d = data << 12;
      while (getBCHDigit(d) - getBCHDigit(G18) >= 0) {
        d ^= (G18 << (getBCHDigit(d) - getBCHDigit(G18) ) );
      }
      return (data << 12) | d;
    };

    _this.getPatternPosition = function(typeNumber) {
      return PATTERN_POSITION_TABLE[typeNumber - 1];
    };

    _this.getMaskFunction = function(maskPattern) {

      switch (maskPattern) {

      case QRMaskPattern.PATTERN000 :
        return function(i, j) { return (i + j) % 2 == 0; };
      case QRMaskPattern.PATTERN001 :
        return function(i, j) { return i % 2 == 0; };
      case QRMaskPattern.PATTERN010 :
        return function(i, j) { return j % 3 == 0; };
      case QRMaskPattern.PATTERN011 :
        return function(i, j) { return (i + j) % 3 == 0; };
      case QRMaskPattern.PATTERN100 :
        return function(i, j) { return (Math.floor(i / 2) + Math.floor(j / 3) ) % 2 == 0; };
      case QRMaskPattern.PATTERN101 :
        return function(i, j) { return (i * j) % 2 + (i * j) % 3 == 0; };
      case QRMaskPattern.PATTERN110 :
        return function(i, j) { return ( (i * j) % 2 + (i * j) % 3) % 2 == 0; };
      case QRMaskPattern.PATTERN111 :
        return function(i, j) { return ( (i * j) % 3 + (i + j) % 2) % 2 == 0; };

      default :
        throw 'bad maskPattern:' + maskPattern;
      }
    };

    _this.getErrorCorrectPolynomial = function(errorCorrectLength) {
      var a = qrPolynomial([1], 0);
      for (var i = 0; i < errorCorrectLength; i += 1) {
        a = a.multiply(qrPolynomial([1, QRMath.gexp(i)], 0) );
      }
      return a;
    };

    _this.getLengthInBits = function(mode, type) {

      if (1 <= type && type < 10) {

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 10;
        case QRMode.MODE_ALPHA_NUM : return 9;
        case QRMode.MODE_8BIT_BYTE : return 8;
        case QRMode.MODE_KANJI     : return 8;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 27) {

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 12;
        case QRMode.MODE_ALPHA_NUM : return 11;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 10;
        default :
          throw 'mode:' + mode;
        }

      } else if (type < 41) {

        switch(mode) {
        case QRMode.MODE_NUMBER    : return 14;
        case QRMode.MODE_ALPHA_NUM : return 13;
        case QRMode.MODE_8BIT_BYTE : return 16;
        case QRMode.MODE_KANJI     : return 12;
        default :
          throw 'mode:' + mode;
        }

      } else {
        throw 'type:' + type;
      }
    };

    _this.getLostPoint = function(qrcode) {

      var moduleCount = qrcode.getModuleCount();

      var lostPoint = 0;

      // LEVEL1

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount; col += 1) {

          var sameCount = 0;
          var dark = qrcode.isDark(row, col);

          for (var r = -1; r <= 1; r += 1) {

            if (row + r < 0 || moduleCount <= row + r) {
              continue;
            }

            for (var c = -1; c <= 1; c += 1) {

              if (col + c < 0 || moduleCount <= col + c) {
                continue;
              }

              if (r == 0 && c == 0) {
                continue;
              }

              if (dark == qrcode.isDark(row + r, col + c) ) {
                sameCount += 1;
              }
            }
          }

          if (sameCount > 5) {
            lostPoint += (3 + sameCount - 5);
          }
        }
      };

      // LEVEL2

      for (var row = 0; row < moduleCount - 1; row += 1) {
        for (var col = 0; col < moduleCount - 1; col += 1) {
          var count = 0;
          if (qrcode.isDark(row, col) ) count += 1;
          if (qrcode.isDark(row + 1, col) ) count += 1;
          if (qrcode.isDark(row, col + 1) ) count += 1;
          if (qrcode.isDark(row + 1, col + 1) ) count += 1;
          if (count == 0 || count == 4) {
            lostPoint += 3;
          }
        }
      }

      // LEVEL3

      for (var row = 0; row < moduleCount; row += 1) {
        for (var col = 0; col < moduleCount - 6; col += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row, col + 1)
              &&  qrcode.isDark(row, col + 2)
              &&  qrcode.isDark(row, col + 3)
              &&  qrcode.isDark(row, col + 4)
              && !qrcode.isDark(row, col + 5)
              &&  qrcode.isDark(row, col + 6) ) {
            lostPoint += 40;
          }
        }
      }

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount - 6; row += 1) {
          if (qrcode.isDark(row, col)
              && !qrcode.isDark(row + 1, col)
              &&  qrcode.isDark(row + 2, col)
              &&  qrcode.isDark(row + 3, col)
              &&  qrcode.isDark(row + 4, col)
              && !qrcode.isDark(row + 5, col)
              &&  qrcode.isDark(row + 6, col) ) {
            lostPoint += 40;
          }
        }
      }

      // LEVEL4

      var darkCount = 0;

      for (var col = 0; col < moduleCount; col += 1) {
        for (var row = 0; row < moduleCount; row += 1) {
          if (qrcode.isDark(row, col) ) {
            darkCount += 1;
          }
        }
      }

      var ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;
      lostPoint += ratio * 10;

      return lostPoint;
    };

    return _this;
  }();

  var QRMath = function() {

    var EXP_TABLE = new Array(256);
    var LOG_TABLE = new Array(256);

    // initialize tables
    for (var i = 0; i < 8; i += 1) {
      EXP_TABLE[i] = 1 << i;
    }
    for (var i = 8; i < 256; i += 1) {
      EXP_TABLE[i] = EXP_TABLE[i - 4]
        ^ EXP_TABLE[i - 5]
        ^ EXP_TABLE[i - 6]
        ^ EXP_TABLE[i - 8];
    }
    for (var i = 0; i < 255; i += 1) {
      LOG_TABLE[EXP_TABLE[i] ] = i;
    }

    var _this = {};

    _this.glog = function(n) {

      if (n < 1) {
        throw 'glog(' + n + ')';
      }

      return LOG_TABLE[n];
    };

    _this.gexp = function(n) {

      while (n < 0) {
        n += 255;
      }

      while (n >= 256) {
        n -= 255;
      }

      return EXP_TABLE[n];
    };

    return _this;
  }();

  function qrPolynomial(num, shift) {

    if (typeof num.length == 'undefined') {
      throw num.length + '/' + shift;
    }

    var _num = function() {
      var offset = 0;
      while (offset < num.length && num[offset] == 0) {
        offset += 1;
      }
      var _num = new Array(num.length - offset + shift);
      for (var i = 0; i < num.length - offset; i += 1) {
        _num[i] = num[i + offset];
      }
      return _num;
    }();

    var _this = {};

    _this.getAt = function(index) {
      return _num[index];
    };

    _this.getLength = function() {
      return _num.length;
    };

    _this.multiply = function(e) {

      var num = new Array(_this.getLength() + e.getLength() - 1);

      for (var i = 0; i < _this.getLength(); i += 1) {
        for (var j = 0; j < e.getLength(); j += 1) {
          num[i + j] ^= QRMath.gexp(QRMath.glog(_this.getAt(i) ) + QRMath.glog(e.getAt(j) ) );
        }
      }

      return qrPolynomial(num, 0);
    };

    _this.mod = function(e) {

      if (_this.getLength() - e.getLength() < 0) {
        return _this;
      }

      var ratio = QRMath.glog(_this.getAt(0) ) - QRMath.glog(e.getAt(0) );

      var num = new Array(_this.getLength() );
      for (var i = 0; i < _this.getLength(); i += 1) {
        num[i] = _this.getAt(i);
      }

      for (var i = 0; i < e.getLength(); i += 1) {
        num[i] ^= QRMath.gexp(QRMath.glog(e.getAt(i) ) + ratio);
      }

      // recursive call
      return qrPolynomial(num, 0).mod(e);
    };

    return _this;
  };

  var QRRSBlock = function() {

    var RS_BLOCK_TABLE = [

      // L
      // M
      // Q
      // H

      // 1
      [1, 26, 19],
      [1, 26, 16],
      [1, 26, 13],
      [1, 26, 9],

      // 2
      [1, 44, 34],
      [1, 44, 28],
      [1, 44, 22],
      [1, 44, 16],

      // 3
      [1, 70, 55],
      [1, 70, 44],
      [2, 35, 17],
      [2, 35, 13],

      // 4
      [1, 100, 80],
      [2, 50, 32],
      [2, 50, 24],
      [4, 25, 9],

      // 5
      [1, 134, 108],
      [2, 67, 43],
      [2, 33, 15, 2, 34, 16],
      [2, 33, 11, 2, 34, 12],

      // 6
      [2, 86, 68],
      [4, 43, 27],
      [4, 43, 19],
      [4, 43, 15],

      // 7
      [2, 98, 78],
      [4, 49, 31],
      [2, 32, 14, 4, 33, 15],
      [4, 39, 13, 1, 40, 14],

      // 8
      [2, 121, 97],
      [2, 60, 38, 2, 61, 39],
      [4, 40, 18, 2, 41, 19],
      [4, 40, 14, 2, 41, 15],

      // 9
      [2, 146, 116],
      [3, 58, 36, 2, 59, 37],
      [4, 36, 16, 4, 37, 17],
      [4, 36, 12, 4, 37, 13],

      // 10
      [2, 86, 68, 2, 87, 69],
      [4, 69, 43, 1, 70, 44],
      [6, 43, 19, 2, 44, 20],
      [6, 43, 15, 2, 44, 16],

      // 11
      [4, 101, 81],
      [1, 80, 50, 4, 81, 51],
      [4, 50, 22, 4, 51, 23],
      [3, 36, 12, 8, 37, 13],

      // 12
      [2, 116, 92, 2, 117, 93],
      [6, 58, 36, 2, 59, 37],
      [4, 46, 20, 6, 47, 21],
      [7, 42, 14, 4, 43, 15],

      // 13
      [4, 133, 107],
      [8, 59, 37, 1, 60, 38],
      [8, 44, 20, 4, 45, 21],
      [12, 33, 11, 4, 34, 12],

      // 14
      [3, 145, 115, 1, 146, 116],
      [4, 64, 40, 5, 65, 41],
      [11, 36, 16, 5, 37, 17],
      [11, 36, 12, 5, 37, 13],

      // 15
      [5, 109, 87, 1, 110, 88],
      [5, 65, 41, 5, 66, 42],
      [5, 54, 24, 7, 55, 25],
      [11, 36, 12, 7, 37, 13],

      // 16
      [5, 122, 98, 1, 123, 99],
      [7, 73, 45, 3, 74, 46],
      [15, 43, 19, 2, 44, 20],
      [3, 45, 15, 13, 46, 16],

      // 17
      [1, 135, 107, 5, 136, 108],
      [10, 74, 46, 1, 75, 47],
      [1, 50, 22, 15, 51, 23],
      [2, 42, 14, 17, 43, 15],

      // 18
      [5, 150, 120, 1, 151, 121],
      [9, 69, 43, 4, 70, 44],
      [17, 50, 22, 1, 51, 23],
      [2, 42, 14, 19, 43, 15],

      // 19
      [3, 141, 113, 4, 142, 114],
      [3, 70, 44, 11, 71, 45],
      [17, 47, 21, 4, 48, 22],
      [9, 39, 13, 16, 40, 14],

      // 20
      [3, 135, 107, 5, 136, 108],
      [3, 67, 41, 13, 68, 42],
      [15, 54, 24, 5, 55, 25],
      [15, 43, 15, 10, 44, 16],

      // 21
      [4, 144, 116, 4, 145, 117],
      [17, 68, 42],
      [17, 50, 22, 6, 51, 23],
      [19, 46, 16, 6, 47, 17],

      // 22
      [2, 139, 111, 7, 140, 112],
      [17, 74, 46],
      [7, 54, 24, 16, 55, 25],
      [34, 37, 13],

      // 23
      [4, 151, 121, 5, 152, 122],
      [4, 75, 47, 14, 76, 48],
      [11, 54, 24, 14, 55, 25],
      [16, 45, 15, 14, 46, 16],

      // 24
      [6, 147, 117, 4, 148, 118],
      [6, 73, 45, 14, 74, 46],
      [11, 54, 24, 16, 55, 25],
      [30, 46, 16, 2, 47, 17],

      // 25
      [8, 132, 106, 4, 133, 107],
      [8, 75, 47, 13, 76, 48],
      [7, 54, 24, 22, 55, 25],
      [22, 45, 15, 13, 46, 16],

      // 26
      [10, 142, 114, 2, 143, 115],
      [19, 74, 46, 4, 75, 47],
      [28, 50, 22, 6, 51, 23],
      [33, 46, 16, 4, 47, 17],

      // 27
      [8, 152, 122, 4, 153, 123],
      [22, 73, 45, 3, 74, 46],
      [8, 53, 23, 26, 54, 24],
      [12, 45, 15, 28, 46, 16],

      // 28
      [3, 147, 117, 10, 148, 118],
      [3, 73, 45, 23, 74, 46],
      [4, 54, 24, 31, 55, 25],
      [11, 45, 15, 31, 46, 16],

      // 29
      [7, 146, 116, 7, 147, 117],
      [21, 73, 45, 7, 74, 46],
      [1, 53, 23, 37, 54, 24],
      [19, 45, 15, 26, 46, 16],

      // 30
      [5, 145, 115, 10, 146, 116],
      [19, 75, 47, 10, 76, 48],
      [15, 54, 24, 25, 55, 25],
      [23, 45, 15, 25, 46, 16],

      // 31
      [13, 145, 115, 3, 146, 116],
      [2, 74, 46, 29, 75, 47],
      [42, 54, 24, 1, 55, 25],
      [23, 45, 15, 28, 46, 16],

      // 32
      [17, 145, 115],
      [10, 74, 46, 23, 75, 47],
      [10, 54, 24, 35, 55, 25],
      [19, 45, 15, 35, 46, 16],

      // 33
      [17, 145, 115, 1, 146, 116],
      [14, 74, 46, 21, 75, 47],
      [29, 54, 24, 19, 55, 25],
      [11, 45, 15, 46, 46, 16],

      // 34
      [13, 145, 115, 6, 146, 116],
      [14, 74, 46, 23, 75, 47],
      [44, 54, 24, 7, 55, 25],
      [59, 46, 16, 1, 47, 17],

      // 35
      [12, 151, 121, 7, 152, 122],
      [12, 75, 47, 26, 76, 48],
      [39, 54, 24, 14, 55, 25],
      [22, 45, 15, 41, 46, 16],

      // 36
      [6, 151, 121, 14, 152, 122],
      [6, 75, 47, 34, 76, 48],
      [46, 54, 24, 10, 55, 25],
      [2, 45, 15, 64, 46, 16],

      // 37
      [17, 152, 122, 4, 153, 123],
      [29, 74, 46, 14, 75, 47],
      [49, 54, 24, 10, 55, 25],
      [24, 45, 15, 46, 46, 16],

      // 38
      [4, 152, 122, 18, 153, 123],
      [13, 74, 46, 32, 75, 47],
      [48, 54, 24, 14, 55, 25],
      [42, 45, 15, 32, 46, 16],

      // 39
      [20, 147, 117, 4, 148, 118],
      [40, 75, 47, 7, 76, 48],
      [43, 54, 24, 22, 55, 25],
      [10, 45, 15, 67, 46, 16],

      // 40
      [19, 148, 118, 6, 149, 119],
      [18, 75, 47, 31, 76, 48],
      [34, 54, 24, 34, 55, 25],
      [20, 45, 15, 61, 46, 16]
    ];

    var qrRSBlock = function(totalCount, dataCount) {
      var _this = {};
      _this.totalCount = totalCount;
      _this.dataCount = dataCount;
      return _this;
    };

    var _this = {};

    var getRsBlockTable = function(typeNumber, errorCorrectionLevel) {

      switch(errorCorrectionLevel) {
      case QRErrorCorrectionLevel.L :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];
      case QRErrorCorrectionLevel.M :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];
      case QRErrorCorrectionLevel.Q :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];
      case QRErrorCorrectionLevel.H :
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];
      default :
        return undefined;
      }
    };

    _this.getRSBlocks = function(typeNumber, errorCorrectionLevel) {

      var rsBlock = getRsBlockTable(typeNumber, errorCorrectionLevel);

      if (typeof rsBlock == 'undefined') {
        throw 'bad rs block @ typeNumber:' + typeNumber +
            '/errorCorrectionLevel:' + errorCorrectionLevel;
      }

      var length = rsBlock.length / 3;

      var list = [];

      for (var i = 0; i < length; i += 1) {

        var count = rsBlock[i * 3 + 0];
        var totalCount = rsBlock[i * 3 + 1];
        var dataCount = rsBlock[i * 3 + 2];

        for (var j = 0; j < count; j += 1) {
          list.push(qrRSBlock(totalCount, dataCount) );
        }
      }

      return list;
    };

    return _this;
  }();

  var qrBitBuffer = function() {

    var _buffer = [];
    var _length = 0;

    var _this = {};

    _this.getBuffer = function() {
      return _buffer;
    };

    _this.getAt = function(index) {
      var bufIndex = Math.floor(index / 8);
      return ( (_buffer[bufIndex] >>> (7 - index % 8) ) & 1) == 1;
    };

    _this.put = function(num, length) {
      for (var i = 0; i < length; i += 1) {
        _this.putBit( ( (num >>> (length - i - 1) ) & 1) == 1);
      }
    };

    _this.getLengthInBits = function() {
      return _length;
    };

    _this.putBit = function(bit) {

      var bufIndex = Math.floor(_length / 8);
      if (_buffer.length <= bufIndex) {
        _buffer.push(0);
      }

      if (bit) {
        _buffer[bufIndex] |= (0x80 >>> (_length % 8) );
      }

      _length += 1;
    };

    return _this;
  };

  var qr8BitByte = function(data) {

    var _mode = QRMode.MODE_8BIT_BYTE;
    var _bytes = qrcode.stringToBytes(data);

    var _this = {};

    _this.getMode = function() {
      return _mode;
    };

    _this.getLength = function() {
      return _bytes.length;
    };

    _this.write = function(buffer) {
      for (var i = 0; i < _bytes.length; i += 1) {
        buffer.put(_bytes[i], 8);
      }
    };

    return _this;
  };

  return qrcode;
}();

function qrToSvg(qr) {
  var n = qr.getModuleCount();
  var scale = 5, margin = 4;
  var size = (n + margin * 2) * scale;
  var path = "";
  for (var r = 0; r < n; r += 1) {
    for (var c = 0; c < n; c += 1) {
      if (qr.isDark(r, c)) {
        var x = (c + margin) * scale, y = (r + margin) * scale;
        path += "M" + x + "," + y + "h" + scale + "v" + scale + "h-" + scale + "z";
      }
    }
  }
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + size + ' ' + size +
    '" width="' + size + '" height="' + size + '" role="img" aria-label="MFA setup QR code">' +
    '<rect width="100%" height="100%" fill="#fff"/><path d="' + path + '" fill="#000"/></svg>';
}

/* ---------- Security Settings (password, MFA, whitelist-my-ip) ---------- */

function closeModal() { $("#modal-root").innerHTML = ""; }
function modalOpen(html) {
  $("#modal-root").innerHTML = '<div class="modal-bg"><div class="modal" style="max-width:480px">' + html + "</div></div>";
}
function secNotice(msg, kind) {
  var el = $("#sec-notice");
  if (el) el.innerHTML = msg ? '<div class="notice ' + (kind || "err") + '">' + esc(msg) + "</div>" : "";
}

async function openSecuritySettings() {
  try {
    var res = await fetch("api/config", { headers: { "X-CSRF-Token": CSRF } });
    if (res.status === 401) { location.href = "login"; return; }
    if (res.ok) DATA = await res.json();
  } catch (e) { /* fall back to whatever DATA already has */ }
  renderSecurityMain();
}

function renderSecurityMain() {
  var st = DATA.status || {};
  modalOpen(
    '<h3 style="margin-top:0">Security Settings</h3>' +
    '<div id="sec-notice"></div>' +
    '<h4 style="margin-bottom:6px">Change password</h4>' +
    '<div class="field"><label for="sec-cur-pw">Current password</label><input id="sec-cur-pw" type="password" autocomplete="current-password"></div>' +
    '<div class="field"><label for="sec-new-pw">New password</label><input id="sec-new-pw" type="password" autocomplete="new-password"></div>' +
    '<div class="field"><label for="sec-new-pw2">Confirm new password</label><input id="sec-new-pw2" type="password" autocomplete="new-password">' +
    '<button class="small" id="sec-gen-pw" type="button" style="margin-top:6px">Generate password</button></div>' +
    '<button class="primary" id="sec-change-pw" type="button">Change password</button>' +
    '<hr style="border-color:var(--border);margin:18px 0">' +
    '<h4 style="margin-bottom:6px">Two-factor authentication (MFA)</h4>' +
    '<div class="kv">' + (st.mfaEnabled
      ? "<div><b>Status</b>" + pill(true, "enabled", "") + "</div>" +
        "<div><b>Backup codes</b>" + (st.backupCodesRemaining != null ? st.backupCodesRemaining + " remaining" : "n/a") + "</div>"
      : "<div><b>Status</b>" + pill(false, "", "not enabled", true) + "</div>") +
    "</div>" +
    '<div class="row" style="margin-top:10px">' + (st.mfaEnabled
      ? '<button class="small" id="sec-mfa-regen" type="button">Regenerate backup codes</button>' +
        '<button class="small danger" id="sec-mfa-disable" type="button">Disable MFA</button>'
      : '<button class="primary" id="sec-mfa-enable" type="button">Enable MFA</button>') +
    "</div>" +
    '<hr style="border-color:var(--border);margin:18px 0">' +
    '<h4 style="margin-bottom:6px">Access</h4>' +
    '<div class="row"><button class="small" id="sec-whitelist-me" type="button">Whitelist my IP' +
      (st.ip ? " (" + esc(st.ip) + ")" : "") + "</button></div>" +
    (st.role === "master_admin" ?
      '<hr style="border-color:var(--border);margin:18px 0">' +
      '<h4 style="margin-bottom:6px">Admin accounts</h4>' +
      '<div class="row"><button class="small" id="sec-accounts" type="button">Manage admin accounts</button></div>'
      : "") +
    '<div class="row" style="margin-top:18px;justify-content:flex-end"><button id="sec-close" type="button">Close</button></div>'
  );

  $("#sec-close").addEventListener("click", closeModal);
  if (st.role === "master_admin") $("#sec-accounts").addEventListener("click", renderAccountsList);
  wirePasswordGenerator("#sec-gen-pw", "#sec-new-pw", "#sec-new-pw2");

  $("#sec-change-pw").addEventListener("click", async () => {
    var cur = $("#sec-cur-pw").value;
    var n1 = $("#sec-new-pw").value;
    var n2 = $("#sec-new-pw2").value;
    if (n1 !== n2) { secNotice("New passwords do not match."); return; }
    if (n1.length < 12) { secNotice("New password must be at least 12 characters."); return; }
    var r = await api("api/security/change-password", { currentPassword: cur, newPassword: n1 });
    if (r.ok && r.data && r.data.ok) {
      secNotice("Password changed. Other signed-in sessions have been signed out.", "ok");
      $("#sec-cur-pw").value = ""; $("#sec-new-pw").value = ""; $("#sec-new-pw2").value = "";
    } else {
      secNotice((r.data && r.data.error) || "Password change failed.");
    }
  });

  $("#sec-whitelist-me").addEventListener("click", async () => {
    var r = await api("api/security/whitelist-me", {});
    if (r.ok && r.data && r.data.ok) {
      secNotice((r.data.added ? "Added " : "Already whitelisted: ") + r.data.ip, "ok");
    } else {
      secNotice((r.data && r.data.error) || "Failed to whitelist IP.");
    }
  });

  if (st.mfaEnabled) {
    $("#sec-mfa-regen").addEventListener("click", renderMfaRegen);
    $("#sec-mfa-disable").addEventListener("click", renderMfaDisable);
  } else {
    $("#sec-mfa-enable").addEventListener("click", startMfaSetup);
  }
}

// Asks for the current password first - the server requires it, so a session
// cookie alone can't enroll a new authenticator.
function startMfaSetup() {
  modalOpen(
    '<h3 style="margin-top:0">Enable MFA</h3>' +
    '<div id="sec-notice"></div>' +
    '<p class="muted">Confirm your current password to continue.</p>' +
    '<div class="field"><label for="sec-mfa-pw">Current password</label><input id="sec-mfa-pw" type="password" autocomplete="current-password" autofocus></div>' +
    '<div class="row" style="justify-content:flex-end">' +
    '<button id="sec-back" type="button">Back</button>' +
    '<button class="primary" id="sec-mfa-start" type="button">Continue</button>' +
    "</div>"
  );
  $("#sec-back").addEventListener("click", renderSecurityMain);
  $("#sec-mfa-start").addEventListener("click", async () => {
    var r = await api("api/security/mfa/setup", { currentPassword: $("#sec-mfa-pw").value });
    if (!(r.ok && r.data && r.data.ok)) { secNotice((r.data && r.data.error) || "Could not start MFA setup."); return; }
    renderMfaSetupQr(r.data.secret, r.data.otpauthUrl);
  });
}

function renderMfaSetupQr(secret, otpauthUrl) {
  var svg = "";
  try {
    var qr = qrcode(0, "M");
    qr.addData(otpauthUrl);
    qr.make();
    svg = qrToSvg(qr);
  } catch (e) { svg = ""; }

  modalOpen(
    '<h3 style="margin-top:0">Enable MFA</h3>' +
    '<div id="sec-notice"></div>' +
    '<p class="muted">Scan this with Google Authenticator or another TOTP app, or enter the secret manually.</p>' +
    (svg ? '<div class="qr-wrap">' + svg + "</div>" : "") +
    '<div class="field"><label>Secret (manual entry)</label><div class="kv"><div><span class="muted" style="word-break:break-all">' +
      esc(secret) + "</span></div></div></div>" +
    '<div class="field"><label for="sec-mfa-code">6-digit code</label><input id="sec-mfa-code" type="text" inputmode="numeric" autocomplete="one-time-code" autofocus></div>' +
    '<div class="row" style="justify-content:flex-end">' +
    '<button id="sec-back" type="button">Back</button>' +
    '<button class="primary" id="sec-mfa-confirm" type="button">Verify &amp; enable</button>' +
    "</div>"
  );
  $("#sec-back").addEventListener("click", renderSecurityMain);
  $("#sec-mfa-confirm").addEventListener("click", async () => {
    var code = $("#sec-mfa-code").value.trim();
    var r = await api("api/security/mfa/confirm", { code: code });
    if (r.ok && r.data && r.data.ok) {
      DATA.status.mfaEnabled = true;
      renderBackupCodes(r.data.backupCodes,
        "MFA is now enabled. Save these backup codes somewhere safe — each works once, and this is the only time they'll be shown.");
    } else {
      secNotice((r.data && r.data.error) || "Invalid code.");
    }
  });
}

function renderBackupCodes(codes, introText) {
  modalOpen(
    '<h3 style="margin-top:0">Backup codes</h3>' +
    '<p class="muted">' + esc(introText) + "</p>" +
    '<div class="backup-codes">' + codes.map(function (c) { return "<div>" + esc(c) + "</div>"; }).join("") + "</div>" +
    '<label class="toggle-row" style="margin-top:14px"><input type="checkbox" id="sec-codes-ack"> I have saved these codes</label>' +
    '<div class="row" style="margin-top:12px;justify-content:flex-end">' +
    '<button class="primary" id="sec-codes-done" type="button" disabled>Done</button>' +
    "</div>"
  );
  $("#sec-codes-ack").addEventListener("change", (e) => { $("#sec-codes-done").disabled = !e.target.checked; });
  $("#sec-codes-done").addEventListener("click", () => { closeModal(); });
}

function renderMfaRegen() {
  modalOpen(
    '<h3 style="margin-top:0">Regenerate backup codes</h3>' +
    '<div id="sec-notice"></div>' +
    '<p class="muted">Old backup codes stop working immediately. Enter your current password to confirm.</p>' +
    '<div class="field"><label for="sec-regen-pw">Current password</label><input id="sec-regen-pw" type="password" autocomplete="current-password"></div>' +
    '<div class="row" style="justify-content:flex-end">' +
    '<button id="sec-back" type="button">Back</button>' +
    '<button class="primary" id="sec-regen-go" type="button">Regenerate</button>' +
    "</div>"
  );
  $("#sec-back").addEventListener("click", renderSecurityMain);
  $("#sec-regen-go").addEventListener("click", async () => {
    var pw = $("#sec-regen-pw").value;
    var r = await api("api/security/mfa/regenerate-backup-codes", { currentPassword: pw });
    if (r.ok && r.data && r.data.ok) {
      renderBackupCodes(r.data.backupCodes, "New backup codes generated. The old ones no longer work.");
    } else {
      secNotice((r.data && r.data.error) || "Failed to regenerate codes.");
    }
  });
}

function renderMfaDisable() {
  modalOpen(
    '<h3 style="margin-top:0">Disable MFA</h3>' +
    '<div id="sec-notice"></div>' +
    '<p class="muted">Requires your password and one more code (from your authenticator app or a backup code).</p>' +
    '<div class="field"><label for="sec-dis-pw">Current password</label><input id="sec-dis-pw" type="password" autocomplete="current-password"></div>' +
    '<div class="field"><label for="sec-dis-code">6-digit code or backup code</label><input id="sec-dis-code" type="text" autocomplete="one-time-code"></div>' +
    '<div class="row" style="justify-content:flex-end">' +
    '<button id="sec-back" type="button">Back</button>' +
    '<button class="danger" id="sec-dis-go" type="button">Disable MFA</button>' +
    "</div>"
  );
  $("#sec-back").addEventListener("click", renderSecurityMain);
  $("#sec-dis-go").addEventListener("click", async () => {
    var pw = $("#sec-dis-pw").value;
    var raw = $("#sec-dis-code").value.trim();
    var body = { currentPassword: pw };
    if (raw.indexOf("-") !== -1) body.backupCode = raw; else body.code = raw;
    var r = await api("api/security/mfa/disable", body);
    if (r.ok && r.data && r.data.ok) {
      DATA.status.mfaEnabled = false;
      notice("ok", "MFA disabled.");
      renderSecurityMain();
    } else {
      secNotice((r.data && r.data.error) || "Failed to disable MFA.");
    }
  });
}

/* ---------- Admin accounts (owner only) ---------- */

async function renderAccountsList() {
  modalOpen(
    '<h3 style="margin-top:0">Admin accounts</h3>' +
    '<div id="sec-notice"></div>' +
    '<div id="accounts-table" class="muted">Loading…</div>' +
    '<div class="row" style="margin-top:14px"><button class="primary" id="acct-add" type="button">Add admin account</button></div>' +
    '<div class="row" style="margin-top:18px;justify-content:flex-end"><button id="sec-back" type="button">Back</button></div>'
  );
  $("#sec-back").addEventListener("click", renderSecurityMain);
  $("#acct-add").addEventListener("click", renderAddAccount);

  let r, d;
  try {
    r = await fetch("api/security/accounts", { headers: { "X-CSRF-Token": CSRF } });
    d = await r.json();
  } catch (e) {
    $("#accounts-table").innerHTML = '<div class="notice err">' + esc(e.message) + "</div>";
    return;
  }
  if (!r.ok) {
    $("#accounts-table").innerHTML = '<div class="notice err">' + esc((d && d.error) || "Failed to load accounts.") + "</div>";
    return;
  }
  renderAccountsTable(d.accounts || []);
}

const ROLE_LABELS = { master_admin: "Global Admin", firewall_admin: "Firewall Admin" };
function roleLabel(role) { return ROLE_LABELS[role] || role; }

function accountRow(a) {
  const isSelf = a.username === DATA.username;
  return "<tr><td>" + esc(a.username) + (isSelf ? ' <span class="muted">(you)</span>' : "") + "</td><td>" +
    esc(roleLabel(a.role)) + "</td><td>" + (a.mfaEnabled ? pill(true, "on", "") : pill(false, "", "off", true)) +
    "</td><td>" +
    '<button class="small" data-acct-mfareq="' + esc(a.username) + '" data-acct-mfareq-next="' + (a.mfaRequired ? "0" : "1") + '" type="button">' +
    (a.mfaRequired ? "Required" : "Optional") + "</button>" +
    "</td><td>" + esc(fmtDate(a.createdAt)) + "</td><td>" +
    (isSelf ? "" :
      '<button class="small" data-acct-resetpw="' + esc(a.username) + '" data-acct-role="' + esc(a.role) + '" type="button">Reset password</button> ' +
      '<button class="small danger" data-acct-del="' + esc(a.username) + '" data-acct-role="' + esc(a.role) + '" type="button">Delete</button>') +
    "</td></tr>";
}

function renderAccountsTable(accounts) {
  $("#accounts-table").innerHTML =
    '<div class="logtable-wrap"><table class="logtable"><thead><tr><th>Username</th><th>Role</th><th>MFA</th><th>MFA policy</th><th>Created</th><th></th></tr></thead><tbody>' +
    accounts.map(accountRow).join("") + "</tbody></table></div>";
  $("#accounts-table").querySelectorAll("[data-acct-del]").forEach((btn) => {
    btn.addEventListener("click", () => confirmDeleteAccount(btn.dataset.acctDel, btn.dataset.acctRole));
  });
  $("#accounts-table").querySelectorAll("[data-acct-resetpw]").forEach((btn) => {
    btn.addEventListener("click", () => renderResetPassword(btn.dataset.acctResetpw, btn.dataset.acctRole));
  });
  $("#accounts-table").querySelectorAll("[data-acct-mfareq]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const username = btn.dataset.acctMfareq;
      const required = btn.dataset.acctMfareqNext === "1";
      btn.disabled = true;
      const r = await api("api/security/accounts/set-mfa-required", { username: username, required: required });
      if (r.ok && r.data && r.data.ok) {
        notice("ok", 'MFA policy for "' + username + '" set to ' + (required ? "required" : "optional") + ".");
        await renderAccountsList();
      } else {
        btn.disabled = false;
        secNotice((r.data && r.data.error) || "Failed to update MFA policy.");
      }
    });
  });
}

function confirmDeleteAccount(username, role) {
  modalOpen(
    '<h3 style="margin-top:0">Delete admin account?</h3>' +
    '<p class="muted">"' + esc(username) + '" (' + esc(roleLabel(role)) + ") will lose access immediately, including any active session.</p>" +
    '<div class="row" style="margin-top:18px;justify-content:flex-end">' +
    '<button id="acctdel-cancel" type="button">Cancel</button>' +
    '<button class="danger" id="acctdel-go" type="button">Delete</button></div>'
  );
  $("#acctdel-cancel").addEventListener("click", renderAccountsList);
  $("#acctdel-go").addEventListener("click", async () => {
    const r = await api("api/security/accounts/delete", { username: username });
    await renderAccountsList();
    if (r.ok && r.data && r.data.ok) notice("ok", 'Deleted admin account "' + username + '".');
    else secNotice((r.data && r.data.error) || "Failed to delete account.");
  });
}

function renderResetPassword(username, role) {
  modalOpen(
    '<h3 style="margin-top:0">Reset password</h3>' +
    '<p class="muted">Sets a new password for "' + esc(username) + '" (' + esc(roleLabel(role)) + ") without needing its " +
    "current one. Any active session on this account is signed out immediately, and it will need this new password " +
    "next time it signs in.</p>" +
    '<div id="sec-notice"></div>' +
    '<div class="field"><label for="resetpw-new">New password</label><input id="resetpw-new" type="password" autocomplete="new-password"></div>' +
    '<div class="field"><label for="resetpw-new2">Confirm new password</label><input id="resetpw-new2" type="password" autocomplete="new-password">' +
    '<button class="small" id="resetpw-gen" type="button" style="margin-top:6px">Generate password</button></div>' +
    '<div class="row" style="margin-top:18px;justify-content:flex-end">' +
    '<button id="resetpw-cancel" type="button">Cancel</button>' +
    '<button class="primary" id="resetpw-go" type="button">Reset password</button></div>'
  );
  wirePasswordGenerator("#resetpw-gen", "#resetpw-new", "#resetpw-new2");
  $("#resetpw-cancel").addEventListener("click", renderAccountsList);
  $("#resetpw-go").addEventListener("click", async () => {
    const pw1 = $("#resetpw-new").value;
    const pw2 = $("#resetpw-new2").value;
    if (pw1 !== pw2) { secNotice("Passwords do not match."); return; }
    if (pw1.length < 12) { secNotice("Password must be at least 12 characters."); return; }
    const r = await api("api/security/accounts/reset-password", { username: username, newPassword: pw1 });
    if (r.ok && r.data && r.data.ok) {
      notice("ok", 'Password reset for "' + username + '". Give the new password to its owner now.');
      await renderAccountsList();
    } else {
      secNotice((r.data && r.data.error) || "Failed to reset password.");
    }
  });
}

function renderAddAccount() {
  modalOpen(
    '<h3 style="margin-top:0">Add admin account</h3>' +
    '<div id="sec-notice"></div>' +
    '<div class="field"><label for="acct-user">Username</label><input id="acct-user" type="text" autocomplete="off">' +
    '<button class="small" id="acct-gen-user" type="button" style="margin-top:6px">Generate</button></div>' +
    '<div class="field"><label for="acct-pw">Password</label><input id="acct-pw" type="password" autocomplete="new-password"></div>' +
    '<div class="field"><label for="acct-pw2">Confirm password</label><input id="acct-pw2" type="password" autocomplete="new-password">' +
    '<button class="small" id="acct-gen-pw" type="button" style="margin-top:6px">Generate password</button></div>' +
    '<div class="field"><label for="acct-role">Role</label><select id="acct-role">' +
    '<option value="firewall_admin">Firewall Admin (day-to-day admin access)</option>' +
    '<option value="master_admin">Global Admin (can also manage other admin accounts)</option>' +
    "</select></div>" +
    '<label class="toggle-row"><input type="checkbox" id="acct-mfa-required"> Require MFA on this account</label>' +
    '<div class="row" style="justify-content:flex-end">' +
    '<button id="sec-back" type="button">Back</button>' +
    '<button class="primary" id="acct-create" type="button">Create</button>' +
    "</div>"
  );
  wireUsernameGenerator("#acct-gen-user", "#acct-user");
  wirePasswordGenerator("#acct-gen-pw", "#acct-pw", "#acct-pw2");
  $("#sec-back").addEventListener("click", renderAccountsList);
  $("#acct-create").addEventListener("click", async () => {
    const username = $("#acct-user").value.trim();
    const pw1 = $("#acct-pw").value;
    const pw2 = $("#acct-pw2").value;
    const role = $("#acct-role").value;
    const mfaRequired = $("#acct-mfa-required").checked;
    if (!username) { secNotice("Username cannot be empty."); return; }
    if (pw1 !== pw2) { secNotice("Passwords do not match."); return; }
    if (pw1.length < 12) { secNotice("Password must be at least 12 characters."); return; }
    const r = await api("api/security/accounts/create", { username: username, password: pw1, role: role, mfaRequired: mfaRequired });
    if (r.ok && r.data && r.data.ok) {
      notice("ok", 'Admin account "' + username + '" created.');
      await renderAccountsList();
    } else {
      secNotice((r.data && r.data.error) || "Failed to create account.");
    }
  });
}

load().catch((e) => notice("err", "Failed to load: " + e.message));
</script>
</body>
</html>`;
}

module.exports = { loginPage, mfaPage, mfaSetupRequiredPage, appPage, htmlEscape };
