// snoop-hook.cjs
// Universal Node/Bun fetch interceptor for snoop with dynamic host coverage
const fs = require('fs');
const path = require('path');
const os = require('os');

const SNOOP_PORT = process.env.SNOOP_PORT || '9999';
const SNOOP_PREFIX = `http://127.0.0.1:${SNOOP_PORT}/`;
// Channel id, injected as X-Snoop-Channel on every rewritten request so the
// daemon routes the capture to this channel's log dir and records it as the
// out-of-band harness identity. Explicit SNOOP_CHANNEL wins; otherwise it is
// derived from the host process (names match snoop's harness registry).
// Nothing recognisable = default channel (backward compatible).
function deriveChannel(rawHint) {
  const hint = (
    typeof rawHint === 'string'
      ? rawHint
      : [process.execPath, ...process.argv.slice(0, 2), process.title].join(' ')
  ).toLowerCase();
  if (hint.includes('pi-coding-agent') || /(?:^|[\s/])pi(?:\s|$)/.test(hint)) return 'pi';
  if (hint.includes('claude-code') || /(?:^|[\s/])claude(?:-cli)?(?:\s|$)/.test(hint)) return 'claude';
  if (hint.includes('codex')) return 'codex';
  if (hint.includes('opencode')) return 'opencode';
  if (hint.includes('antigravity') || /(?:^|[\s/])agy(?:\s|$)/.test(hint)) return 'agy';
  if (hint.includes('kimi-code') || /(?:^|[\s/])kimi(?:-cli)?(?:\s|$)/.test(hint)) return 'kimi';
  if (
    hint.includes('grok-build') ||
    hint.includes('/.grok/') ||
    /(?:^|[\s/])grok(?:-[^\s/]+)?(?:\s|$)/.test(hint)
  ) {
    return 'grok';
  }
  if (hint.includes('muse-bin') || /(?:^|[\s/])muse(?:\s|$)/.test(hint)) return 'muse';
  return '';
}
const SNOOP_CHANNEL = process.env.SNOOP_CHANNEL || deriveChannel();

// Offline floor: hosts captured even when pi's store and every manifest are
// missing or corrupt. Capture must never depend on the store. Everything else
// is derived (below), so do not add providers here: add them to pi, or to
// providers/*.json when the store cannot name them.
const STATIC_HOSTS = [
  'api.anthropic.com',
  'api.openai.com',
  'generativelanguage.googleapis.com',
  'cloudcode-pa.googleapis.com',
  'openrouter.ai',
  'api.deepseek.com',
  'api.groq.com',
  'api.together.xyz',
  'api.mistral.ai',
  'api.moonshot.ai',
  'chatgpt.com',
  'token-plan.ap-southeast-1.maas.aliyuncs.com'
];

// ---------------------------------------------------------------------------
// The host rule. src/pi_store.rs implements the identical rule in Rust; both
// are checked against the same fixtures (tests/provider_store_conformance_test.rs).
//
//   0. Trim ASCII whitespace.
//   1. Remove every `{...}` template token.
//   2. The scheme must be http, https, ws, or wss; otherwise no host.
//   3. The authority ends at the first `/`, `?`, or `#`; drop `user@`.
//   4. Split a trailing `:port` (bracketed IPv6 keeps its brackets).
//   5. Lowercase ASCII, strip leading characters outside [a-z0-9] (a template
//      token leaves `-aiplatform...` or `.example.com`), strip trailing dots.
//   6. The remainder must be a DNS-style name or a bracketed IPv6 literal.
//
// A host matches a request host when equal or when the request host ends with
// `.<host>`, so `aiplatform.googleapis.com` covers every `<region>-aiplatform...`.
// ---------------------------------------------------------------------------
function asciiLower(s) {
  return s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

function asciiTrim(s) {
  return s.replace(/^[ \t\n\r\v\f]+|[ \t\n\r\v\f]+$/g, '');
}

function hostFromBaseUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const cleaned = asciiTrim(rawUrl).replace(/\{[^}]*\}/g, '');
  const sep = cleaned.indexOf('://');
  if (sep < 0) return null;
  if (!['http', 'https', 'ws', 'wss'].includes(asciiLower(cleaned.slice(0, sep)))) return null;
  const rest = cleaned.slice(sep + 3);
  const cut = rest.search(/[\/?#]/);
  const authority = cut < 0 ? rest : rest.slice(0, cut);
  const hostport = authority.slice(authority.lastIndexOf('@') + 1);
  let hostRaw = hostport;
  if (hostport.startsWith('[')) {
    const end = hostport.indexOf(']');
    if (end >= 0) hostRaw = hostport.slice(0, end + 1);
  } else {
    const colon = hostport.lastIndexOf(':');
    if (colon >= 0 && /^[0-9]+$/.test(hostport.slice(colon + 1))) hostRaw = hostport.slice(0, colon);
  }
  let host = asciiLower(hostRaw);
  if (!host.startsWith('[')) host = host.replace(/^[^a-z0-9]+/, '').replace(/\.+$/, '');
  if (!host) return null;
  const valid = host.startsWith('[') ? /^\[[0-9a-f:.]+\]$/.test(host) : /^[a-z0-9][a-z0-9.-]*$/.test(host);
  return valid ? host : null;
}

function plainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// Hosts named by a parsed pi store ({providerId: {baseUrl?, models: [...]|{...}}})
// and a parsed models.json ({providers: {...}}). Reads baseUrl only: no model
// ids, no credentials. Mirrors PiStore::hosts().
function deriveStoreHosts(store, overrides) {
  const hosts = new Set();
  const add = (url) => {
    const h = hostFromBaseUrl(url);
    if (h) hosts.add(h);
  };
  const collect = (provider) => {
    if (!plainObject(provider)) return;
    add(provider.baseUrl);
    const models = Array.isArray(provider.models)
      ? provider.models
      : plainObject(provider.models)
        ? Object.values(provider.models)
        : [];
    for (const m of models) if (plainObject(m)) add(m.baseUrl);
  };
  const eachProvider = (map) => {
    if (!plainObject(map)) return;
    for (const [id, provider] of Object.entries(map)) {
      if (asciiTrim(id) === '') continue;
      collect(provider);
    }
  };
  eachProvider(store);
  if (plainObject(overrides)) eachProvider(overrides.providers);
  return hosts;
}

// pi's agent directory: PI_CODING_AGENT_DIR (leading `~/` expands to home),
// else ~/.pi/agent. Same as agent_dir_from() in src/pi_store.rs.
function piAgentDir() {
  const home = process.env.HOME || os.homedir() || '';
  const dir = process.env.PI_CODING_AGENT_DIR;
  if (dir) {
    if (dir === '~') return home;
    if (dir.startsWith('~/')) return path.join(home, dir.slice(2));
    return dir;
  }
  return path.join(home, '.pi', 'agent');
}

function readJsonFile(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    return null; // missing, unreadable, or corrupt: the store is advisory
  }
}

function readStoreHosts() {
  const dir = piAgentDir();
  return deriveStoreHosts(
    readJsonFile(path.join(dir, 'models-store.json')),
    readJsonFile(path.join(dir, 'models.json'))
  );
}

function deriveTargetHosts() {
  const hostSet = new Set(STATIC_HOSTS.map(h => h.toLowerCase()));
  const homeDir = process.env.HOME || os.homedir() || '';

  // 1. Hosts pi's store and models.json name (missing/corrupt = nothing).
  try {
    for (const host of readStoreHosts()) hostSet.add(host);
  } catch (e) {
    // Silent fallback on error
  }

  // 2. providers/*.json: hand-written and `snoop providers sync` manifests.
  const candidateDirs = [
    path.join(__dirname, 'providers'),
    path.join(__dirname, '..', 'providers'),
    path.join(process.cwd(), 'providers'),
    path.join(homeDir, '.snoop', 'providers'),
  ];

  for (const dirPath of candidateDirs) {
    try {
      if (fs.existsSync(dirPath) && fs.statSync(dirPath).isDirectory()) {
        const files = fs.readdirSync(dirPath);
        for (const file of files) {
          if (file.endsWith('.json')) {
            try {
              const pContent = fs.readFileSync(path.join(dirPath, file), 'utf8');
              const pData = JSON.parse(pContent);
              if (pData && pData.matching && Array.isArray(pData.matching.hosts)) {
                for (const h of pData.matching.hosts) {
                  if (typeof h === 'string' && h.trim()) {
                    hostSet.add(h.trim().toLowerCase());
                  }
                }
              }
              if (pData && Array.isArray(pData.hosts)) {
                for (const h of pData.hosts) {
                  if (typeof h === 'string' && h.trim()) {
                    hostSet.add(h.trim().toLowerCase());
                  }
                }
              }
            } catch (e) {
              // Ignore single file parse errors
            }
          }
        }
      }
    } catch (e) {
      // Ignore directory errors
    }
  }

  return Array.from(hostSet);
}

let TARGET_HOST_PATTERNS = STATIC_HOSTS;
try {
  TARGET_HOST_PATTERNS = deriveTargetHosts();
} catch (e) {
  TARGET_HOST_PATTERNS = STATIC_HOSTS;
}

// `snoop watch`: when SNOOP_WATCH_FILE is set, only hosts that file watches
// (while its window is active) go to the daemon. The file is re-read when its
// mtime changes, so enabling or disabling an endpoint takes effect in running
// processes. Missing or corrupt file = rewrite nothing. Mirrors
// WatchState::covers in src/watch.rs.
const WATCH_FILE = process.env.SNOOP_WATCH_FILE || '';
let watchCache = { file: '', mtimeMs: -1, hosts: [], expiresMs: null, active: false, backend: '' };

function loadWatchState(file) {
  let st;
  try {
    st = fs.statSync(file);
  } catch (e) {
    watchCache = { file, mtimeMs: -1, hosts: [], expiresMs: null, active: false, backend: '' };
    return watchCache;
  }
  if (watchCache.file === file && st.mtimeMs === watchCache.mtimeMs) return watchCache;
  const next = { file, mtimeMs: st.mtimeMs, hosts: [], expiresMs: null, active: false, backend: '' };
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    const endpoints = Array.isArray(data && data.endpoints) ? data.endpoints : [];
    for (const e of endpoints) {
      for (const h of (e && Array.isArray(e.hosts) ? e.hosts : [])) {
        if (typeof h === 'string' && h.trim()) next.hosts.push(h.trim().toLowerCase());
      }
    }
    next.expiresMs = data && data.expires_at ? Date.parse(data.expires_at) : null;
    next.active = endpoints.length > 0;
    next.backend = (data && typeof data.backend === 'string') ? data.backend : '';
  } catch (e) {
    // corrupt: capture nothing
  }
  watchCache = next;
  return watchCache;
}

function watchCovers(host, file = WATCH_FILE, nowMs = Date.now()) {
  const w = loadWatchState(file);
  if (!w.active) return false;
  if (w.expiresMs !== null && !(nowMs < w.expiresMs)) return false;
  const h = String(host).toLowerCase();
  return w.hosts.some(t => hostCovers(t, h));
}

// `host` is `target`, a subdomain of it, or (for targets of three or more
// labels) a hyphen-prefixed sibling such as `us-central1-aiplatform...` for
// pi's templated `{location}-aiplatform...`. Mirrors host_covers in
// src/provider_matcher.rs.
function hostCovers(target, host) {
  const t = String(target).toLowerCase();
  const h = String(host).toLowerCase();
  return h === t || h.endsWith('.' + t) ||
    ((t.match(/\./g) || []).length >= 2 && h.endsWith('-' + t));
}

function isSnoopTargetHost(urlStr) {
  try {
    // Accept either a full URL (`https://api.anthropic.com/...`) or a bare
    // host (`api.anthropic.com`), since the https.request shim passes
    // `parsed.host` (a bare host) while fetch passes a full URL string.
    // Match on the hostname, never host:port: the target list holds bare
    // hostnames, and a URL with an explicit port (localhost:11434,
    // 127.0.0.1:19802) must still match. Found 2026-10-04 when a loopback
    // preflight on a non-default port bypassed the daemon.
    let host;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(urlStr)) {
      host = new URL(urlStr).hostname.toLowerCase();
    } else {
      host = String(urlStr).toLowerCase().replace(/:\d+$/, '');
    }
    if (host.includes('oauth2.googleapis.com') || host.includes('accounts.google.com')) {
      return false;
    }
    if (WATCH_FILE) {
      const w = loadWatchState(WATCH_FILE);
      if (w.backend === 'envoy-sni' && host !== 'chatgpt.com' && !host.endsWith('.chatgpt.com')) {
        return false;
      }
      return watchCovers(host);
    }
    return TARGET_HOST_PATTERNS.some(p => hostCovers(p, host));
  } catch (e) {
    return false;
  }
}

function extractHeaders(headers) {
  const result = {};
  if (!headers) return result;
  try {
    if (typeof headers.forEach === 'function') {
      headers.forEach((val, key) => {
        if (key.toLowerCase() !== 'host') result[key] = val;
      });
      return result;
    }
    if (typeof headers.entries === 'function') {
      for (const [k, v] of headers.entries()) {
        if (k.toLowerCase() !== 'host') result[k] = v;
      }
      return result;
    }
  } catch (e) {}

  if (Array.isArray(headers)) {
    for (const item of headers) {
      if (Array.isArray(item) && item[0] && item[0].toLowerCase() !== 'host') {
        result[item[0]] = item[1];
      }
    }
  } else if (typeof headers === 'object') {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() !== 'host') result[k] = v;
    }
  }
  return result;
}

if (typeof globalThis.fetch === 'function') {
  const origFetch = globalThis.fetch;

  globalThis.fetch = async function (input, init) {
    let targetUrlStr = typeof input === 'string' ? input : (input?.url ? String(input.url) : String(input));

    // Already aimed at the proxy (ANTHROPIC_BASE_URL etc. rewritten by
    // `snoop start`): no URL rewrite needed, but the channel header still
    // has to ride along or the capture loses its out-of-band identity.
    if (SNOOP_CHANNEL && targetUrlStr.startsWith(SNOOP_PREFIX)) {
      const headersObj = {
        ...(input && typeof input === 'object' && input.headers ? extractHeaders(input.headers) : {}),
        ...extractHeaders(init?.headers),
      };
      headersObj['X-Snoop-Channel'] = SNOOP_CHANNEL;
      return origFetch.call(this, input, { ...(init || {}), headers: headersObj });
    }

    if (isSnoopTargetHost(targetUrlStr)) {
      const finalUrl = `${SNOOP_PREFIX}${targetUrlStr}`;

      if (typeof input === 'object' && input !== null && !(input instanceof URL) && input.url) {
        try {
          const clonedReq = input.clone();
          const method = init?.method || clonedReq.method || 'GET';
          const headersObj = {
            ...extractHeaders(clonedReq.headers),
            ...extractHeaders(init?.headers)
          };
          if (SNOOP_CHANNEL) headersObj['X-Snoop-Channel'] = SNOOP_CHANNEL;

          let body = init?.body;
          if (body === undefined && method !== 'GET' && method !== 'HEAD') {
            body = await clonedReq.arrayBuffer();
          }

          const finalInit = {
            ...init,
            method,
            headers: headersObj,
            body: body,
            duplex: body ? (init?.duplex || 'half') : undefined,
          };

          return await origFetch.call(this, finalUrl, finalInit);
        } catch {
          // Fall back if cloning fails
        }
      }

      const reqOptions = init || {};
      const headersObj = extractHeaders(reqOptions.headers);
      if (SNOOP_CHANNEL) headersObj['X-Snoop-Channel'] = SNOOP_CHANNEL;
      const finalInit = {
        ...reqOptions,
        headers: headersObj,
        duplex: reqOptions.body ? (reqOptions.duplex || 'half') : undefined,
      };

      try {
        return await origFetch.call(this, finalUrl, finalInit);
      } catch {
        return origFetch.call(this, input, init);
      }
    }

    return origFetch.call(this, input, init);
  };
}

const http = require('http');
const https = require('https');

const origHttpsRequest = https.request;
https.request = function (urlOrOptions, optionsOrCallback, callback) {
  let targetHost = '';
  let fullPath = '';
  let reqOptions = {};

  if (typeof urlOrOptions === 'string' || urlOrOptions instanceof URL) {
    let parsed;
    try {
      parsed = new URL(String(urlOrOptions));
    } catch {
      // Unparseable URL: not ours to route; let Node raise its own error.
      return origHttpsRequest.call(https, urlOrOptions, optionsOrCallback, callback);
    }
    targetHost = parsed.host;
    fullPath = parsed.pathname + parsed.search;
    if (typeof optionsOrCallback === 'object') {
      reqOptions = { ...optionsOrCallback };
    }
  } else if (typeof urlOrOptions === 'object' && urlOrOptions !== null) {
    reqOptions = { ...urlOrOptions };
    targetHost = reqOptions.host || reqOptions.hostname || '';
    fullPath = reqOptions.path || '/';
  }

  const cb = typeof optionsOrCallback === 'function' ? optionsOrCallback : callback;

  if (targetHost && isSnoopTargetHost(targetHost)) {
    const finalOptions = {
      ...reqOptions,
      host: '127.0.0.1',
      hostname: '127.0.0.1',
      port: parseInt(SNOOP_PORT, 10),
      path: `http://${targetHost}${fullPath}`,
      headers: {
        ...(reqOptions.headers || {}),
        host: targetHost,
        ...(SNOOP_CHANNEL ? { 'X-Snoop-Channel': SNOOP_CHANNEL } : {})
      }
    };
    return http.request(finalOptions, cb);
  }

  return origHttpsRequest.call(https, urlOrOptions, optionsOrCallback, callback);
};

// Exposed for the conformance and robustness tests; harmless when this file
// is loaded with `node -r`.
if (typeof module !== 'undefined' && module && module.exports) {
  Object.assign(module.exports, {
    deriveChannel,
    hostFromBaseUrl,
    deriveStoreHosts,
    readStoreHosts,
    deriveTargetHosts,
    isSnoopTargetHost,
    watchCovers,
    hostCovers,
  });
}
