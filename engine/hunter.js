// ============================================================================
//  HUNTER — Caçador de configs publicas (VLESS / VMess / Trojan / SS)
//  Coleta em CDNs mirror, parseia, testa TCP real e ranqueia.
//  Usado pelo server.js (Node) e replicado no rust-core (src/hunter.rs).
// ============================================================================
const https = require('https');
const net = require('net');
const tls = require('tls');
const dns = require('dns');

const UA =
  'Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';

// Fontes publicas (raw.githubusercontent.com). mirrors() reescreve para CDNs
// que costumam sobreviver a DPI de operadora movel.
const SOURCES = [
  { id: 'barry', url: 'https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt' },
  { id: 'mahdi', url: 'https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt' },
  { id: 'soroush', url: 'https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless' },
  { id: 'epodonios', url: 'https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt' },
  { id: 'rooster', url: 'https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt' }
];

// Bundle offline: sobrevive quando toda a rede externa e cortada.
const BUNDLED = `
vless://11111111-1111-1111-1111-111111111111@104.16.0.1:443?encryption=none&security=tls&sni=cdn.example.com&type=ws&host=cdn.example.com&path=%2F#offline-seed
`;

function mirrors(url) {
  const m = url.match(/^https:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\/(.+)$/);
  if (!m) return [url];
  const [, owner, repo, branch, path] = m;
  return [
    url,
    `https://cdn.jsdelivr.net/gh/${owner}/${repo}@${branch}/${path}`,
    `https://testingcf.jsdelivr.net/gh/${owner}/${repo}@${branch}/${path}`,
    `https://gcore.jsdelivr.net/gh/${owner}/${repo}@${branch}/${path}`,
    `https://cdn.statically.io/gh/${owner}/${repo}/${branch}/${path}`,
    `https://raw.githack.com/${owner}/${repo}/${branch}/${path}`
  ];
}

function get(url, timeoutMs = 9000) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      url,
      { timeout: timeoutMs, headers: { 'User-Agent': UA, Accept: '*/*' } },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          return resolve(get(res.headers.location, timeoutMs));
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error('HTTP ' + res.statusCode));
        }
        let data = '';
        res.setEncoding('utf8');
        res.on('data', (c) => {
          data += c;
          if (data.length > 4_000_000) req.destroy();
        });
        res.on('end', () => resolve(data));
      }
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

async function pullOne(url, timeoutMs) {
  for (const m of mirrors(url)) {
    try {
      const body = await get(m, timeoutMs);
      if (body && body.length > 40) return body;
    } catch (_) {}
  }
  return '';
}

// ---------------------------------------------------------------- parsers ---
function b64(s) {
  try {
    return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
  } catch (_) {
    return '';
  }
}

function hostOf(u) {
  if (!u) return '';
  const s = String(u).trim();
  const bracketed = s.match(/^\[([0-9a-fA-F:]+)\]/);
  if (bracketed) return bracketed[1];
  return s.split(':')[0].replace(/^\[|\]$/g, '');
}

function portOf(u, fallback) {
  if (!u) return fallback;
  const s = String(u).trim();
  const v6 = s.match(/^\[[0-9a-fA-F:]+\]:(\d+)/);
  if (v6) return Number(v6[1]);
  const parts = s.split(':');
  const p = Number(parts[parts.length - 1]);
  return Number.isFinite(p) && p > 0 && p < 65536 ? p : fallback;
}

function parseVless(raw) {
  const u = new URL(raw.replace(/^vless:\/\//, 'http://'));
  const id = decodeURIComponent(u.username);
  if (!id) return null;
  const q = u.searchParams;
  return {
    proto: 'vless',
    id,
    host: u.hostname,
    port: portOf(u.host, 443),
    sni: q.get('sni') || q.get('host') || u.hostname,
    wsHost: q.get('host') || '',
    wsPath: q.get('path') || '/',
    net: q.get('type') || 'tcp',
    tls: (q.get('security') || 'none') === 'tls',
    uri: raw
  };
}

function parseVmess(raw) {
  const body = b64(raw.replace(/^vmess:\/\//, '').split('#')[0]);
  if (!body) return null;
  let j;
  try {
    j = JSON.parse(body);
  } catch (_) {
    return null;
  }
  if (!j.add || !j.port) return null;
  return {
    proto: 'vmess',
    id: j.id,
    host: j.add,
    port: Number(j.port) || 443,
    sni: j.sni || j.host || j.add,
    wsHost: j.host || '',
    wsPath: j.path || '/',
    net: j.net || 'tcp',
    tls: j.tls === 'tls',
    uri: raw
  };
}

function parseTrojan(raw) {
  const u = new URL(raw.replace(/^trojan:\/\//, 'http://'));
  if (!u.username) return null;
  const q = u.searchParams;
  return {
    proto: 'trojan',
    id: decodeURIComponent(u.username),
    host: u.hostname,
    port: portOf(u.host, 443),
    sni: q.get('sni') || q.get('peer') || u.hostname,
    wsHost: q.get('host') || '',
    wsPath: q.get('path') || '/',
    net: q.get('type') || 'tcp',
    tls: true,
    uri: raw
  };
}

function parseSs(raw) {
  const inner = raw.replace(/^ss:\/\//, '').split('#')[0];
  // SIP002: ss://base64(method:pass)@host:port
  if (inner.includes('@')) {
    const u = new URL('http://' + inner);
    const cred = b64(decodeURIComponent(u.username));
    const method = cred.split(':')[0];
    return {
      proto: 'ss',
      id: cred,
      method,
      host: u.hostname,
      port: portOf(u.host, 8388),
      sni: '',
      wsHost: '',
      wsPath: '/',
      net: 'tcp',
      tls: false,
      uri: raw
    };
  }
  // legado: ss://base64(method:pass@host:port)
  const dec = b64(inner);
  const m = dec.match(/^([^:]+):(.+)@([^:]+):(\d+)$/);
  if (!m) return null;
  return {
    proto: 'ss',
    id: m[1] + ':' + m[2],
    method: m[1],
    host: m[3],
    port: Number(m[4]),
    sni: '',
    wsHost: '',
    wsPath: '/',
    net: 'tcp',
    tls: false,
    uri: raw
  };
}

function parseUri(raw) {
  const line = String(raw || '').trim();
  if (line.length < 12) return null;
  try {
    if (line.startsWith('vless://')) return parseVless(line);
    if (line.startsWith('vmess://')) return parseVmess(line);
    if (line.startsWith('trojan://')) return parseTrojan(line);
    if (line.startsWith('ss://')) return parseSs(line);
  } catch (_) {}
  return null;
}

function parseBlob(text) {
  const out = [];
  const seen = new Set();
  const lines = String(text || '').split(/[\r\n]+/);
  for (const l of lines) {
    const c = parseUri(l);
    if (!c || !c.host || !c.port) continue;
    const key = `${c.proto}|${c.host}|${c.port}|${c.id}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(c);
  }
  return out;
}

// ----------------------------------------------------------------- probe ----
function tcpProbe(host, port, timeoutMs = 3500) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    let done = false;
    const finish = (alive, ip, err) => {
      if (done) return;
      done = true;
      resolve({ host, port, alive, ms: Date.now() - t0, ip: ip || '-', err: err || null });
    };
    const sock = new net.Socket();
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => {
      const ip = sock.remoteAddress || '-';
      sock.destroy();
      finish(true, ip, null);
    });
    sock.once('timeout', () => {
      sock.destroy();
      finish(false, null, 'TIMEOUT');
    });
    sock.once('error', (e) => finish(false, null, e.code || 'ERR'));
    sock.connect(port, host);
  });
}

function tlsProbe(host, sni, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    let done = false;
    const finish = (ok, err) => {
      if (done) return;
      done = true;
      resolve({ ok, ms: Date.now() - t0, err: err || null });
    };
    const s = tls.connect(
      {
        host,
        port: 443,
        servername: sni || undefined,
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
        timeout: timeoutMs
      },
      () => {
        s.destroy();
        finish(true, null);
      }
    );
    s.once('timeout', () => {
      s.destroy();
      finish(false, 'TIMEOUT');
    });
    s.once('error', (e) => finish(false, e.code || 'ERR'));
  });
}

async function probePool(targets, concurrency = 24) {
  // O pool termina fora de ordem: cada slot carrega seu indice e o resultado
  // final e reordenado. Sem isso, probes[i] aponta para o host errado.
  const queue = targets.map((t, idx) => ({ host: t.host, port: t.port, idx }));
  const out = [];
  async function worker() {
    while (queue.length) {
      const t = queue.shift();
      const p = await tcpProbe(t.host, t.port);
      out.push({ idx: t.idx, ...p });
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length || 1) }, worker));
  out.sort((a, b) => a.idx - b.idx);
  return out;
}

function score(c, probeRes, tlsRes) {
  let s = 0;
  if (probeRes && probeRes.alive) s += 500;
  if (probeRes) s += Math.max(0, 300 - Math.min(300, probeRes.ms));
  if (c.tls) {
    if (tlsRes && tlsRes.ok) s += 200;
    else s += 40; // TLS falhou: nao mata a config, so pesa menos
  }
  if (c.proto === 'vless' || c.proto === 'trojan') s += 60;
  if (c.net === 'ws' || c.net === 'grpc') s += 30;
  if (!probeRes || !probeRes.alive) s -= 400;
  return s;
}

async function collect(sources = SOURCES, timeoutMs = 9000) {
  const blobs = await Promise.all(sources.map((s) => pullOne(s.url, timeoutMs)));
  const merged = blobs.join('\n') + '\n' + BUNDLED;
  return parseBlob(merged);
}

async function hunt({ sources, limit = 60, concurrency = 24, doTls = true } = {}) {
  const configs = await collect(sources || SOURCES);
  const slice = configs.slice(0, limit);
  const probes = await probePool(
    slice.map((c) => ({ host: c.host, port: c.port })),
    concurrency
  );
  const results = [];
  for (let i = 0; i < slice.length; i++) {
    const c = slice[i];
    const p = probes[i];
    let t = null;
    if (doTls && c.tls && p && p.alive) t = await tlsProbe(c.host, c.sni);
    const sc = score(c, p, t);
    results.push({ ...c, alive: !!(p && p.alive), ms: p ? p.ms : 0, ip: p ? p.ip : '-', tlsOk: t ? t.ok : null, score: sc });
  }
  results.sort((a, b) => b.score - a.score);
  return { collected: configs.length, tested: slice.length, results };
}

module.exports = {
  SOURCES,
  BUNDLED,
  mirrors,
  parseUri,
  parseBlob,
  tcpProbe,
  tlsProbe,
  probePool,
  collect,
  hunt
};
