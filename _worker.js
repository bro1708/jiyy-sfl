/*
  Resolver sfl.gl untuk Cloudflare Pages Functions.
  Credits: skrip asli oleh JH a.k.a Dhika (Fiony Alveria♡). Mohon credit jangan dihapus.
*/

const AUTHOR = 'JH a.k.a Dhika';
const FAV = 'Fiony Alveria♡';
// Nilai tetap dari skrip asli, ikut dikirim di dalam _token ke server sfl.gl
const CLIENT_TAG = '4820296e36927b3c70c677d7e6b3941c020bfd8b5ddd5ba0573828f9f65413bc';

const VW = 392, VH = 687, MAX_HOP = 10, MAX_ROUND = 5;
const GATE_RE = /id=["']verify["']/i;
const BASE_HEADERS = {
  'Accept-Language': 'id-ID,id;q=0.9',
  'Sec-Ch-Ua': '"Chromium";v="147", "Not.A/Brand";v="8"',
  'Sec-Ch-Ua-Mobile': '?1',
  'Sec-Ch-Ua-Platform': '"Android"',
  'User-Agent': 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Mobile Safari/537.36',
};

class SflError extends Error {
  constructor(msg, raw) { super(msg); this.raw = raw; }
}

const pick = (...v) => v.find((x) => x !== undefined && x !== null && x !== '') ?? '';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isSfl = (h) => /(^|\.)sfl\.gl$/i.test(h);

const bersih = (u) => {
  try {
    const x = new URL(String(u).replace(/\\/g, '/'));
    x.pathname = x.pathname.replace(/\/{2,}/g, '/');
    return x.href;
  } catch { return u; }
};

function assertSafe(url) {
  const u = new URL(url);
  if (!/^https?:$/.test(u.protocol)) throw new SflError('Protokol tidak didukung.', url);
  if (u.hostname === 'localhost' || /^[\d.]+$/.test(u.hostname) || u.hostname.includes(':'))
    throw new SflError('Host tidak diizinkan.', url);
  return u;
}

function sniffBody(html, base) {
  const form = html.match(/<form[^>]+action=["']([^"']+)["'][^>]*>([\s\S]*?)<\/form>/i);
  if (form && !/method=["']?post/i.test(form[0].match(/^<form[^>]*>/i)[0])) {
    const u = new URL(form[1], base);
    for (const mm of form[2].matchAll(/<input[^>]+>/gi)) {
      const n = mm[0].match(/name=["']([^"']+)["']/i);
      const v = mm[0].match(/value=["']([^"']*)["']/i);
      if (n) u.searchParams.set(n[1], v ? v[1] : '');
    }
    return u.href;
  }
  const meta = html.match(/<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["'][^"']*url=([^"'>\s]+)/i);
  if (meta) return new URL(meta[1], base).href;
  const js = html.match(/(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']/i);
  if (js) return new URL(js[1], base).href;
  const rep = html.match(/location\.replace\(\s*["']([^"']+)["']\s*\)/i);
  if (rep) return new URL(rep[1], base).href;
  return null;
}

function sniffFinal(body, base) {
  try {
    const j = JSON.parse(body);
    const u = j && (j.url || j.target || j.link || j.redirect);
    if (u) return new URL(u, base).href;
  } catch {}
  const hop = sniffBody(body, base);
  if (hop && hop !== base) return hop;
  const SKIP = /(^|\.)(sfl\.gl|w3\.org|google\.com|googleapis\.com|gstatic\.com|cloudflare\.com|jquery\.com|facebook\.com|twitter\.com)$/i;
  for (const mm of body.replace(/\\+\//g, '/').matchAll(/https?:\/\/[^\s"'<>\\)]+/gi)) {
    try {
      const u = new URL(mm[0]);
      if (!SKIP.test(u.hostname)) return u.href;
    } catch {}
  }
  return null;
}

async function resolveLink(startUrl) {
  const jar = new Map();
  const chain = [];

  const http = async (url, { method = 'GET', json, referer } = {}) => {
    const u = assertSafe(url);
    const headers = { ...BASE_HEADERS };
    const store = jar.get(u.host);
    if (store && store.size) headers.Cookie = [...store].map(([k, v]) => `${k}=${v}`).join('; ');
    if (referer) headers.Referer = referer;
    let body;
    if (method === 'POST') {
      Object.assign(headers, {
        Accept: '*/*', 'Content-Type': 'application/json', Origin: u.origin,
        'Sec-Fetch-Dest': 'empty', 'Sec-Fetch-Mode': 'cors', 'Sec-Fetch-Site': 'same-origin',
      });
      body = JSON.stringify(json || {});
    } else {
      headers.Accept = 'text/html,application/xhtml+xml,*/*;q=0.8';
      headers['Upgrade-Insecure-Requests'] = '1';
    }
    let res;
    try {
      res = await fetch(url, { method, headers, body, redirect: 'manual' });
    } catch (e) {
      throw new SflError('Gagal terhubung ke ' + u.host + '.', String(e));
    }
    for (const c of res.headers.getSetCookie?.() || []) {
      const [kv] = c.split(';');
      const i = kv.indexOf('=');
      if (i < 1) continue;
      if (!jar.has(u.host)) jar.set(u.host, new Map());
      const s = jar.get(u.host);
      const name = kv.slice(0, i).trim(), val = kv.slice(i + 1).trim();
      if (/max-age=0/i.test(c) || /expires=Thu, 01 Jan 1970/i.test(c)) s.delete(name);
      else s.set(name, val);
    }
    return { status: res.status, location: res.headers.get('location'), text: await res.text() };
  };

  const makeToken = (host) => {
    const xsrf = jar.get(host)?.get('XSRF-TOKEN');
    if (!xsrf) throw new SflError('Cookie XSRF-TOKEN tidak ada.', 'host=' + host);
    const tail = '#' + btoa(CLIENT_TAG);
    return decodeURIComponent(xsrf).slice(0, 128 - tail.length) + tail;
  };

  const api = async (page, path, json) => {
    const res = await http(new URL(path, page).href, { method: 'POST', json, referer: page });
    if (res.status < 200 || res.status >= 300) {
      if (res.status === 419) throw new SflError('Sesi/token ditolak server (419), coba lagi.', res.text);
      if (res.status === 422) throw new SflError('Request ditolak validasi server (422).', res.text);
      throw new SflError(`API ${path} ditolak (HTTP ${res.status}).`, res.text);
    }
    try { return JSON.parse(res.text); }
    catch { throw new SflError(`Response ${path} bukan JSON.`, res.text); }
  };

  const navigate = async (start, referer) => {
    let url = start, prev = referer || '';
    for (let i = 0; i < MAX_HOP; i++) {
      const res = await http(url, { referer: prev });
      chain.push(url);
      if (res.status >= 300 && res.status < 400 && res.location) {
        prev = url; url = new URL(res.location, url).href; continue;
      }
      if (res.status >= 400) throw new SflError('Server menolak request (HTTP ' + res.status + ').', url);
      if (GATE_RE.test(res.text)) return { url, gate: true };
      const next = sniffBody(res.text, url);
      if (next && next !== url) { prev = url; url = next; continue; }
      return { url, gate: false };
    }
    throw new SflError('Redirect terlalu banyak.', chain.join(' -> '));
  };

  const finalize = async (start, referer) => {
    let url = start, prev = referer || '';
    for (let i = 0; i < MAX_HOP; i++) {
      if (!isSfl(new URL(url).hostname)) return url;
      const res = await http(url, { referer: prev });
      chain.push(url);
      if (res.status >= 300 && res.status < 400 && res.location) {
        prev = url; url = new URL(res.location, url).href; continue;
      }
      if (res.status >= 400) throw new SflError('Server menolak request (HTTP ' + res.status + ').', url);
      const next = sniffFinal(res.text, url);
      if (!next || next === url) throw new SflError('Tujuan akhir tidak ditemukan.', url);
      prev = url; url = next;
    }
    throw new SflError('Redirect terlalu banyak di hop terakhir.', chain.join(' -> '));
  };

  let page = await navigate(startUrl, '');
  for (let round = 0; round < MAX_ROUND; round++) {
    if (!page.gate) throw new SflError('Halaman gate tidak ditemukan (struktur situs mungkin berubah).', page.url);
    const host = new URL(page.url).host;
    const s = await api(page.url, '/api/session', { _token: makeToken(host) });
    if (s.captcha || s.passcode) throw new SflError('Link ini butuh captcha/passcode, belum bisa diproses.', JSON.stringify(s));

    if (s.step === 1) {
      await sleep(12000);
      const v = await api(page.url, '/api/verify', { _a: 0 });
      page = await navigate(new URL(pick(v.target, '/redirect.php'), page.url).href, page.url);
      continue;
    }
    if (s.step === 2) {
      await sleep(5000);
      const a = Math.floor(Math.random() * 1000);
      const size = (VW + a) * 2 + '.' + (VH + a) * 2;
      const g = await api(page.url, '/api/go', { key: a, size, ado: null });
      if (!g.url) throw new SflError('Response /api/go tidak berisi url.', JSON.stringify(g));
      return bersih(await finalize(new URL(g.url, page.url).href, page.url));
    }
    throw new SflError('Step tidak dikenal: ' + s.step, JSON.stringify(s));
  }
  throw new SflError('Terlalu banyak putaran gate.', chain.join(' -> '));
}

async function run(input) {
  const out = { status: true, author_skrep: AUTHOR, kesayangan: FAV, data: { author: '', title: '', media: [] } };
  try {
    const m = String(input || '').match(/(?:https?:\/\/)?(?:[a-z0-9-]+\.)*sfl\.gl(?:\/[^\s]*)?/i);
    if (!m) throw new SflError('Link harus dari domain sfl.gl.', String(input || ''));
    const start = /^https?:\/\//i.test(m[0]) ? m[0] : 'https://' + m[0];
    const final = await resolveLink(start);
    let host = '';
    try { host = new URL(final).hostname; } catch {}
    out.data = { author: pick(host, final), title: start, media: [{ type: 'link', url: final }] };
  } catch (e) {
    out.status = false;
    out.error = pick(e.message, 'Unknown Error');
    if (e.raw) out.raw = String(e.raw).slice(0, 500);
    out.data = null;
  }
  return new Response(JSON.stringify(out), {
    status: out.status ? 200 : 400,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/resolve') {
      if (request.method === 'POST') {
        let body = {};
        try { body = await request.json(); } catch {}
        return run(body.url);
      }
      return run(url.searchParams.get('url'));
    }
    return env.ASSETS.fetch(request);
  },
};
