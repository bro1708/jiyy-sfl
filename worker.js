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

const HTML = "<!doctype html>\n<html lang=\"id\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Buka link sfl.gl</title>\n<link rel=\"icon\" href=\"data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><text y=%22.9em%22 font-size=%2290%22>🔗</text></svg>\">\n<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n<link href=\"https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@400;600;800&display=swap\" rel=\"stylesheet\">\n<style>\n:root{\n  --bg:#e9eef3; --surface:#ffffff; --ink:#0f1c2e; --muted:#51627a;\n  --line:#c7d2de; --accent:#0b7a6b; --accent-ink:#ffffff; --err:#b3261e;\n}\n@media (prefers-color-scheme:dark){\n  :root{--bg:#0c1624;--surface:#142235;--ink:#e8eef5;--muted:#93a4bb;--line:#26384f;--accent:#35c2ad;--accent-ink:#06211c;--err:#ff8a80}\n}\n*{box-sizing:border-box}\nhtml{padding-top:env(safe-area-inset-top,0)}\nbody{margin:0;min-height:100vh;background:var(--bg);color:var(--ink);\n  font-family:\"Bricolage Grotesque\",system-ui,-apple-system,\"Segoe UI\",sans-serif;\n  line-height:1.5;display:flex;justify-content:center;padding:28px 18px calc(28px + env(safe-area-inset-bottom,0))}\nmain{width:100%;max-width:520px}\nh1{font-size:clamp(2.2rem,9vw,3.4rem);line-height:1.02;font-weight:800;letter-spacing:-.03em;margin:8px 0 12px}\np.lead{margin:0 0 28px;color:var(--muted);max-width:44ch}\nlabel{display:block;font-weight:600;margin-bottom:8px}\n.row{display:flex;gap:8px;flex-wrap:wrap}\ninput{flex:1 1 220px;min-width:0;font:inherit;padding:14px 14px;border:2px solid var(--line);border-radius:12px;\n  background:var(--surface);color:var(--ink)}\ninput:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid var(--accent);outline-offset:2px}\nbutton{font:inherit;font-weight:600;padding:14px 20px;border:0;border-radius:12px;background:var(--accent);\n  color:var(--accent-ink);cursor:pointer}\nbutton.ghost{background:transparent;color:var(--ink);border:2px solid var(--line)}\nbutton:disabled{opacity:.55;cursor:wait}\n.rail{display:none;margin-top:26px}\n.rail.on{display:block}\n.track{height:10px;border-radius:99px;background:var(--line);overflow:hidden}\n.fill{height:100%;width:0;background:var(--accent);border-radius:99px;transition:width .4s linear}\n.stage{margin:10px 0 0;font-weight:600}\n.hint{margin:2px 0 0;color:var(--muted);font-size:.92rem}\n.card{margin-top:26px;background:var(--surface);border:2px solid var(--line);border-radius:16px;padding:18px}\n.card h2{margin:0 0 4px;font-size:1.5rem;letter-spacing:-.02em;overflow-wrap:anywhere}\n.url{margin:0 0 16px;color:var(--muted);overflow-wrap:anywhere}\n.card.bad{border-color:var(--err)}\n.card.bad h2{color:var(--err);font-size:1.15rem}\ndetails{margin-top:10px;color:var(--muted);font-size:.9rem}\npre{white-space:pre-wrap;overflow-wrap:anywhere;margin:8px 0 0}\nfooter{margin-top:40px;color:var(--muted);font-size:.85rem}\n[hidden]{display:none!important}\n@media (prefers-reduced-motion:reduce){.fill{transition:none}}\n</style>\n</head>\n<body>\n<main>\n  <h1>Buka link sfl.gl tanpa nunggu iklan</h1>\n  <p class=\"lead\">Tempel link sfl.gl, lalu tunggu sekitar 20 detik. Link tujuan akan muncul di bawah.</p>\n\n  <label for=\"u\">Link sfl.gl</label>\n  <div class=\"row\">\n    <input id=\"u\" type=\"url\" inputmode=\"url\" autocomplete=\"off\" placeholder=\"https://sfl.gl/abc123\">\n    <button id=\"go\" type=\"button\">Ambil link tujuan</button>\n  </div>\n\n  <div class=\"rail\" id=\"rail\" aria-live=\"polite\">\n    <div class=\"track\"><div class=\"fill\" id=\"fill\"></div></div>\n    <p class=\"stage\" id=\"stage\">Membuka link…</p>\n    <p class=\"hint\">Server perlu menunggu timer 12 dan 5 detik, jadi jangan tutup halaman ini.</p>\n  </div>\n\n  <section class=\"card\" id=\"ok\" hidden>\n    <h2 id=\"host\"></h2>\n    <p class=\"url\" id=\"dest\"></p>\n    <div class=\"row\">\n      <button id=\"open\" type=\"button\">Buka link</button>\n      <button id=\"copy\" type=\"button\" class=\"ghost\">Salin</button>\n    </div>\n  </section>\n\n  <section class=\"card bad\" id=\"bad\" hidden>\n    <h2 id=\"msg\"></h2>\n    <details><summary>Detail teknis</summary><pre id=\"raw\"></pre></details>\n  </section>\n\n  <footer>Script resolver oleh JH a.k.a Dhika. Hanya untuk link sfl.gl.</footer>\n</main>\n\n<script>\nconst $ = (id) => document.getElementById(id);\nconst stages = [\n  [0, 'Membuka link…', 8],\n  [3, 'Menunggu timer 12 detik…', 45],\n  [15, 'Menunggu timer 5 detik…', 80],\n  [20, 'Mengambil link tujuan…', 94],\n];\nlet tick, dest = '';\n\nfunction setBusy(on) {\n  $('go').disabled = on;\n  $('rail').classList.toggle('on', on);\n  clearInterval(tick);\n  if (!on) return;\n  const t0 = Date.now();\n  const paint = () => {\n    const s = (Date.now() - t0) / 1000;\n    const cur = [...stages].reverse().find((x) => s >= x[0]);\n    $('stage').textContent = cur[1];\n    $('fill').style.width = cur[2] + '%';\n  };\n  paint();\n  tick = setInterval(paint, 500);\n}\n\nasync function resolve() {\n  const url = $('u').value.trim();\n  $('ok').hidden = $('bad').hidden = true;\n  if (!/sfl\\.gl/i.test(url)) return showError('Link harus dari domain sfl.gl.', '');\n  setBusy(true);\n  try {\n    const r = await fetch('/api/resolve', {\n      method: 'POST',\n      headers: { 'Content-Type': 'application/json' },\n      body: JSON.stringify({ url }),\n    });\n    const j = await r.json();\n    if (!j.status) return showError(j.error || 'Gagal memproses link.', j.raw || '');\n    dest = j.data.media[0].url;\n    $('host').textContent = j.data.author;\n    $('dest').textContent = dest;\n    $('ok').hidden = false;\n  } catch (e) {\n    showError('Tidak bisa menghubungi server. Cek koneksi lalu coba lagi.', String(e));\n  } finally {\n    setBusy(false);\n  }\n}\n\nfunction showError(m, raw) {\n  setBusy(false);\n  $('msg').textContent = m;\n  $('raw').textContent = raw;\n  $('bad').hidden = false;\n  $('bad').querySelector('details').hidden = !raw;\n}\n\n$('go').onclick = resolve;\n$('u').addEventListener('keydown', (e) => { if (e.key === 'Enter') resolve(); });\n$('open').onclick = () => window.open(dest, '_blank', 'noopener');\n$('copy').onclick = async () => {\n  try { await navigator.clipboard.writeText(dest); $('copy').textContent = 'Tersalin'; }\n  catch { $('copy').textContent = 'Gagal menyalin'; }\n  setTimeout(() => ($('copy').textContent = 'Salin'), 1500);\n};\n</script>\n</body>\n</html>\n";

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/api/resolve') {
      if (request.method === 'POST') {
        let body = {};
        try { body = await request.json(); } catch {}
        return run(body.url);
      }
      return run(url.searchParams.get('url'));
    }
    if (url.pathname === '/' || url.pathname === '/index.html') {
      return new Response(HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }
    return new Response('Not found', { status: 404 });
  },
};
