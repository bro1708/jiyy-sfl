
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

const HTML = "<!doctype html>\n<html lang=\"id\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover\">\n<meta name=\"theme-color\" content=\"#0e0e12\">\n<title>sfl.gl opener</title>\n<link rel=\"icon\" href=\"data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 32 32%22><rect width=%2232%22 height=%2232%22 rx=%228%22 fill=%22%23ff3d81%22/><path d=%22M9 17l5 5 9-12%22 stroke=%22%2316020b%22 stroke-width=%224%22 fill=%22none%22/></svg>\">\n<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n<link href=\"https://fonts.googleapis.com/css2?family=Hanken+Grotesk:wght@400;600&family=Unbounded:wght@500;800&display=swap\" rel=\"stylesheet\">\n<style>\n:root{--bg:#0e0e12;--surface:#17171d;--line:#2b2b35;--ink:#f3f1f6;--muted:#8d8b99;--acc:#ff3d81;--acc-ink:#16020b;--warn:#ffb347;--ease:cubic-bezier(.2,.8,.2,1)}\n*{box-sizing:border-box;-webkit-tap-highlight-color:transparent;-webkit-touch-callout:none;-webkit-user-select:none;user-select:none}\ninput,textarea{-webkit-user-select:text;user-select:text}\n::selection{background:var(--acc);color:var(--acc-ink)}\nhtml{touch-action:manipulation;-webkit-text-size-adjust:100%}\nbody{margin:0;min-height:100svh;background:var(--bg);color:var(--ink);font-family:\"Hanken Grotesk\",system-ui,sans-serif;line-height:1.5;\n  display:flex;justify-content:center;overflow-x:hidden;\n  padding:calc(34px + env(safe-area-inset-top,0px)) 20px calc(28px + env(safe-area-inset-bottom,0px))}\nmain{width:100%;max-width:520px}\nbutton,input{font:inherit;color:inherit}\n:focus{outline:none}\n:focus-visible{outline:3px solid var(--acc);outline-offset:3px}\n\nh1{font-family:\"Unbounded\",system-ui,sans-serif;font-weight:800;font-size:clamp(1.9rem,8.4vw,2.7rem);line-height:1.08;letter-spacing:-.02em;margin:0 0 14px}\n.lead{margin:0 0 30px;color:var(--muted);max-width:40ch}\n.in{opacity:0;transform:translateY(18px);animation:in .7s var(--ease) forwards}\n.in:nth-child(2){animation-delay:.08s}.in:nth-child(3){animation-delay:.16s}.in:nth-child(4){animation-delay:.24s}\n@keyframes in{to{opacity:1;transform:none}}\n\n.field{display:flex;align-items:center;background:var(--surface);border:2px solid var(--line);border-radius:16px;transition:border-color .2s,box-shadow .25s var(--ease),transform .25s var(--ease)}\n.field:focus-within{border-color:var(--acc);box-shadow:0 0 0 5px rgba(255,61,129,.18);transform:translateY(-2px)}\n.field input{flex:1;min-width:0;border:0;background:transparent;padding:16px 4px 16px 16px;font-size:16px}\n.field input::placeholder{color:var(--muted)}\n\n.btn{position:relative;overflow:hidden;display:inline-flex;align-items:center;justify-content:center;gap:10px;border:0;cursor:pointer;\n  font-family:\"Unbounded\",system-ui,sans-serif;font-weight:500;font-size:.88rem;border-radius:14px;padding:15px 22px;\n  background:var(--acc);color:var(--acc-ink);transition:transform .18s var(--ease),filter .2s,opacity .2s}\n.btn:active{transform:scale(.94)}\n.btn svg{width:18px;height:18px;flex:none}\n.btn.wide{width:100%;margin-top:12px;padding:18px 22px}\n.btn.ghost{background:transparent;color:var(--ink);box-shadow:inset 0 0 0 2px var(--line)}\n.btn.mini{padding:10px 14px;margin-right:6px;border-radius:11px;font-size:.78rem;box-shadow:none;background:var(--line)}\n.ripple{position:absolute;border-radius:50%;pointer-events:none;background:currentColor;opacity:.28;transform:scale(0);animation:rip .6s ease-out forwards}\n@keyframes rip{to{transform:scale(1);opacity:0}}\n.btn.busy{pointer-events:none}\n.btn.busy::after{content:\"\";position:absolute;inset:0;background:linear-gradient(105deg,transparent 30%,rgba(255,255,255,.45) 50%,transparent 70%);background-size:220% 100%;animation:sh 1.2s linear infinite}\n.spin{display:none;width:18px;height:18px;border-radius:50%;border:3px solid rgba(22,2,11,.3);border-top-color:var(--acc-ink);animation:rot .7s linear infinite}\n.busy .spin{display:block}.busy .ico{display:none}\n@keyframes rot{to{transform:rotate(360deg)}}\n@keyframes sh{from{background-position:120% 0}to{background-position:-120% 0}}\n\n.box{display:none;margin-top:26px}\n.box.on{display:block;animation:pop .5s var(--ease)}\n@keyframes pop{from{opacity:0;transform:translateY(14px) scale(.97)}to{opacity:1;transform:none}}\n.top{display:flex;justify-content:space-between;align-items:baseline;gap:12px;margin-bottom:10px}\n.pct{font-family:\"Unbounded\",system-ui,sans-serif;font-weight:800;font-size:2.1rem;font-variant-numeric:tabular-nums;letter-spacing:-.03em}\n.stage{color:var(--muted);text-align:right;font-weight:600}\n.bar{height:16px;border-radius:99px;background:var(--surface);box-shadow:inset 0 0 0 2px var(--line);overflow:hidden}\n.bar i{display:block;height:100%;width:0;border-radius:99px;background:var(--acc);position:relative;overflow:hidden}\n.bar i::after{content:\"\";position:absolute;inset:0;background:linear-gradient(105deg,transparent 30%,rgba(255,255,255,.55) 50%,transparent 70%);background-size:220% 100%;animation:sh 1.3s linear infinite}\n.steps{display:flex;justify-content:space-between;list-style:none;margin:14px 0 0;padding:0;gap:6px}\n.steps li{flex:1;font-size:.78rem;color:var(--muted);display:flex;flex-direction:column;gap:6px;transition:color .3s}\n.steps li::before{content:\"\";height:6px;border-radius:9px;background:var(--line);transition:background .4s,transform .4s var(--ease);transform-origin:left}\n.steps li.on{color:var(--ink)}.steps li.on::before{background:var(--acc)}\n\n.card{background:var(--surface);border:2px solid var(--line);border-radius:18px;padding:20px;margin-top:18px}\n.card h2{font-family:\"Unbounded\",system-ui,sans-serif;font-weight:500;font-size:1.1rem;margin:0 0 6px;overflow-wrap:anywhere}\n.card .url{margin:0 0 18px;color:var(--muted);overflow-wrap:anywhere}\n.card.bad{border-color:var(--warn);animation:shake .45s}\n.card.bad h2{color:var(--warn);font-size:.98rem;line-height:1.4}\n@keyframes shake{20%{transform:translateX(-8px)}40%{transform:translateX(7px)}60%{transform:translateX(-5px)}80%{transform:translateX(3px)}}\ndetails{color:var(--muted);font-size:.88rem;margin-top:6px}\nsummary{cursor:pointer}\npre{margin:8px 0 0;white-space:pre-wrap;overflow-wrap:anywhere;font-family:inherit;-webkit-user-select:text;user-select:text}\n\n.sk{height:14px;border-radius:8px;margin:0 0 12px;background:linear-gradient(105deg,var(--line) 30%,#3a3a47 50%,var(--line) 70%);background-size:220% 100%;animation:sh 1.3s linear infinite}\n.sk.a{width:52%;height:20px}.sk.b{width:100%}.sk.c{width:74%}.sk.d{width:38%;height:42px;border-radius:12px;margin:18px 0 0}\n\n.check path{stroke-dasharray:30;stroke-dashoffset:30;animation:dr .4s .05s forwards}\n@keyframes dr{to{stroke-dashoffset:0}}\n\nfooter{margin-top:44px;color:var(--muted);font-size:.85rem}\nfooter b{display:block;color:var(--ink);font-family:\"Unbounded\",system-ui,sans-serif;font-weight:500;font-size:.8rem;margin-bottom:2px}\n@media (prefers-reduced-motion:reduce){*{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}\n</style>\n</head>\n<body>\n<main>\n  <h1 class=\"in\">Buka link sfl.gl tanpa nunggu iklan</h1>\n  <p class=\"lead in\">Tempel link, tekan tombol, tunggu sekitar 20 detik. Link tujuan muncul di sini.</p>\n\n  <div class=\"field in\">\n    <input id=\"u\" type=\"url\" inputmode=\"url\" autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\" placeholder=\"https://sfl.gl/abc123\" aria-label=\"Link sfl.gl\">\n    <button class=\"btn mini\" id=\"paste\" type=\"button\">Tempel</button>\n  </div>\n  <button class=\"btn wide in\" id=\"go\" type=\"button\">\n    <svg class=\"ico\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M5 12h14M13 6l6 6-6 6\"/></svg>\n    <span class=\"spin\"></span><span id=\"gol\">Ambil link tujuan</span>\n  </button>\n\n  <section class=\"box\" id=\"prog\" aria-live=\"polite\">\n    <div class=\"top\"><span class=\"pct\" id=\"pct\">0%</span><span class=\"stage\" id=\"stage\">Membuka link</span></div>\n    <div class=\"bar\"><i id=\"fill\"></i></div>\n    <ul class=\"steps\" id=\"steps\"><li class=\"on\">Buka link</li><li>Timer 12 dtk</li><li>Timer 5 dtk</li><li>Ambil tujuan</li></ul>\n    <div class=\"card\" aria-hidden=\"true\"><div class=\"sk a\"></div><div class=\"sk b\"></div><div class=\"sk c\"></div><div class=\"sk d\"></div></div>\n  </section>\n\n  <section class=\"box\" id=\"ok\">\n    <div class=\"card\" style=\"margin-top:0\">\n      <h2 id=\"host\"></h2>\n      <p class=\"url\" id=\"dest\"></p>\n      <div style=\"display:flex;gap:10px;flex-wrap:wrap\">\n        <button class=\"btn\" id=\"open\" type=\"button\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5\"/></svg>Buka link</button>\n        <button class=\"btn ghost\" id=\"copy\" type=\"button\"><svg id=\"cico\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"9\" y=\"9\" width=\"11\" height=\"11\" rx=\"2\"/><path d=\"M5 15V5a1 1 0 0 1 1-1h10\"/></svg><span id=\"ctx\">Salin</span></button>\n      </div>\n    </div>\n  </section>\n\n  <section class=\"box\" id=\"bad\">\n    <div class=\"card bad\" style=\"margin-top:0\">\n      <h2 id=\"msg\"></h2>\n      <details id=\"det\"><summary>Detail teknis</summary><pre id=\"raw\"></pre></details>\n    </div>\n  </section>\n\n  <footer class=\"in\"><b>©jiyy developer</b></footer>\n</main>\n\n<script>\nconst $ = (id) => document.getElementById(id);\nconst STAGES = [[0, 'Membuka link', 0], [3, 'Menunggu timer 12 detik', 1], [15, 'Menunggu timer 5 detik', 2], [20, 'Mengambil link tujuan', 3]];\nlet raf = 0, pNow = 0, dest = '';\n\n['gesturestart', 'gesturechange', 'gestureend'].forEach((e) => document.addEventListener(e, (x) => x.preventDefault()));\ndocument.addEventListener('contextmenu', (e) => { if (e.target.tagName !== 'INPUT') e.preventDefault(); });\n\ndocument.addEventListener('pointerdown', (e) => {\n  const b = e.target.closest('.btn');\n  if (!b) return;\n  const r = b.getBoundingClientRect(), d = Math.max(r.width, r.height) * 2;\n  const s = document.createElement('span');\n  s.className = 'ripple';\n  s.style.cssText = `width:${d}px;height:${d}px;left:${e.clientX - r.left - d / 2}px;top:${e.clientY - r.top - d / 2}px`;\n  b.appendChild(s);\n  s.addEventListener('animationend', () => s.remove());\n});\n\nconst show = (id, on) => $(id).classList.toggle('on', on);\nconst lis = [...$('steps').children];\n\nfunction paint(p, s) {\n  pNow = p;\n  $('pct').textContent = Math.floor(p) + '%';\n  $('fill').style.width = p + '%';\n  const cur = [...STAGES].reverse().find((x) => s >= x[0]);\n  $('stage').textContent = cur[1];\n  lis.forEach((li, i) => li.classList.toggle('on', i <= cur[2]));\n}\n\nfunction startProgress() {\n  cancelAnimationFrame(raf);\n  const t0 = performance.now();\n  const loop = () => {\n    const s = (performance.now() - t0) / 1000;\n    paint(94 * (1 - Math.exp(-s / 9)), s);\n    raf = requestAnimationFrame(loop);\n  };\n  loop();\n}\n\nfunction finishProgress() {\n  cancelAnimationFrame(raf);\n  return new Promise((done) => {\n    const from = pNow, t0 = performance.now();\n    const step = () => {\n      const k = Math.min(1, (performance.now() - t0) / 450);\n      paint(from + (100 - from) * k, 99);\n      if (k < 1) raf = requestAnimationFrame(step); else setTimeout(done, 250);\n    };\n    step();\n  });\n}\n\nfunction busy(on) {\n  $('go').classList.toggle('busy', on);\n  $('gol').textContent = on ? 'Memproses' : 'Ambil link tujuan';\n}\n\nasync function resolve() {\n  const url = $('u').value.trim();\n  show('ok', false); show('bad', false);\n  if (!/sfl\\.gl/i.test(url)) return fail('Link harus dari domain sfl.gl.', '');\n  busy(true); show('prog', true); startProgress();\n  try {\n    const r = await fetch('/api/resolve', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }) });\n    const j = await r.json();\n    if (!j.status) return fail(j.error || 'Gagal memproses link.', j.raw || '');\n    await finishProgress();\n    dest = j.data.media[0].url;\n    $('host').textContent = j.data.author;\n    $('dest').textContent = dest;\n    show('prog', false); show('ok', true);\n  } catch (e) {\n    fail('Tidak bisa menghubungi server. Cek koneksi lalu coba lagi.', String(e));\n  } finally {\n    busy(false);\n  }\n}\n\nfunction fail(m, raw) {\n  cancelAnimationFrame(raf);\n  busy(false); show('prog', false);\n  $('msg').textContent = m;\n  $('raw').textContent = raw;\n  $('det').style.display = raw ? '' : 'none';\n  show('bad', false); void $('bad').offsetWidth; show('bad', true);\n}\n\nconst legacyCopy = (t) => {\n  const a = document.createElement('textarea');\n  a.value = t; a.style.cssText = 'position:fixed;opacity:0;-webkit-user-select:text;user-select:text';\n  document.body.appendChild(a); a.select();\n  try { document.execCommand('copy'); } catch {}\n  a.remove();\n};\n\n$('go').onclick = resolve;\n$('u').addEventListener('keydown', (e) => { if (e.key === 'Enter') resolve(); });\n$('open').onclick = () => window.open(dest, '_blank', 'noopener');\n$('paste').onclick = async () => {\n  try { $('u').value = (await navigator.clipboard.readText()).trim(); $('u').focus(); }\n  catch { $('u').focus(); }\n};\n$('copy').onclick = async () => {\n  try { await navigator.clipboard.writeText(dest); } catch { legacyCopy(dest); }\n  const ic = $('cico'), old = ic.innerHTML;\n  ic.innerHTML = '<path class=\"check\" d=\"M5 12.5l5 5 9-11\"/>';\n  ic.classList.add('check');\n  $('ctx').textContent = 'Tersalin';\n  setTimeout(() => { ic.innerHTML = old; ic.classList.remove('check'); $('ctx').textContent = 'Salin'; }, 1600);\n};\n</script>\n</body>\n</html>\n";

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
