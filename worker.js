/*
  Resolver sfl.gl untuk Cloudflare Pages Functions.
  Credits: resolver sfl.gl oleh jiyy (jiyy developer). Cloudflare Workers + tampilan oleh jiyy developer.
*/

const AUTHOR = 'jiyy developer';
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
  const raw = String(input || '').trim();
  const out = { status: true, author_skrep: AUTHOR, data: { author: '', title: '', media: [] } };
  try {
    let parsed;
    try { parsed = new URL(/^https?:\/\//i.test(raw) ? raw : 'https://' + raw); }
    catch { throw new SflError('Masukkan URL yang valid.'); }

    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    if (host === 'sfile.co' || host === 'sfile.mobi') {
      if (!/^\/[a-z0-9_-]+\/?$/i.test(parsed.pathname)) {
        throw new SflError('Masukkan link file Sfile yang valid.');
      }
      parsed.protocol = 'https:';
      parsed.hostname = 'sfile.co';
      parsed.search = '';
      parsed.hash = '';
      out.data = {
        author: 'sfile.co',
        title: parsed.href,
        media: [{ type: 'source', url: parsed.href }],
        note: 'Sfile.co dibuka melalui halaman sumber. Resolver ini tidak melewati timer, iklan, CAPTCHA, atau proteksi akses Sfile.'
      };
    } else if (isSfl(host)) {
      const final = await resolveLink(parsed.href);
      let finalHost = '';
      try { finalHost = new URL(final).hostname; } catch {}
      out.data = { author: pick(finalHost, final), title: parsed.href, media: [{ type: 'link', url: final }] };
    } else {
      throw new SflError('Domain yang didukung: sfl.gl dan sfile.co.');
    }
  } catch (e) {
    out.status = false;
    out.error = pick(e.message, 'Unknown Error');
    if (e.raw) out.raw = String(e.raw).slice(0, 500);
    out.data = null;
  }
  return new Response(JSON.stringify(out), {
    status: out.status ? 200 : 400,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

const HTML = "<!doctype html>\n<html lang=\"id\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover\">\n<meta name=\"theme-color\" content=\"#000000\">\n<title>sfl.gl opener</title>\n<link rel=\"icon\" href=\"data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 32 32%22><rect width=%2232%22 height=%2232%22 fill=%22%23212121%22/><path d=%22M7 16h18M19 10l6 6-6 6%22 stroke=%22white%22 stroke-width=%224%22 fill=%22none%22/></svg>\">\n<link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n<link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n<link href=\"https://fonts.googleapis.com/css2?family=Hanken+Grotesk:wght@400;600&family=Unbounded:wght@500;800&display=swap\" rel=\"stylesheet\">\n<style>\n/* Ganti warna di sini */\n:root{--bg:#000000;--surface:#212121;--ink:#ffffff;--muted:#9b9b9b;--acc:#212121;--acc-ink:#ffffff;--bad:#ff4a3d;--ease:cubic-bezier(.2,.8,.2,1)}\n*{box-sizing:border-box;border-radius:0;-webkit-tap-highlight-color:transparent;-webkit-touch-callout:none;-webkit-user-select:none;user-select:none}\ninput,textarea{-webkit-user-select:text;user-select:text}\n::selection{background:#fff;color:#000}\nhtml{touch-action:manipulation;-webkit-text-size-adjust:100%}\nbody{margin:0;min-height:100svh;color:var(--ink);font-family:\"Hanken Grotesk\",system-ui,sans-serif;line-height:1.5;display:flex;justify-content:center;overflow-x:hidden;\n  background-color:var(--bg);\n  background-image:url(\"data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' width='22' height='22'><rect x='10' y='10' width='2' height='2' fill='%23ffffff' fill-opacity='.1'/></svg>\");\n  padding:calc(22px + env(safe-area-inset-top,0px)) 20px calc(28px + env(safe-area-inset-bottom,0px))}\nmain{width:100%;max-width:520px}\nbutton,input{font:inherit;color:inherit;border-radius:0}\n:focus{outline:none}\nbutton:focus-visible{outline:3px solid var(--ink);outline-offset:3px}\nsvg{display:block;flex:none}\n\n.brand{display:flex;align-items:center;justify-content:space-between;padding-bottom:14px;border-bottom:2px solid var(--ink);margin-bottom:26px;font-family:\"Unbounded\",system-ui,sans-serif;font-weight:500;font-size:.8rem}\n.brand span{display:flex;align-items:center;gap:10px}\n.tag{display:flex;align-items:center;gap:7px;color:var(--muted);font-family:\"Hanken Grotesk\",system-ui,sans-serif;font-weight:600}\n.dot{width:9px;height:9px;background:var(--ink);animation:blink 1.4s steps(2) infinite}\n@keyframes blink{50%{opacity:.15}}\n\n.art{width:132px;height:62px;margin-bottom:18px}\n.art rect{fill:none;stroke-width:6;stroke-linejoin:miter;stroke-dasharray:176;stroke-dashoffset:176;animation:draw 1s var(--ease) .15s forwards}\n.art .l2{animation-delay:.45s}\n@keyframes draw{to{stroke-dashoffset:0}}\n.art.work .l1{animation:draw 1s var(--ease) forwards,l1 1s ease-in-out 1s infinite}\n.art.work .l2{animation:draw 1s var(--ease) forwards,l2 1s ease-in-out 1s infinite}\n@keyframes l1{50%{transform:translateX(-9px)}}\n@keyframes l2{50%{transform:translateX(9px)}}\n\nh1{font-family:\"Unbounded\",system-ui,sans-serif;font-weight:800;font-size:clamp(1.6rem,7vw,2.3rem);line-height:1.1;letter-spacing:-.02em;margin:0 0 12px}\n.lead{margin:0 0 26px;color:var(--muted);max-width:40ch}\n.in{opacity:0;transform:translateY(16px);animation:in .6s var(--ease) forwards}\n.in:nth-child(1){animation-delay:0s}.in:nth-child(2){animation-delay:.07s}.in:nth-child(3){animation-delay:.14s}.in:nth-child(4){animation-delay:.21s}.in:nth-child(5){animation-delay:.28s}.in:nth-child(6){animation-delay:.35s}\n@keyframes in{to{opacity:1;transform:none}}\n\n.field{display:flex;align-items:center;gap:12px;background:var(--surface);border:2px solid var(--ink);padding:0 14px;transition:box-shadow .2s var(--ease),transform .2s var(--ease)}\n.field:focus-within{box-shadow:5px 5px 0 var(--ink);transform:translate(-2px,-2px)}\n.field svg{width:20px;height:20px;color:var(--muted);transition:color .2s}\n.field:focus-within svg{color:var(--ink)}\n.field input{flex:1;min-width:0;border:0;background:transparent;padding:16px 0;font-size:16px;outline:none}\n.field input::placeholder{color:#777}\n\n.btn{position:relative;overflow:hidden;display:inline-flex;align-items:center;justify-content:center;gap:10px;cursor:pointer;\n  font-family:\"Unbounded\",system-ui,sans-serif;font-weight:500;font-size:.85rem;padding:15px 20px;\n  background:var(--acc);color:var(--acc-ink);border:2px solid var(--ink);box-shadow:4px 4px 0 var(--ink);\n  transition:transform .12s var(--ease),box-shadow .12s var(--ease)}\n.btn:active{transform:translate(4px,4px);box-shadow:0 0 0 var(--ink)}\n.btn svg{width:18px;height:18px}\n.btn.wide{width:100%;margin-top:14px;padding:18px 20px}\n.btn.ghost{background:var(--bg);color:var(--ink)}\n.ripple{position:absolute;border-radius:50%!important;pointer-events:none;background:currentColor;opacity:.3;transform:scale(0);animation:rip .6s ease-out forwards}\n@keyframes rip{to{transform:scale(1);opacity:0}}\n.btn.busy{pointer-events:none}\n.btn.busy::after{content:\"\";position:absolute;inset:0;background:linear-gradient(105deg,transparent 30%,rgba(255,255,255,.5) 50%,transparent 70%);background-size:220% 100%;animation:sh 1.1s linear infinite}\n.spin{display:none;width:18px;height:18px;border-radius:50%!important;border:3px solid rgba(255,255,255,.35);border-top-color:#fff;animation:rot .7s linear infinite}\n.busy .spin{display:block}.busy .ico{display:none}\n@keyframes rot{to{transform:rotate(360deg)}}\n@keyframes sh{from{background-position:120% 0}to{background-position:-120% 0}}\n\n.box{display:none;margin-top:28px}\n.box.on{display:block;animation:pop .45s var(--ease)}\n@keyframes pop{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}\n.top{display:flex;justify-content:space-between;align-items:flex-end;gap:12px;margin-bottom:10px}\n.pct{font-family:\"Unbounded\",system-ui,sans-serif;font-weight:800;font-size:2.2rem;line-height:1;font-variant-numeric:tabular-nums;letter-spacing:-.03em}\n.stage{color:var(--muted);text-align:right;font-weight:600;font-size:.92rem}\n.bar{height:22px;background:var(--surface);border:2px solid var(--ink);overflow:hidden}\n.bar i{display:block;height:100%;width:0;background-color:#f5f5f5;position:relative;overflow:hidden;\n  background-image:url(\"data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' width='16' height='16'><path d='M-4 4l8-8M0 16L16 0M12 20l8-8' stroke='black' stroke-opacity='.2' stroke-width='4'/></svg>\");animation:stripe .7s linear infinite}\n@keyframes stripe{to{background-position:16px 0}}\n.bar i::after{content:\"\";position:absolute;inset:0;background:linear-gradient(105deg,transparent 30%,rgba(0,0,0,.22) 50%,transparent 70%);background-size:220% 100%;animation:sh 1.3s linear infinite}\n.steps{display:flex;list-style:none;margin:16px 0 0;padding:0;gap:8px}\n.steps li{flex:1;font-size:.76rem;font-weight:600;color:#6f6f6f;display:flex;flex-direction:column;gap:7px;transition:color .3s}\n.steps li svg{width:20px;height:20px;transition:transform .4s var(--ease)}\n.steps li::after{content:\"\";order:-1;height:6px;background:#2e2e2e;transition:background .4s}\n.steps li.on{color:var(--ink)}.steps li.on::after{background:var(--ink)}.steps li.on svg{transform:translateY(-2px)}\n\n.card{background:var(--surface);border:2px solid var(--ink);box-shadow:6px 6px 0 var(--ink);padding:18px;margin-top:20px}\n.head{display:flex;align-items:center;gap:12px;margin-bottom:8px}\n.head svg{width:26px;height:26px}\n.card h2{font-family:\"Unbounded\",system-ui,sans-serif;font-weight:500;font-size:1.05rem;margin:0;overflow-wrap:anywhere}\n.card .url{margin:0 0 18px;color:var(--muted);overflow-wrap:anywhere}\n.card.bad{border-color:var(--bad);box-shadow:6px 6px 0 var(--bad);animation:shake .45s}\n.card.bad .head svg,.card.bad h2{color:var(--bad)}\n.card.bad h2{font-size:.95rem;line-height:1.4}\n@keyframes shake{20%{transform:translateX(-8px)}40%{transform:translateX(7px)}60%{transform:translateX(-5px)}80%{transform:translateX(3px)}}\ndetails{color:var(--muted);font-size:.88rem}\nsummary{cursor:pointer}\npre{margin:8px 0 0;white-space:pre-wrap;overflow-wrap:anywhere;font-family:inherit;-webkit-user-select:text;user-select:text}\n\n.sk{height:14px;margin:0 0 12px;background:linear-gradient(105deg,#2f2f2f 30%,#454545 50%,#2f2f2f 70%);background-size:220% 100%;animation:sh 1.3s linear infinite}\n.sk.a{width:50%;height:22px}.sk.c{width:72%}.sk.d{width:40%;height:46px;margin:18px 0 0}\n.check path{stroke-dasharray:30;stroke-dashoffset:30;animation:dr .4s .05s forwards}\n@keyframes dr{to{stroke-dashoffset:0}}\n\n\n.input-area{display:block;width:100%;min-height:142px;resize:vertical;background:transparent;border:0;color:var(--ink);padding:15px 0;font:inherit;font-size:16px;line-height:1.65;outline:none}\n.input-area::placeholder{color:#777}.field.multi{align-items:flex-start;padding-top:2px;padding-bottom:2px}\n.field-tools{display:flex;gap:8px;justify-content:flex-end;margin-top:10px}\n.icon-btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:42px;padding:9px 12px;background:var(--surface);border:1px solid #555;color:var(--ink);font:600 .85rem \"Hanken Grotesk\",sans-serif;cursor:pointer}\n.icon-btn svg{width:18px;height:18px}.input-meta{display:flex;justify-content:space-between;color:var(--muted);font-size:.82rem;margin-top:8px}\n.batch-tools{display:flex;gap:10px;margin-top:14px}.batch-tools .btn{flex:1}\n.batch-list{display:grid;gap:9px;margin-top:16px}.batch-item{display:grid;grid-template-columns:30px minmax(0,1fr) auto;gap:10px;align-items:center;background:#171717;border:1px solid #444;padding:11px}\n.batch-no{font:600 .75rem \"Unbounded\",sans-serif;color:var(--muted)}.batch-url{min-width:0;overflow-wrap:anywhere;font-size:.84rem;color:#ddd}\n.batch-state{font-size:.75rem;font-weight:700;color:var(--muted)}.batch-actions{display:flex;gap:5px}.batch-state.good{color:#a8e6b0}.batch-state.fail{color:#ff8178}\n.history{margin-top:28px;border-top:1px solid #444;padding-top:16px}.history-head{display:flex;align-items:center;justify-content:space-between;gap:12px}\n.history-head h2{font:500 .95rem \"Unbounded\",sans-serif;margin:0}.history-list{display:grid;gap:8px;margin-top:12px}\n.history-row{display:flex;align-items:flex-start;gap:10px;background:#141414;border:1px solid #383838;padding:10px}\n.history-info{min-width:0;flex:1}.history-info strong{display:block;font-size:.82rem;overflow-wrap:anywhere}\n.history-info small{display:block;color:var(--muted);font-size:.72rem;margin-top:3px}\n.history-info details{margin-top:5px;font-size:.75rem}.history-info summary{color:#c8c8c8;font-weight:600;list-style:none}.history-info summary::-webkit-details-marker{display:none}.history-info summary:after{content:\" · Baca selengkapnya\";color:#aaa}.history-info details[open] summary:after{content:\" · Tutup\"}\n.history-info .history-result{display:block;color:#aaa;overflow-wrap:anywhere;margin-top:5px}\n.history-actions{display:flex;align-items:center;gap:10px;padding-top:1px}.icon-plain{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;padding:2px;border:0!important;background:transparent!important;color:#eee;cursor:pointer;box-shadow:none!important}.icon-plain svg{width:20px;height:20px}.icon-plain:active{opacity:.55}\n.empty-history{color:var(--muted);font-size:.85rem;padding:10px 0}\n.copy-all{display:none;align-items:center;gap:7px;margin:12px 0 0 auto;padding:4px 0;border:0;background:transparent;color:#fff;font:600 .82rem \"Hanken Grotesk\",sans-serif;cursor:pointer}.copy-all.on{display:flex}.copy-all svg{width:18px;height:18px}\n@media(max-width:380px){.batch-tools{flex-direction:column}.field-tools .icon-btn{flex:1}}\n\nfooter{margin-top:44px;padding-top:14px;border-top:2px solid var(--ink);font-family:\"Unbounded\",system-ui,sans-serif;font-weight:500;font-size:.78rem;display:flex;align-items:center;gap:10px}\n@media (prefers-reduced-motion:reduce){*{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}\n</style>\n</head>\n<body>\n<main>\n  <div class=\"brand in\">\n    <span><svg width=\"22\" height=\"22\" viewBox=\"0 0 32 32\"><rect x=\"1.5\" y=\"1.5\" width=\"29\" height=\"29\" fill=\"#212121\" stroke=\"#ffffff\" stroke-width=\"3\"/><path d=\"M7 16h18M19 10l6 6-6 6\" stroke=\"#fff\" stroke-width=\"4\" fill=\"none\"/></svg>sfl opener</span>\n    <span class=\"tag\"><i class=\"dot\"></i>online</span>\n  </div>\n\n  <svg class=\"art in\" id=\"art\" viewBox=\"0 0 132 62\" aria-hidden=\"true\">\n    <rect class=\"l1\" x=\"6\" y=\"14\" width=\"68\" height=\"34\" stroke=\"#ffffff\"/>\n    <rect class=\"l2\" x=\"58\" y=\"14\" width=\"68\" height=\"34\" stroke=\"#8a8a8a\"/>\n  </svg>\n  <h1 class=\"in\">Buka link sfl.gl tanpa nunggu iklan</h1>\n  <p class=\"lead in\">Tempel link, tekan tombol, tunggu sekitar 20 detik. Link tujuan muncul di sini.</p>\n\n  <div class=\"field multi in\">\n    <svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\" stroke-linecap=\"square\"><path d=\"M10 14l4-4M8 12l-2.5 2.5a3.5 3.5 0 0 0 5 5L13 17M16 12l2.5-2.5a3.5 3.5 0 0 0-5-5L11 7\"/></svg>\n    <textarea id=\"u\" class=\"input-area\" autocomplete=\"off\" autocapitalize=\"off\" spellcheck=\"false\" placeholder=\"https://sfl.gl/1&#10;https://sfl.gl/2&#10;https://sfl.gl/3\" aria-label=\"Daftar link sfl.gl\"></textarea>\n  </div>\n  <div class=\"input-meta in\"><span id=\"linkCount\">0 link terdeteksi</span><span>Satu link per baris</span></div>\n  <div class=\"field-tools in\">\n    <button class=\"icon-btn\" id=\"paste\" type=\"button\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M8 4H6a2 2 0 0 0-2 2v14h14v-2M10 2h8l3 3v11H10zM14 2v4h7\"/></svg>Paste</button>\n    <button class=\"icon-btn\" id=\"clear\" type=\"button\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\"><path d=\"M5 5l14 14M19 5L5 19\"/></svg>Clear</button>\n  </div>\n  <div class=\"batch-tools in\">\n    <button class=\"btn wide\" id=\"go\" type=\"button\"><svg class=\"ico\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.8\"><path d=\"M4 12h15M13 6l6 6-6 6\"/></svg><span class=\"spin\"></span><span id=\"gol\">Proses semua link</span></button>\n    <button class=\"btn ghost wide\" id=\"historyJump\" type=\"button\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M3 12a9 9 0 1 0 3-6.7L3 8\"/><path d=\"M3 3v5h5M12 7v5l3 2\"/></svg>History</button>\n  </div>\n  <div id=\"batchList\" class=\"batch-list\" aria-live=\"polite\"></div>\n\n  <section class=\"box\" id=\"prog\" aria-live=\"polite\">\n    <div class=\"top\"><span class=\"pct\" id=\"pct\">0%</span><span class=\"stage\" id=\"stage\">Membuka link</span></div>\n    <div class=\"bar\"><i id=\"fill\"></i></div>\n    <ul class=\"steps\" id=\"steps\">\n      <li class=\"on\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\" stroke-linecap=\"square\"><path d=\"M10 14l4-4M8 12l-2.5 2.5a3.5 3.5 0 0 0 5 5L13 17M16 12l2.5-2.5a3.5 3.5 0 0 0-5-5L11 7\"/></svg>Buka link</li>\n      <li><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\" stroke-linecap=\"square\"><rect x=\"3\" y=\"3\" width=\"18\" height=\"18\"/><path d=\"M12 7v5l4 2\"/></svg>Timer 12 dtk</li>\n      <li><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\" stroke-linecap=\"square\"><path d=\"M6 3h12M6 21h12M7 3c0 6 10 6 10 18M17 3c0 12-10 12-10 18\"/></svg>Timer 5 dtk</li>\n      <li><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.4\" stroke-linecap=\"square\"><path d=\"M5 21V3M5 4h14l-3 4 3 4H5\"/></svg>Ambil tujuan</li>\n    </ul>\n    <div class=\"card\" aria-hidden=\"true\"><div class=\"sk a\"></div><div class=\"sk\"></div><div class=\"sk c\"></div><div class=\"sk d\"></div></div>\n  </section>\n\n  <section class=\"box\" id=\"ok\">\n    <div class=\"card\" style=\"margin-top:0\">\n      <div class=\"head\">\n        <svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#ffffff\" stroke-width=\"2.6\" stroke-linecap=\"square\"><rect x=\"2.5\" y=\"2.5\" width=\"19\" height=\"19\"/><path class=\"check\" d=\"M7 12.5l3.5 3.5 6.5-8\"/></svg>\n        <h2 id=\"host\"></h2>\n      </div>\n      <p class=\"url\" id=\"dest\"></p>\n      <div style=\"display:flex;gap:12px;flex-wrap:wrap\">\n        <button class=\"btn\" id=\"open\" type=\"button\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.8\" stroke-linecap=\"square\"><path d=\"M14 4h6v6M20 4l-9 9M18 14v6H4V6h6\"/></svg>Buka link</button>\n        <button class=\"btn ghost\" id=\"copy\" type=\"button\"><svg id=\"cico\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.8\" stroke-linecap=\"square\"><rect x=\"9\" y=\"9\" width=\"11\" height=\"11\"/><path d=\"M5 15V4h11\"/></svg><span id=\"ctx\">Salin</span></button>\n      </div>\n    </div>\n  </section>\n\n  <section class=\"box\" id=\"bad\">\n    <div class=\"card bad\" style=\"margin-top:0\">\n      <div class=\"head\">\n        <svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.6\" stroke-linecap=\"square\"><path d=\"M12 3L2.5 20h19zM12 10v5M12 17.5v.5\"/></svg>\n        <h2 id=\"msg\"></h2>\n      </div>\n      <details id=\"det\"><summary>Detail teknis</summary><pre id=\"raw\"></pre></details>\n    </div>\n  </section>\n\n  <button class=\"copy-all\" id=\"copyAll\" type=\"button\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><rect x=\"8\" y=\"8\" width=\"12\" height=\"12\"/><path d=\"M4 16V4h12\"/></svg>Salin semua hasil</button>\n\n  <section class=\"history in\" id=\"history\">\n    <div class=\"history-head\"><h2>RIWAYAT PROSES</h2><button class=\"icon-btn\" id=\"clearHistory\" type=\"button\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M4 7h16M9 7V4h6v3M7 7l1 14h8l1-14\"/></svg>Hapus</button></div>\n    <div class=\"history-list\" id=\"historyList\"><div class=\"empty-history\">Belum ada riwayat.</div></div>\n  </section>\n  <footer class=\"in\"><svg width=\"16\" height=\"16\" viewBox=\"0 0 32 32\"><rect x=\"1.5\" y=\"1.5\" width=\"29\" height=\"29\" fill=\"#212121\" stroke=\"#ffffff\" stroke-width=\"3\"/><path d=\"M7 16h18M19 10l6 6-6 6\" stroke=\"#fff\" stroke-width=\"4\" fill=\"none\"/></svg>©jiyy developer</footer>\n</main>\n\n<script>\nconst $ = (id) => document.getElementById(id);\nconst STAGES = [[0, 'Membuka link', 0], [3, 'Menunggu timer 12 detik', 1], [15, 'Menunggu timer 5 detik', 2], [20, 'Mengambil link tujuan', 3]];\nlet raf = 0, pNow = 0, dest = '';\n\n['gesturestart', 'gesturechange', 'gestureend'].forEach((e) => document.addEventListener(e, (x) => x.preventDefault()));\ndocument.addEventListener('contextmenu', (e) => { if (e.target.tagName !== 'INPUT') e.preventDefault(); });\n\ndocument.addEventListener('pointerdown', (e) => {\n  const b = e.target.closest('.btn');\n  if (!b) return;\n  const r = b.getBoundingClientRect(), d = Math.max(r.width, r.height) * 2;\n  const s = document.createElement('span');\n  s.className = 'ripple';\n  s.style.cssText = `width:${d}px;height:${d}px;left:${e.clientX - r.left - d / 2}px;top:${e.clientY - r.top - d / 2}px`;\n  b.appendChild(s);\n  s.addEventListener('animationend', () => s.remove());\n});\n\nconst show = (id, on) => $(id).classList.toggle('on', on);\nconst lis = [...$('steps').children];\n\nfunction paint(p, s) {\n  pNow = p;\n  $('pct').textContent = Math.floor(p) + '%';\n  $('fill').style.width = p + '%';\n  const cur = [...STAGES].reverse().find((x) => s >= x[0]);\n  $('stage').textContent = cur[1];\n  lis.forEach((li, i) => li.classList.toggle('on', i <= cur[2]));\n}\n\nfunction startProgress() {\n  cancelAnimationFrame(raf);\n  const t0 = performance.now();\n  const loop = () => {\n    const s = (performance.now() - t0) / 1000;\n    paint(94 * (1 - Math.exp(-s / 9)), s);\n    raf = requestAnimationFrame(loop);\n  };\n  loop();\n}\n\nfunction finishProgress() {\n  cancelAnimationFrame(raf);\n  return new Promise((done) => {\n    const from = pNow, t0 = performance.now();\n    const step = () => {\n      const k = Math.min(1, (performance.now() - t0) / 450);\n      paint(from + (100 - from) * k, 99);\n      if (k < 1) raf = requestAnimationFrame(step); else setTimeout(done, 250);\n    };\n    step();\n  });\n}\n\nfunction busy(on) {\n  $('go').classList.toggle('busy', on);\n  $('art').classList.toggle('work', on);\n  $('gol').textContent = on ? 'Memproses' : 'Proses semua link';\n}\n\nconst HISTORY_KEY = 'sfl-opener-history-v1';\nlet running = false;\nfunction parseLinks(){return [...new Set($('u').value.split(/\\r?\\n/).map(x=>x.trim()).filter(Boolean))];}\nfunction updateCount(){$('linkCount').textContent=`${parseLinks().length} link terdeteksi`;}\nfunction esc(s){return String(s).replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));}\nfunction readHistory(){try{const v=JSON.parse(localStorage.getItem(HISTORY_KEY)||'[]');return Array.isArray(v)?v:[]}catch{return []}}\nfunction saveHistory(x){const a=readHistory();const next=[x,...a.filter(v=>v.source!==x.source)].slice(0,100);try{localStorage.setItem(HISTORY_KEY,JSON.stringify(next))}catch(e){console.warn('History tidak dapat disimpan:',e)}renderHistory()}\nfunction renderHistory(){\n const a=readHistory();\n $('historyList').innerHTML=a.length?a.map((x,i)=>`<div class=\"history-row\"><div class=\"history-info\"><strong>${esc(x.source||'Link tidak diketahui')}</strong><small>${x.ok?'Berhasil':'Gagal'} · ${esc(new Date(x.time||Date.now()).toLocaleString('id-ID'))}</small><details><summary>Detail</summary><span class=\"history-result\">${esc(x.ok?(x.result||'Hasil kosong'):(x.error||'Tidak ada detail'))}</span></details></div><div class=\"history-actions\">${x.ok&&x.result?`<button class=\"icon-plain\" data-open=\"${i}\" aria-label=\"Buka hasil\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M14 4h6v6M20 4l-9 9M18 14v6H4V6h6\"/></svg></button><button class=\"icon-plain\" data-copy=\"${i}\" aria-label=\"Salin hasil\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><rect x=\"9\" y=\"9\" width=\"11\" height=\"11\"/><path d=\"M5 15V4h11\"/></svg></button>`:''}<button class=\"icon-plain\" data-use=\"${i}\" aria-label=\"Gunakan link lagi\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M4 12a8 8 0 1 0 2-5L3 10\"/><path d=\"M3 4v6h6\"/></svg></button></div></div>`).join(''):'<div class=\"empty-history\">Belum ada riwayat.</div>';\n $('copyAll').classList.toggle('on',a.some(x=>x.ok&&x.result));\n}\nfunction renderBatch(a){$('batchList').innerHTML=a.map((x,i)=>`<div class=\"batch-item\"><span class=\"batch-no\">${String(i+1).padStart(2,'0')}</span><span class=\"batch-url\">${esc(x.source)}</span><span class=\"batch-state ${x.ok?'good':'fail'}\">${x.ok?'Berhasil':'Gagal'}</span>${x.ok?`<span class=\"batch-actions\"><button class=\"icon-plain\" data-bopen=\"${i}\" aria-label=\"Buka hasil\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M14 4h6v6M20 4l-9 9M18 14v6H4V6h6\"/></svg></button><button class=\"icon-plain\" data-bcopy=\"${i}\" aria-label=\"Salin hasil\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><rect x=\"9\" y=\"9\" width=\"11\" height=\"11\"/><path d=\"M5 15V4h11\"/></svg></button></span>`:''}</div>`).join('');}\nasync function resolve(){\n if(running)return;\n const urls=parseLinks();show('ok',false);show('bad',false);$('batchList').innerHTML='';\n if(!urls.length)return fail('Tempel minimal satu link sfl.gl.','');\n const invalid=urls.filter(u=>!/(?:https?:\\/\\/)?(?:[a-z0-9-]+\\.)*sfl\\.gl(?:\\/|$)/i.test(u));\n if(invalid.length)return fail('Ada baris yang bukan link sfl.gl. Periksa daftar link.',invalid.join('\\n'));\n running=true;busy(true);$('go').disabled=true;show('prog',true);const results=[];\n try{\n  for(let i=0;i<urls.length;i++){\n   const source=urls[i],row={source,ok:false,result:'',error:'',time:Date.now()};\n   $('stage').textContent=`Memproses ${i+1} dari ${urls.length}`;$('pct').textContent=`${Math.round(i/urls.length*100)}%`;$('fill').style.width=`${i/urls.length*100}%`;\n   try{\n    const r=await fetch('/api/resolve',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:source})});\n    const j=await r.json();if(!j.status)throw new Error(j.error||'Gagal memproses link.');\n    row.result=j.data?.media?.[0]?.url||'';if(!row.result)throw new Error('Hasil tujuan kosong.');row.ok=true;\n   }catch(e){row.error=e.message||'Gagal menghubungi server.';}\n   results.push(row);window.__sflResults=results;saveHistory(row);renderBatch(results);\n   $('pct').textContent=`${Math.round((i+1)/urls.length*100)}%`;$('fill').style.width=`${(i+1)/urls.length*100}%`;$('stage').textContent=`Selesai ${i+1} dari ${urls.length}`;\n  }\n  const good=results.filter(x=>x.ok).length,bad=results.length-good;\n  await finishProgress();show('prog',false);\n  $('msg').textContent=`${good} berhasil, ${bad} gagal dari ${results.length} link.`;\n  $('raw').textContent=results.filter(x=>!x.ok).map(x=>`${x.source}\\n${x.error}`).join('\\n\\n');$('det').style.display=$('raw').textContent?'':'none';\n  if(bad)show('bad',true);\n  const last=[...results].reverse().find(x=>x.ok);\n  if(last){dest=last.result;$('host').textContent=new URL(dest).hostname;$('dest').textContent=dest;show('ok',true);}\n }finally{running=false;$('go').disabled=false;busy(false);updateCount();}\n}\nfunction fail(m, raw) {\n  cancelAnimationFrame(raf);\n  busy(false); show('prog', false);\n  $('msg').textContent = m;\n  $('raw').textContent = raw;\n  $('det').style.display = raw ? '' : 'none';\n  show('bad', false); void $('bad').offsetWidth; show('bad', true);\n}\n\nconst legacyCopy = (t) => {\n  const a = document.createElement('textarea');\n  a.value = t; a.style.cssText = 'position:fixed;opacity:0;-webkit-user-select:text;user-select:text';\n  document.body.appendChild(a); a.select();\n  try { document.execCommand('copy'); } catch {}\n  a.remove();\n};\n\n$('go').onclick=resolve;\n$('u').addEventListener('input',updateCount);\n$('open').onclick=()=>window.open(dest,'_blank','noopener');\n$('paste').onclick=async()=>{try{const t=await navigator.clipboard.readText();if(t){$('u').value=$('u').value.trim()?$('u').value.trimEnd()+'\\n'+t:t;updateCount();$('u').focus();}}catch{$('msg').textContent='Clipboard tidak bisa diakses. Tempel langsung ke kolom link.';$('raw').textContent='';$('det').style.display='none';show('bad',true);}};\n$('clear').onclick=()=>{$('u').value='';$('batchList').innerHTML='';show('ok',false);show('bad',false);show('prog',false);updateCount();$('u').focus();};\n$('historyJump').onclick=()=>$('history').scrollIntoView({behavior:'smooth'});\n$('clearHistory').onclick=()=>{if(confirm('Hapus semua riwayat proses?')){localStorage.removeItem(HISTORY_KEY);renderHistory();}};\n$('historyList').addEventListener('click',async e=>{const c=e.target.closest('[data-copy]'),o=e.target.closest('[data-open]'),u=e.target.closest('[data-use]'),a=readHistory();if(c){const x=a[Number(c.dataset.copy)];if(x?.result){try{await navigator.clipboard.writeText(x.result)}catch{legacyCopy(x.result)}}}if(o){const x=a[Number(o.dataset.open)];if(x?.result)window.open(x.result,'_blank','noopener')}if(u){const x=a[Number(u.dataset.use)];if(x?.source){$('u').value=x.source;updateCount();window.scrollTo({top:0,behavior:'smooth'})}}});\n$('batchList').addEventListener('click',async e=>{const c=e.target.closest('[data-bcopy]'),o=e.target.closest('[data-bopen]');if(c){const x=window.__sflResults?.[Number(c.dataset.bcopy)];if(x?.result){try{await navigator.clipboard.writeText(x.result)}catch{legacyCopy(x.result)}}}if(o){const x=window.__sflResults?.[Number(o.dataset.bopen)];if(x?.result)window.open(x.result,'_blank','noopener')}});\n$('copyAll').onclick=async()=>{const values=readHistory().filter(x=>x.ok&&x.result).map(x=>x.result);if(!values.length)return;const all=[...new Set(values)].join('\\n');try{await navigator.clipboard.writeText(all)}catch{legacyCopy(all)}const b=$('copyAll'),old=b.innerHTML;b.innerHTML='<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2.2\"><path d=\"M5 12l5 5L20 7\"/></svg>Tersalin';setTimeout(()=>b.innerHTML=old,1500)};\nrenderHistory();updateCount();\n$('copy').onclick = async () => {\n  try { await navigator.clipboard.writeText(dest); } catch { legacyCopy(dest); }\n  const ic = $('cico'), old = ic.innerHTML;\n  ic.innerHTML = '<path class=\"check\" d=\"M5 12.5l5 5 9-11\"/>';\n  $('ctx').textContent = 'Tersalin';\n  setTimeout(() => { ic.innerHTML = old; $('ctx').textContent = 'Salin'; }, 1600);\n};\n</script>\n</body>\n</html>";



export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/api/resolve') {
      if (request.method === 'POST') {
        let body = {};
        try { body = await request.json(); } catch {}
        return run(body.url);
      }
      if (request.method === 'GET') return run(url.searchParams.get('url'));
      return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, POST' } });
    }
    if (url.pathname === '/' || url.pathname === '/index.html') {
      return new Response(HTML, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
    }
    return new Response('Not found', { status: 404 });
  },
};
