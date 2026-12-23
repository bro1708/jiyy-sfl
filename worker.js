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



const HTML = `<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#101114">
<title>Linkdesk — SFL & Sfile</title>
<style>
:root{color-scheme:dark;--bg:#101114;--panel:#191b20;--panel2:#20232a;--line:#30343d;--text:#f3f4f6;--muted:#969ba6;--accent:#d7ff64;--danger:#ff7777;--radius:15px}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
html{font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--text)}
body{margin:0;min-height:100svh;background:var(--bg);padding:26px 16px calc(30px + env(safe-area-inset-bottom))}
main{width:min(100%,680px);margin:0 auto}
header{display:flex;align-items:center;justify-content:space-between;padding:7px 0 25px;border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:11px;font-weight:750;letter-spacing:-.04em;font-size:18px}
.mark{width:34px;height:34px;display:grid;place-items:center;background:var(--accent);color:#141611;border-radius:10px;font-size:17px;font-weight:900}
.status{font-size:12px;color:var(--muted);display:flex;align-items:center;gap:7px}
.status:before{content:"";width:7px;height:7px;border-radius:50%;background:#9edb52;box-shadow:0 0 12px #9edb5266}
.hero{padding:43px 0 25px}
.eyebrow{font-size:11px;font-weight:750;letter-spacing:.16em;text-transform:uppercase;color:var(--accent);margin:0 0 13px}
h1{font-size:clamp(32px,8vw,48px);line-height:1.04;letter-spacing:-.065em;margin:0;max-width:570px}
.sub{color:var(--muted);line-height:1.65;margin:15px 0 0;max-width:490px;font-size:14px}
.panel{border:1px solid var(--line);background:#1b1e24;border-radius:var(--radius);padding:19px;box-shadow:0 20px 60px #0003}
.field-label{font-size:12px;font-weight:700;color:#c7cad1;display:block;margin:0 0 10px}
.input-wrap{display:flex;align-items:center;gap:10px;border:1px solid #3b404a;background:#111318;border-radius:10px;padding:0 13px;transition:border-color .18s,box-shadow .18s}
.input-wrap:focus-within{border-color:var(--accent);box-shadow:0 0 0 3px #d7ff6417}
.input-wrap svg{width:18px;height:18px;color:var(--muted);flex:none}
input{width:100%;min-width:0;border:0;outline:0;background:transparent;color:var(--text);font:inherit;font-size:14px;padding:16px 0}
input::placeholder{color:#707681}
.actions{display:flex;gap:9px;margin-top:12px}
button{font:inherit;cursor:pointer;border:0}
.primary{flex:1;display:flex;align-items:center;justify-content:center;gap:9px;padding:14px 17px;background:var(--accent);color:#171a10;border-radius:10px;font-size:13px;font-weight:800;transition:filter .15s,transform .15s}
.primary:active,.secondary:active{transform:scale(.985)}
.primary:disabled{opacity:.55;cursor:wait}
.secondary{padding:0 15px;border:1px solid var(--line);border-radius:10px;background:#242730;color:var(--text);font-size:13px;font-weight:650}
.support{display:flex;gap:8px;flex-wrap:wrap;margin-top:15px}
.pill{border:1px solid var(--line);border-radius:99px;padding:6px 10px;color:#b5bac4;font-size:11px}
.result{display:none;margin-top:14px;border:1px solid var(--line);border-radius:var(--radius);background:var(--panel);padding:16px}
.result.show{display:block;animation:appear .25s ease-out}
@keyframes appear{from{opacity:0;transform:translateY(7px)}to{opacity:1;transform:none}}
.result-head{display:flex;align-items:center;gap:10px;margin-bottom:12px}
.result-icon{width:32px;height:32px;border-radius:9px;display:grid;place-items:center;background:#d7ff641c;color:var(--accent);font-weight:900}
.result h2{font-size:14px;margin:0}
.result p{font-size:12px;color:var(--muted);line-height:1.55;margin:4px 0 0}
.result-url{margin-top:13px;padding:12px;border-radius:9px;background:#111318;border:1px solid var(--line);font-size:12px;line-height:1.5;overflow-wrap:anywhere;color:#dce0e7;user-select:text;-webkit-user-select:text}
.result-actions{display:flex;gap:8px;margin-top:12px}
.result-actions a,.result-actions button{flex:1;text-align:center;text-decoration:none;padding:11px;border-radius:8px;font-size:12px;font-weight:750}
.open{background:var(--accent);color:#171a10}
.copy{background:#292d36;color:var(--text)}
.error{color:var(--danger)!important}
.note{margin:14px 2px 0;color:var(--muted);font-size:11px;line-height:1.6}
footer{margin-top:32px;padding-top:16px;border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:12px;color:#747a85;font-size:11px}
.spinner{width:15px;height:15px;border:2px solid #18200a44;border-top-color:#18200a;border-radius:50%;animation:spin .7s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
@media(max-width:480px){body{padding-left:13px;padding-right:13px}.hero{padding-top:35px}.panel{padding:15px}.actions{flex-direction:column}.secondary{padding:12px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation-duration:.01ms!important;transition-duration:.01ms!important}}
</style>
</head>
<body>
<main>
<header><div class="brand"><span class="mark">↗</span> linkdesk</div><div class="status">Worker online</div></header>
<section class="hero"><p class="eyebrow">Link utility / 01</p><h1>One link in.<br>Less friction.</h1><p class="sub">Tempel link SFL.gl atau Sfile.co. Hasil diproses dalam satu tampilan, tanpa halaman yang berantakan.</p></section>
<section class="panel">
<label class="field-label" for="url">LINK URL</label>
<div class="input-wrap">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M10 13a5 5 0 0 0 7.07 0l3-3A5 5 0 0 0 13 2.93l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.07 0l-3 3A5 5 0 0 0 11 21.07l1.71-1.71"/></svg>
<input id="url" type="url" inputmode="url" autocomplete="url" placeholder="https://sfl.gl/... atau https://sfile.co/..." spellcheck="false">
</div>
<div class="actions"><button class="primary" id="go" type="button">Process link <span aria-hidden="true">↗</span></button><button class="secondary" id="paste" type="button">Paste</button></div>
<div class="support"><span class="pill">SFL.gl · resolver</span><span class="pill">Sfile.co · open source</span></div>
<div class="result" id="result" aria-live="polite"></div>
<p class="note">Catatan: SFL.gl tetap mengikuti waktu tunggu yang diberlakukan situs. Sfile.co dibuka melalui halaman aslinya; timer, iklan, CAPTCHA, dan proteksi akses tidak dilewati.</p>
</section>
<footer><span>LINKDESK / JIYY</span><span>Simple utility · v2</span></footer>
</main>
<script>
const $=id=>document.getElementById(id), input=$('url'), result=$('result'), go=$('go');
function showError(message){result.className='result show';result.innerHTML='<div class="result-head"><div class="result-icon">!</div><div><h2>Could not process</h2><p class="error"></p></div></div>';result.querySelector('p').textContent=message}
function showResult(data){
 const item=data.media?.[0], url=item?.url;
 if(!url) return showError('Respons tidak berisi URL tujuan.');
 const source=item.type==='source';
 result.className='result show';
 result.innerHTML='<div class="result-head"><div class="result-icon">'+(source?'↗':'✓')+'</div><div><h2></h2><p></p></div></div><div class="result-url"></div><div class="result-actions"><a class="open" target="_blank" rel="noopener noreferrer">Open link</a><button class="copy" type="button">Copy URL</button></div>';
 result.querySelector('h2').textContent=source?'Sfile source link':'Destination found';
 result.querySelector('.result-head p').textContent=source?'Buka halaman sumber Sfile.co.':'Link tujuan berhasil ditemukan.';
 result.querySelector('.result-url').textContent=url;
 result.querySelector('.open').href=url;
 result.querySelector('.copy').onclick=async()=>{try{await navigator.clipboard.writeText(url);result.querySelector('.copy').textContent='Copied';setTimeout(()=>result.querySelector('.copy').textContent='Copy URL',1300)}catch{showError('Clipboard tidak tersedia. Salin URL secara manual.')}};
}
async function processLink(){
 const value=input.value.trim(); if(!value)return showError('Masukkan link terlebih dahulu.');
 go.disabled=true;go.innerHTML='<span class="spinner"></span> Processing';result.className='result';result.innerHTML='';
 try{
  const response=await fetch('/api/resolve',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:value})});
  const data=await response.json();
  if(!data.status)throw new Error(data.error||'Gagal memproses link.');
  showResult(data.data);
 }catch(e){showError(e.message||'Request gagal.');}
 finally{go.disabled=false;go.innerHTML='Process link <span aria-hidden="true">↗</span>'}
}
go.addEventListener('click',processLink);
input.addEventListener('keydown',e=>{if(e.key==='Enter')processLink()});
$('paste').addEventListener('click',async()=>{try{input.value=await navigator.clipboard.readText();input.focus()}catch{showError('Izin clipboard tidak tersedia. Tempel link secara manual.')}});
</script>
</body>
</html>`;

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
