# JHSFL — Cloudflare Worker scaffold

Kredit sumber: **JH a.k.a Dhika - FIONY BOT**.

## Isi
- `src/index.js`: endpoint Worker dengan validasi input dan format JSON.
- `wrangler.toml`: konfigurasi deploy Wrangler.
- `package.json`: perintah lokal/deploy.

## Penting
Ini adalah **scaffold deployment**, bukan port lengkap dari `Sfl.txt`.
Script sumber menggunakan Axios, `Buffer`, `node:crypto`, pengelolaan cookie,
serta alur verifikasi SafelinkU. Runtime Cloudflare Workers berbeda dari Node.js
biasa. Karena itu, resolver belum dijalankan dan endpoint `/resolve` akan
mengembalikan HTTP 501 sampai implementasi resolver dipindahkan dan diuji.

Jangan menganggap scaffold ini sudah bisa membuka link. Gunakan hanya untuk
link yang memang berhak kamu akses dan jangan menaruh token/rahasia di repo publik.

## Deploy lewat GitHub
1. Buat repository GitHub, misalnya `jhsfl-worker`.
2. Upload semua file dalam folder ini dengan struktur:
   - `src/index.js`
   - `wrangler.toml`
   - `package.json`
3. Di Cloudflare Dashboard, buka **Workers & Pages** → **Create** → **Connect to Git**.
4. Pilih repository.
5. Build command: `npm run deploy` (atau ikuti konfigurasi build yang diminta dashboard).
6. Deploy. Setelah berhasil, alamat Worker akan berbentuk `https://<nama-worker>.<subdomain>.workers.dev`.

## Deploy dari terminal (alternatif)
```bash
npm install
npx wrangler login
npm run deploy
```

## Tes endpoint
```text
https://<nama-worker>.<subdomain>.workers.dev/
https://<nama-worker>.<subdomain>.workers.dev/resolve?url=https%3A%2F%2Fsfl.gl%2Fxxxxx
```

Endpoint `/resolve` sengaja belum mengklaim hasil resolve sebelum kode resolver
benar-benar kompatibel dan teruji di Cloudflare Workers.


## HTML frontend
`index.html` adalah halaman sederhana untuk memasukkan URL Worker dan link `sfl.gl`,
lalu menampilkan respons JSON. Bisa dipublikasikan sebagai GitHub Pages atau di-host
di layanan statis lain. Isi URL Worker setelah deploy.

Catatan: frontend tidak membuat resolver berfungsi sendiri. Endpoint Worker tetap
perlu implementasi resolver yang kompatibel sebelum menghasilkan URL tujuan.
