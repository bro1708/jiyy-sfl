# Linkdesk — SFL.gl & Sfile.co

## Deploy
1. Upload `worker.js` and `wrangler.jsonc` to a Cloudflare Workers project.
2. Set `worker.js` as the entry point (already configured in wrangler.jsonc).
3. Deploy.

## Routes
- `/` — redesigned responsive HTML interface.
- `POST /api/resolve` with JSON `{ "url": "..." }`.
- `GET /api/resolve?url=...` — compatibility endpoint.

## Supported behavior
- `sfl.gl`: retains the existing resolver flow and its required site wait steps.
- `sfile.co`: validates and returns the canonical source page for opening. It does not bypass Sfile timers, ads, CAPTCHA, passcodes, or access protections.

This package has not been live-tested against the third-party services. Their markup and policies can change.


## Endpoint terpisah

- `POST /sfl` — khusus URL `sfl.gl`
- `POST /bicolink` — khusus URL `bicolink.com` atau `bico.link`
- Keduanya menerima JSON: `{"url":"https://..."}`
- Keduanya juga mendukung `GET /sfl?url=...` dan `GET /bicolink?url=...`.
- Alias kompatibilitas `/api/sfl`, `/api/bicolink`, dan `/api/resolve` tetap tersedia.
