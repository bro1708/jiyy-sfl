/**
 * JHSFL Cloudflare Worker adapter
 * Original credit: JH a.k.a Dhika - FIONY BOT
 *
 * IMPORTANT:
 * - This is a deployment scaffold, not a guarantee that the original resolver
 *   will work unchanged on Cloudflare Workers.
 * - The original source relies on runtime-specific Node APIs and a SafelinkU
 *   verification flow that may change or reject automated requests.
 * - Use only for links you are authorized to resolve.
 */

export default {
  async fetch(request, env, ctx) {
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }

    const url = new URL(request.url);
    if (url.pathname === "/") {
      return Response.json({
        status: true,
        name: "JHSFL Worker",
        usage: "/resolve?url=https%3A%2F%2Fsfl.gl%2F...",
        note: "Resolver logic must be ported and tested for the Workers runtime."
      }, { headers: cors });
    }

    if (url.pathname !== "/resolve") {
      return Response.json({ status: false, error: "Endpoint tidak ditemukan." }, {
        status: 404, headers: cors
      });
    }

    const input = url.searchParams.get("url");
    if (!input) {
      return Response.json({ status: false, error: "Parameter url wajib diisi." }, {
        status: 400, headers: cors
      });
    }

    let parsed;
    try {
      parsed = new URL(input);
    } catch {
      return Response.json({ status: false, error: "URL tidak valid." }, {
        status: 400, headers: cors
      });
    }

    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return Response.json({ status: false, error: "Hanya URL HTTP/HTTPS yang didukung." }, {
        status: 400, headers: cors
      });
    }

    if (!/(^|\.)sfl\.gl$/i.test(parsed.hostname)) {
      return Response.json({ status: false, error: "Link harus dari domain sfl.gl." }, {
        status: 400, headers: cors
      });
    }

    // Deliberately do not fetch arbitrary destinations or claim a resolved URL.
    // Port the resolver implementation here after testing compatibility with
    // Cloudflare Workers (fetch, cookie handling, nodejs_compat crypto).
    return Response.json({
      status: false,
      error: "Resolver JHSFL belum dipasang pada adapter ini.",
      detail: "Ini scaffold deployment. Logika resolver dari Sfl.txt perlu dipindahkan dan diuji untuk runtime Cloudflare Workers."
    }, { status: 501, headers: cors });
  }
};
