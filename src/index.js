
export default {
  async fetch(request) {
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Content-Type": "application/json"
    };

    const json = (data, status = 200) =>
      new Response(JSON.stringify(data, null, 2), {
        status,
        headers: cors
      });

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: cors
      });
    }

    const url = new URL(request.url);

    if (url.pathname === "/") {
      return json({
        status: true,
        name: "JHSFL Worker",
        author: "JH a.k.a Dhika",
        usage: "/resolve?url=https://sfl.gl/xxxxx"
      });
    }

    if (url.pathname !== "/resolve") {
      return json({
        status: false,
        error: "Endpoint tidak ditemukan"
      }, 404);
    }

    const input = url.searchParams.get("url");

    if (!input) {
      return json({
        status: false,
        error: "Parameter url wajib diisi"
      }, 400);
    }

    try {
      const target = new URL(input);

      if (
        !["http:", "https:"].includes(target.protocol) ||
        !/(^|\.)sfl\.gl$/i.test(target.hostname)
      ) {
        return json({
          status: false,
          error: "Link harus berasal dari sfl.gl"
        }, 400);
      }

      return json({
        status: false,
        error: "Mesin resolver SafelinkU belum diimplementasikan"
      }, 501);

    } catch {
      return json({
        status: false,
        error: "URL tidak valid"
      }, 400);
    }
  }
};
