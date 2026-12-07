const COOKIE = "__Host-urbanrise_session";
const IDLE = 30 * 60 * 1000;
const MAX = 8 * 60 * 60 * 1000;
const encoder = new TextEncoder();

async function key() {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(process.env.SESSION_SECRET!),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

function hex(bytes: Uint8Array) {
  return Array.from(bytes, b =>
    b.toString(16).padStart(2, "0")).join("");
}

async function sign(value: string) {
  return hex(new Uint8Array(
    await crypto.subtle.sign(
      "HMAC", await key(), encoder.encode(value)
    )
  ));
}

async function sessionCookie(start: number) {
  const value = `${start}.${Date.now()}`;
  const signature = await sign(value);
  return `${COOKIE}=${value}.${signature}; Path=/; HttpOnly; Secure; SameSite=Strict`;
}

async function verify(request: Request) {
  try {
    const token = (request.headers.get("cookie") || "")
      .split(";")
      .map(s => s.trim())
      .find(s => s.startsWith(COOKIE + "="))
      ?.slice(COOKIE.length + 1);

    if (!token) return null;

    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const [start, last, signature] = parts;
    if (!/^[a-f0-9]{64}$/.test(signature)) return null;

    const bytes = Uint8Array.from(
      signature.match(/../g)!, s => parseInt(s, 16)
    );

    const valid = await crypto.subtle.verify(
      "HMAC", await key(), bytes,
      encoder.encode(`${start}.${last}`)
    );

    const now = Date.now();
    const a = Number(start);
    const b = Number(last);

    if (!valid || !Number.isSafeInteger(a) ||
        !Number.isSafeInteger(b) ||
        a > b || b > now ||
        now - b >= IDLE || now - a >= MAX) {
      return null;
    }

    return a;
  } catch {
    return null;
  }
}

function redirect(path: string, cookie?: string) {
  const headers = new Headers({
    "Location": path,
    "Cache-Control": "no-store"
  });
  if (cookie) headers.set("Set-Cookie", cookie);
  return new Response(null, { status: 303, headers });
}

export default async function middleware(request: Request) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/candidates" ||
      path === "/candidates.html") return;

  if (!process.env.PORTAL_PASSWORD ||
      !process.env.SESSION_SECRET) {
    return new Response("Access unavailable", {
      status: 503,
      headers: { "Cache-Control": "no-store" }
    });
  }

  if (path === "/portal-login" ||
      path === "/portal-login.html") return;

  if (path === "/api/login") {
    if (request.method !== "POST" ||
        request.headers.get("origin") !== url.origin) {
      return new Response("Forbidden", { status: 403 });
    }

    try {
      const form = await request.formData();
      const password = form.get("password");

      if (typeof password === "string" &&
          password === process.env.PORTAL_PASSWORD) {
        return redirect("/", await sessionCookie(Date.now()));
      }
    } catch {}

    return new Response(
      'Incorrect password. <a href="/portal-login">Try again</a>',
      {
        status: 401,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store"
        }
      }
    );
  }

  if (path === "/api/logout") {
    if (request.method !== "POST" ||
        request.headers.get("origin") !== url.origin) {
      return new Response("Forbidden", { status: 403 });
    }

    return redirect("/portal-login",
      `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`
    );
  }

  const start = await verify(request);

  if (path === "/api/session") {
    if (!start) {
      return new Response(null, {
        status: 401,
        headers: { "Cache-Control": "no-store" }
      });
    }

    const headers = new Headers({
      "Cache-Control": "no-store"
    });

    if (request.method === "POST" &&
        request.headers.get("origin") === url.origin) {
      headers.set("Set-Cookie", await sessionCookie(start));
    }

    return new Response(null, { status: 204, headers });
  }

  if (!start) return redirect("/portal-login");

  return;
}
