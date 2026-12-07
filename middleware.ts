export default async function middleware(request: Request) {
  const path = new URL(request.url).pathname;

  // Allow public access to the Candidates page.
  if (path === "/candidates" || path === "/candidates.html") {
    return;
  }

  const password = process.env.PORTAL_PASSWORD;

  // Deny access if the password is not configured.
  if (!password) {
    return new Response("Access unavailable", {
      status: 503,
      headers: { "Cache-Control": "no-store" }
    });
  }

  const authorization = request.headers.get("authorization");

  if (authorization?.startsWith("Basic ")) {
    try {
      const credentials = atob(authorization.slice(6));
      const separator = credentials.indexOf(":");

      if (
        separator >= 0 &&
        credentials.slice(0, separator) === "urbanrise" &&
        credentials.slice(separator + 1) === password
      ) {
        return;
      }
    } catch {
      // Invalid credentials: deny access.
    }
  }

  return new Response("Authentication required", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Urbanrise TA Portal"',
      "Cache-Control": "no-store"
    }
  });
}
