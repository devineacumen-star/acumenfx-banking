const protectedPages = [
  "/dashboard.html",
  "/accounts.html",
  "/cards.html",
  "/transactions.html",
  "/payments.html",
  "/statements.html",
  "/profile.html",
  "/settings.html",
  "/notifications.html",
  "/support.html",
  "/business.html"
];

async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );

  return btoa(String.fromCharCode(...new Uint8Array(digest)));
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const pathname = new URL(request.url).pathname;

  if (!protectedPages.includes(pathname)) {
    return next();
  }

  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(
    /(?:^|;\s*)acumenfx_session=([a-f0-9]{64})(?:;|$)/
  );

  if (!match || !env.DB) {
    return Response.redirect(
      new URL("/index.html", request.url).toString(),
      302
    );
  }

  const tokenHash = await hashToken(match[1]);
  const now = Math.floor(Date.now() / 1000);

  const session = await env.DB.prepare(
    "SELECT id FROM sessions WHERE token_hash = ? AND expires_at > ?"
  ).bind(tokenHash, now).first();

  if (!session) {
    return Response.redirect(
      new URL("/index.html", request.url).toString(),
      302
    );
  }

  return next();
}
