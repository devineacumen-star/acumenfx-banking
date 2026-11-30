async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );

  return btoa(String.fromCharCode(...new Uint8Array(digest)));
}

export async function onRequestPost({ request, env }) {
  try {
    const cookie = request.headers.get("Cookie") || "";
    const match = cookie.match(/(?:^|;\s*)acumenfx_session=([a-f0-9]{64})(?:;|$)/);

    if (match && env.DB) {
      const tokenHash = await hashToken(match[1]);

      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(tokenHash).run();
    }

    return new Response(
      JSON.stringify({ success: true, message: "Signed out successfully." }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie": "acumenfx_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
        }
      }
    );

  } catch (error) {
    return new Response(
      JSON.stringify({ error: "Unable to sign out." }),
      {
        status: 500,
        headers: { "Content-Type": "application/json" }
      }
    );
  }
}
