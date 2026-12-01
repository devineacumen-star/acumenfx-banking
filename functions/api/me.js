function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );

  return btoa(String.fromCharCode(...new Uint8Array(digest)));
}

export async function onRequestGet({ request, env }) {
  try {
    const cookie = request.headers.get("Cookie") || "";
    const match = cookie.match(/(?:^|;\s*)acumenfx_session=([a-f0-9]{64})(?:;|$)/);

    if (!match) {
      return json({ authenticated: false }, 401);
    }

    const tokenHash = await hashToken(match[1]);
    const now = Math.floor(Date.now() / 1000);

    const session = await env.DB.prepare(`
      SELECT users.id, users.username, users.display_name
      FROM sessions
      JOIN users ON users.id = sessions.user_id
      WHERE sessions.token_hash = ?
      AND sessions.expires_at > ?
    `).bind(tokenHash, now).first();

    if (!session) {
      return json({ authenticated: false }, 401);
    }

    return json({
      authenticated: true,
    user: {
  id: session.id,
  username: session.username,
  displayName: session.display_name
}
    });

  } catch (error) {
    return json({ error: "Unable to verify session." }, 500);
  }
}
