
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...headers
    }
  });
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function fromBase64(value) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function hashToken(token) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token)
  );
  return toBase64(new Uint8Array(digest));
}

async function verifyPassword(password, storedHash) {
  const parts = storedHash.split("$");

  if (parts.length !== 4 || parts[0] !== "pbkdf2") {
    return false;
  }

  const iterations = Number(parts[1]);

  if (!Number.isInteger(iterations) || iterations !== 100000) {
    return false;
  }

  const salt = fromBase64(parts[2]);
  const expectedHash = fromBase64(parts[3]);

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const result = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  const actualHash = new Uint8Array(result);

  if (actualHash.length !== expectedHash.length) {
    return false;
  }

  let difference = 0;

  for (let i = 0; i < actualHash.length; i++) {
    difference |= actualHash[i] ^ expectedHash[i];
  }

  return difference === 0;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database connection unavailable." }, 500);
    }

    const body = await request.json();
    const username = String(body.username || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (
      !/^[a-z0-9_-]{3,24}$/.test(username) ||
      password.length > 128 ||
      !password
    ) {
      return json({ error: "Invalid username or password." }, 400);
    }

    const user = await env.DB.prepare(
      "SELECT id, username, password_hash FROM users WHERE username = ?"
    ).bind(username).first();

    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return json({ error: "Incorrect username or password." }, 401);
    }

    const tokenBytes = crypto.getRandomValues(new Uint8Array(32));
    const token = Array.from(tokenBytes, byte =>
      byte.toString(16).padStart(2, "0")
    ).join("");

    const tokenHash = await hashToken(token);
    const expiresAt = Math.floor(Date.now() / 1000) + (7 * 24 * 60 * 60);

    await env.DB.prepare(
      "INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)"
    ).bind(user.id, tokenHash, expiresAt).run();

    return json(
      {
        success: true,
        message: "Demo login successful.",
        username: user.username
      },
      200,
      {
        "Set-Cookie": `acumenfx_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
      }
    );

  } catch (error) {
    return json({ error: "Unable to sign in. Please try again." }, 500);
  }
}
