function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json"
    }
  });
}

function toBase64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

async function hashPassword(password) {
  const iterations = 100000;
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const hash = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$${iterations}$${toBase64(salt)}$${toBase64(new Uint8Array(hash))}`;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database connection unavailable." }, 500);
    }

    const body = await request.json();

    const username = String(body.username || "").trim().toLowerCase();
    const password = String(body.password || "");
    const displayName = String(body.fullname || "").trim();

    if (
      !/^[a-z0-9_-]{3,24}$/.test(username) ||
      password.length < 10 ||
      password.length > 128
    ) {
      return json({
        error: "Username or password does not meet the requirements."
      }, 400);
    }

    const passwordHash = await hashPassword(password);

    await env.DB.prepare(
  "INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)"
).bind(username, passwordHash, displayName).run();

    return json({
      success: true,
      message: "Demo account created successfully."
    }, 201);

  } catch (error) {
    if (
      error.message &&
      error.message.toLowerCase().includes("unique")
    ) {
      return json({ error: "Username is already taken." }, 409);
    }

    return json({ error: "Unable to create demo account." }, 500);
  }
}
