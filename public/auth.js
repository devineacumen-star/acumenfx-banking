document.addEventListener("submit", async (event) => {
  const form = event.target;

  if (!form.matches("form[data-auth]")) return;

  event.preventDefault();

  const action = form.dataset.auth;
  const username = form.querySelector('[name="username"]')?.value.trim();
  const password = form.querySelector('[name="password"]')?.value;
  const fullname = form.querySelector('[name="fullname"]')?.value.trim();

  const submitButton = form.querySelector('[type="submit"]');

  let message = form.querySelector("[data-auth-message]");

  if (!message) {
    message = document.createElement("p");
    message.dataset.authMessage = "";
    message.setAttribute("role", "status");
    form.appendChild(message);
  }

  if (!username || !password) {
    message.textContent = "Please enter your username and password.";
    return;
  }

  if (submitButton) submitButton.disabled = true;

  message.textContent = "Please wait...";

  try {
    const endpoint =
      action === "register" ? "/api/register" :
      action === "login" ? "/api/login" : null;

    if (!endpoint) {
      throw new Error("Invalid form action.");
    }

    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      credentials: "same-origin",
      body: JSON.stringify({ username, password, fullname })
    });

    const result = await response.json();

    if (!response.ok) {
      throw new Error(result.error || "Something went wrong.");
    }

    if (action === "login") {
      message.textContent = "Login successful. Opening your dashboard...";
      window.location.href = "/dashboard.html";
      return;
    }

    message.textContent =
      "Your demo account has been created. You can now sign in.";

    form.reset();

  } catch (error) {
    message.textContent = error.message || "Unable to complete your request.";
  } finally {
    if (submitButton) submitButton.disabled = false;
  }
});
