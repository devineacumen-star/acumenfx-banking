(async function () {
  try {
    const response = await fetch("/api/me", {
      method: "GET",
      credentials: "same-origin"
    });

    if (!response.ok) {
      window.location.replace("/index.html");
      return;
    }

    const result = await response.json();

    if (!result.authenticated) {
      window.location.replace("/index.html");
    }
  } catch (error) {
    window.location.replace("/index.html");
  }
})();