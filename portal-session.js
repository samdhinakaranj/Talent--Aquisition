(function () {
  if (window.top !== window.self) return;

  let lastActivity = Date.now();
  let lastRefresh = 0;
  let busy = false;
  const timeout = 30 * 60 * 1000;

  async function logout() {
    try {
      const response = await fetch("/api/logout", {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store"
      });
      if (!response.ok) throw new Error("Logout failed");
      location.replace("/portal-login");
    } catch {
      alert("Unable to log out. Please try again.");
    }
  }

  async function checkSession(refresh) {
    if (busy) return;
    busy = true;
    try {
      const response = await fetch("/api/session", {
        method: refresh ? "POST" : "GET",
        credentials: "same-origin",
        cache: "no-store"
      });

      if (response.status === 401) {
        location.replace("/portal-login");
      } else if (response.ok && refresh) {
        lastRefresh = Date.now();
      }
    } catch {
      // Retry on the next session check.
    } finally {
      busy = false;
    }
  }

  function activity() {
    lastActivity = Date.now();
    if (lastActivity - lastRefresh > 60000) {
      checkSession(true);
    }
  }

  ["pointerdown", "keydown", "scroll", "touchstart"]
    .forEach(event => {
      window.addEventListener(event, activity, {
        passive: true
      });
    });

  setInterval(function () {
    if (Date.now() - lastActivity >= timeout) {
      logout();
    } else {
      checkSession(false);
    }
  }, 15000);

  window.addEventListener("pageshow", function () {
    checkSession(false);
  });

  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) checkSession(false);
  });

  window.urbanrisePortalLogout = logout;
  checkSession(false);
})();
(function () {
  function addLogoutButton() {
    if (!document.body ||
        document.getElementById("portal-security-logout")) return;

    const button = document.createElement("button");
    button.id = "portal-security-logout";
    button.textContent = "Exit Preview";
    button.style.cssText =
      "position:fixed;bottom:18px;right:18px;" +
      "z-index:2147483647;background:#172033;" +
      "color:white;border:0;border-radius:8px;" +
      "padding:10px 16px;font:13px Arial;" +
      "cursor:pointer;box-shadow:0 3px 12px #0002;";

    button.onclick = function () {
      window.urbanrisePortalLogout();
    };

    document.body.appendChild(button);
  }

  setInterval(addLogoutButton, 1000);
})();
(function () {
  const watched = new WeakSet();

  function monitor(doc) {
    if (!doc || watched.has(doc)) return;
    watched.add(doc);

    ["pointerdown", "keydown", "scroll", "touchstart"]
      .forEach(function (event) {
        doc.addEventListener(event, function () {
          window.dispatchEvent(new Event("pointerdown"));
        }, { capture: true, passive: true });
      });
  }

  function scan(doc) {
    if (!doc) return;

    doc.querySelectorAll("iframe").forEach(function (frame) {
      try {
        const child = frame.contentDocument;
        if (child) {
          monitor(child);
          scan(child);
        }
      } catch {}
    });
  }

  if (window.top === window.self) {
    setInterval(function () {
      scan(document);
    }, 1000);
  }
})();
