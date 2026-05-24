/**
 * Poll critical FIM events and show in-page toasts (no extra deps).
 */
(function () {
  var STORAGE_KEY = "moj_seen_fim_alert_ids";
  var POLL_MS = 12000;
  var MAX_SEEN = 300;

  function loadSeen() {
    try {
      var raw = sessionStorage.getItem(STORAGE_KEY);
      var arr = raw ? JSON.parse(raw) : [];
      return new Set(Array.isArray(arr) ? arr : []);
    } catch (e) {
      return new Set();
    }
  }

  function saveSeen(set) {
    var arr = Array.from(set);
    if (arr.length > MAX_SEEN) arr = arr.slice(-MAX_SEEN);
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(arr));
  }

  function ensureContainer() {
    var c = document.getElementById("moj-toast-stack");
    if (c) return c;
    c = document.createElement("div");
    c.id = "moj-toast-stack";
    c.setAttribute("aria-live", "polite");
    c.setAttribute("aria-relevant", "additions");
    document.body.appendChild(c);
    return c;
  }

  function toast(item) {
    var stack = ensureContainer();
    var t = document.createElement("div");
    t.className = "moj-toast moj-toast-fim";
    t.innerHTML =
      "<strong>File integrity alert</strong>" +
      "<div class=\"moj-toast-body\">" +
      escapeHtml(item.hostname || "") +
      " — " +
      escapeHtml(String(item.event || "")) +
      " <code>" +
      escapeHtml(String(item.path || "")) +
      "</code></div>" +
      "<button type=\"button\" class=\"moj-toast-close\" aria-label=\"Dismiss\">&times;</button>";
    var close = t.querySelector(".moj-toast-close");
    close.addEventListener("click", function () {
      t.remove();
    });
    stack.appendChild(t);
    setTimeout(function () {
      t.classList.add("moj-toast-out");
      setTimeout(function () {
        t.remove();
      }, 400);
    }, 14000);
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function mojReady(fn) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn);
    } else {
      fn();
    }
  }

  function backendOrigin() {
    var m = document.querySelector('meta[name="moj-backend-origin"]');
    var raw = (m && m.content && m.content.trim()) || "";
    if (raw) return raw.replace(/\/+$/, "");
    try {
      return window.location.origin;
    } catch (e) {
      return "";
    }
  }

  function apiUrl(path) {
    var base = backendOrigin();
    if (!base) {
      try {
        return new URL(path, window.location.origin).href;
      } catch (e) {
        return path;
      }
    }
    try {
      return new URL(path.replace(/^\//, ""), base + "/").href;
    } catch (e) {
      return path;
    }
  }

  async function poll() {
    try {
      var r = await fetch(apiUrl("/api/v1/alerts/recent"), { cache: "no-store", mode: "cors" });
      if (!r.ok) return;
      var data = await r.json();
      var items = data.items || [];
      var seen = loadSeen();
      items.forEach(function (item) {
        var id = item.id;
        if (!id || seen.has(id)) return;
        seen.add(id);
        var desktopOk =
          item.severity === "high" &&
          typeof Notification !== "undefined" &&
          Notification.permission === "granted" &&
          (!window.MojSettings || MojSettings.shouldDesktopNotifyFile());
        if (desktopOk) {
          try {
            new Notification("MOJ Monitor — file integrity", {
              body: (item.hostname || "") + ": " + (item.event || "") + " — " + (item.path || ""),
            });
          } catch (e) {}
        }
        if (!window.MojSettings || MojSettings.shouldInPageToasts()) {
          toast(item);
        }
      });
      saveSeen(seen);
    } catch (e) {
      /* ignore network errors */
    }
  }

  function autoEnableDesktopNotifications() {
    try {
      if (!("Notification" in window)) return;
      if (window.MojSettings) {
        if (!MojSettings.get("desktopNotify")) {
          return;
        }
        if (!MojSettings.shouldAutoRequestPermission()) {
          if (Notification.permission === "granted") MojSettings.optInDesktopAfterGrant();
          return;
        }
      }
      if (Notification.permission === "granted") {
        if (window.MojSettings) MojSettings.optInDesktopAfterGrant();
        else localStorage.setItem("moj_desktop_fim", "1");
        return;
      }
      if (Notification.permission === "default") {
        Notification.requestPermission().then(function (p) {
          if (p === "granted") {
            if (window.MojSettings) MojSettings.optInDesktopAfterGrant();
            else localStorage.setItem("moj_desktop_fim", "1");
          }
        });
      }
    } catch (e) {}
  }

  mojReady(function () {
    autoEnableDesktopNotifications();
    poll();
    setInterval(poll, POLL_MS);
  });
})();
