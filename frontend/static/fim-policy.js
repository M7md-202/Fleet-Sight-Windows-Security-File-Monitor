/**
 * FIM policy: values come from embedded JSON (server-rendered) so the form works even when fetch fails
 * (IDE preview, wrong origin, server stopped). Optional API refresh uses moj-backend-origin + CORS.
 */
(function () {
  var SETTINGS_PATH = "/api/v1/fim/settings";
  var watchPathsCache = [];

  function el(id) {
    return document.getElementById(id);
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
    if (!base) return path;
    try {
      return new URL(path.replace(/^\//, ""), base + "/").href;
    } catch (e) {
      return path;
    }
  }

  function mojReady(fn) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn);
    } else {
      fn();
    }
  }

  function pathsToText(arr) {
    return (arr || []).join("\n");
  }

  function textToList(text) {
    return text
      .split(/\r?\n/)
      .map(function (s) {
        return s.trim();
      })
      .filter(Boolean);
  }

  function setStatus(msg, kind) {
    var box = el("fim-policy-status");
    if (!box) return;
    box.textContent = msg || "";
    box.className =
      "fim-policy-status" +
      (kind === "error" ? " is-error" : kind === "warn" ? " is-warn" : "");
  }

  function sleep(ms) {
    return new Promise(function (resolve) {
      setTimeout(resolve, ms);
    });
  }

  async function fetchWithRetry(url, options, attempts) {
    attempts = attempts || 3;
    var lastErr;
    for (var i = 0; i < attempts; i++) {
      try {
        var r = await fetch(url, options);
        return r;
      } catch (err) {
        lastErr = err;
        if (i < attempts - 1) await sleep(400 * (i + 1));
      }
    }
    throw lastErr;
  }

  function applyEmbeddedFromPage() {
    var node = el("moj-fim-policy-embedded");
    if (!node || !node.textContent) return false;
    try {
      var data = JSON.parse(node.textContent);
      var ignTa = el("fim-policy-ignore");
      if (!ignTa) return false;
      watchPathsCache = Array.isArray(data.watch_paths) ? data.watch_paths.slice() : [];
      ignTa.value = pathsToText(data.ignore_extensions);
      var hint = el("fim-policy-key-hint");
      if (hint) {
        hint.style.display = data.write_key_required ? "block" : "none";
      }
      var msg = data.updated_at
        ? "Policy loaded from server (" + data.updated_at + ")."
        : "Policy loaded from server.";
      setStatus(msg + " Checking API for updates…", "ok");
      return true;
    } catch (e) {
      return false;
    }
  }

  async function refreshFromApi(hadEmbedded) {
    var ignTa = el("fim-policy-ignore");
    if (!ignTa) return;
    if (!hadEmbedded) setStatus("Loading policy…", "ok");
    try {
      var r = await fetchWithRetry(apiUrl(SETTINGS_PATH), { cache: "no-store", mode: "cors" });
      if (!r.ok) throw new Error("HTTP " + r.status);
      var data = await r.json();
      watchPathsCache = Array.isArray(data.watch_paths) ? data.watch_paths.slice() : [];
      ignTa.value = pathsToText(data.ignore_extensions);
      var hint = el("fim-policy-key-hint");
      if (hint) {
        hint.style.display = data.write_key_required ? "block" : "none";
      }
      setStatus(
        data.updated_at ? "Synced with server. Last updated: " + data.updated_at : "Synced with server.",
        "ok"
      );
    } catch (e) {
      var msg = (e && e.message) || String(e);
      var isNet =
        msg === "Failed to fetch" || (e && e.name === "TypeError") || /network/i.test(msg);
      if (hadEmbedded) {
        setStatus(
          "Using policy from this page load. Live API is unreachable from this browser (try " +
            backendOrigin() +
            " in Chrome/Edge). Saving may fail until the API is reachable.",
          "warn"
        );
      } else {
        var extra =
          " Open MOJ in a normal browser at " +
          backendOrigin() +
          "/ and ensure uvicorn is running (cd backend).";
        if (isNet) msg = "Network error (could not reach the server)." + extra;
        setStatus("Could not load policy: " + msg, "error");
      }
    }
  }

  async function savePolicy() {
    var ignTa = el("fim-policy-ignore");
    var keyIn = el("fim-policy-write-key");
    if (!ignTa) return;
    setStatus("Saving…", "ok");
    var headers = { "Content-Type": "application/json" };
    var key = keyIn && keyIn.value.trim();
    if (key) headers["X-FIM-Policy-Key"] = key;
    try {
      var r = await fetchWithRetry(apiUrl(SETTINGS_PATH), {
        method: "PUT",
        headers: headers,
        mode: "cors",
        body: JSON.stringify({
          watch_paths: watchPathsCache,
          ignore_extensions: textToList(ignTa.value),
        }),
      });
      var data = await r.json().catch(function () {
        return {};
      });
      if (!r.ok) {
        var det = data.detail;
        if (Array.isArray(det))
          det = det
            .map(function (x) {
              return x.msg || JSON.stringify(x);
            })
            .join("; ");
        throw new Error(det || "HTTP " + r.status);
      }
      setStatus("Saved. Agents pick this up on their next check-in.", "ok");
    } catch (e) {
      var msg = (e && e.message) || String(e);
      if (msg === "Failed to fetch" || (e && e.name === "TypeError")) {
        msg =
          "Network / CORS error. Save from a browser tab pointed at " + backendOrigin() + "/ (server must be running).";
      }
      setStatus("Save failed: " + msg, "error");
    }
  }

  mojReady(function () {
    var btn = el("fim-policy-save");
    if (btn) btn.addEventListener("click", savePolicy);
    var had = applyEmbeddedFromPage();
    refreshFromApi(had);
  });
})();
