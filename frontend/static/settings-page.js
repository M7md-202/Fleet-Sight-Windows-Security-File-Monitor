(function () {
  function el(id) {
    return document.getElementById(id);
  }

  function setStatus(msg, isErr) {
    var box = el("set-perm-status");
    if (!box) return;
    box.textContent = msg || "";
    box.className = "fim-policy-status" + (isErr ? " is-error" : "");
  }

  function applyFromStorage() {
    if (!window.MojSettings) return;
    var s = MojSettings.getAll();
    var dm = el("set-desktop-master");
    var df = el("set-desktop-file");
    var ds = el("set-desktop-sec");
    var ip = el("set-inpage-toasts");
    var ap = el("set-auto-permission");
    var poll = el("set-poll-interval");
    var hn = el("set-hide-noise-default");
    if (dm) dm.checked = !!s.desktopNotify;
    if (df) df.checked = !!s.desktopFileHigh;
    if (ds) ds.checked = !!s.desktopSecurityHigh;
    if (ip) ip.checked = !!s.inPageToasts;
    if (ap) ap.checked = !!s.autoRequestPermission;
    if (poll) poll.value = String(s.activityPollMs || 8000);
    if (hn) hn.checked = !!s.activityLogHideNoiseDefault;
    syncSubDisabled();
  }

  function syncSubDisabled() {
    var master = el("set-desktop-master");
    var df = el("set-desktop-file");
    var ds = el("set-desktop-sec");
    var off = master && !master.checked;
    if (df) df.disabled = off;
    if (ds) ds.disabled = off;
  }

  function wireCheckbox(id, key) {
    var node = el(id);
    if (!node || !window.MojSettings) return;
    node.addEventListener("change", function () {
      MojSettings.set(key, node.checked);
      syncSubDisabled();
    });
  }

  function wireSelect(id, key) {
    var node = el(id);
    if (!node || !window.MojSettings) return;
    node.addEventListener("change", function () {
      var n = parseInt(node.value, 10);
      MojSettings.set(key, n);
    });
  }

  function requestPermission() {
    if (!("Notification" in window)) {
      setStatus("This browser does not support notifications.", true);
      return;
    }
    if (!window.MojSettings) return;
    try {
      if (Notification.permission === "denied") {
        setStatus("Notifications are blocked in the browser. Change site settings for this origin, then try again.", true);
        return;
      }
      Notification.requestPermission().then(function (p) {
        if (p === "granted") {
          MojSettings.optInDesktopAfterGrant();
          if (el("set-desktop-master")) el("set-desktop-master").checked = true;
          MojSettings.set("desktopNotify", true);
          setStatus("Permission granted. Desktop alerts are allowed when the master toggle is on.");
          try {
            new Notification("FleetSight", { body: "Desktop notifications are enabled." });
          } catch (e) {}
        } else {
          setStatus("Permission was not granted.", true);
        }
      });
    } catch (e) {
      setStatus(String(e.message || e), true);
    }
  }

  function testNotify() {
    if (!window.MojSettings) return;
    if (!MojSettings.get("desktopNotify")) {
      setStatus("Turn on the desktop notifications master toggle first.", true);
      return;
    }
    if (!("Notification" in window) || Notification.permission !== "granted") {
      setStatus("Browser notification permission is not granted.", true);
      return;
    }
    try {
      new Notification("FleetSight — test", { body: "If you see this, desktop notifications work." });
      setStatus("Test notification sent.");
    } catch (e) {
      setStatus(String(e.message || e), true);
    }
  }

  function setDeleteStatus(msg, isErr) {
    var box = el("account-delete-status");
    if (!box) return;
    box.textContent = msg || "";
    box.className = "fim-policy-status" + (isErr ? " is-error" : "");
  }

  async function requestDeleteCode() {
    try {
      var r = await fetch("/auth/delete/request", { method: "POST", headers: { "Content-Type": "application/json" } });
      var data = await r.json().catch(function () { return {}; });
      if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
      setDeleteStatus("MFA code sent via " + (data.channel || "email") + ".", false);
    } catch (e) {
      setDeleteStatus(String(e.message || e), true);
    }
  }

  async function confirmDeleteAccount() {
    var code = (el("account-delete-code") && el("account-delete-code").value) || "";
    try {
      var r = await fetch("/auth/delete/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: code }),
      });
      var data = await r.json().catch(function () { return {}; });
      if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
      window.location.href = "/auth";
    } catch (e) {
      setDeleteStatus(String(e.message || e), true);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    applyFromStorage();
    wireCheckbox("set-desktop-master", "desktopNotify");
    wireCheckbox("set-desktop-file", "desktopFileHigh");
    wireCheckbox("set-desktop-sec", "desktopSecurityHigh");
    wireCheckbox("set-inpage-toasts", "inPageToasts");
    wireCheckbox("set-auto-permission", "autoRequestPermission");
    wireCheckbox("set-hide-noise-default", "activityLogHideNoiseDefault");
    wireSelect("set-poll-interval", "activityPollMs");

    var b1 = el("set-btn-request-perm");
    if (b1) b1.addEventListener("click", requestPermission);
    var b2 = el("set-btn-test-notify");
    if (b2) b2.addEventListener("click", testNotify);
    var b3 = el("account-delete-request-btn");
    if (b3) b3.addEventListener("click", requestDeleteCode);
    var b4 = el("account-delete-confirm-btn");
    if (b4) b4.addEventListener("click", confirmDeleteAccount);
  });
})();
