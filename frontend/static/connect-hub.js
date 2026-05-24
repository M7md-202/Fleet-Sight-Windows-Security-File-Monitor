(function () {
  var root = document.getElementById("connect-hub-root");
  if (!root) return;

  /* ---- Browser simulate ---- */
  if (root.dataset.allow === "true") {
    var btn = document.getElementById("btn-send-sim");
    var out = document.getElementById("sim-result");
    if (btn && out) {
      btn.addEventListener("click", function () {
        out.textContent = "Sending…";
        var apiKey = root.dataset.apiKey || "DEMO-KEY-CHANGE-ME";
        var hostnameEl = document.getElementById("sim-hostname");
        var hostname = (hostnameEl && hostnameEl.value.trim()) || "Browser test device";
        var id = "browser-" + Math.random().toString(36).slice(2, 10);

        var fwOff = document.getElementById("sim-cb-fw") && document.getElementById("sim-cb-fw").checked;
        var defOff = document.getElementById("sim-cb-def") && document.getElementById("sim-cb-def").checked;
        var blOff = document.getElementById("sim-cb-bl") && document.getElementById("sim-cb-bl").checked;
        var wuStale = document.getElementById("sim-cb-wu") && document.getElementById("sim-cb-wu").checked;
        var fimN = 0;
        var fimEl = document.getElementById("sim-fim-count");
        if (fimEl) fimN = Math.min(10, Math.max(0, parseInt(fimEl.value, 10) || 0));

        var docChanges = [];
        for (var i = 0; i < fimN; i++) {
          docChanges.push({
            path: "demo/test-file-" + (i + 1) + ".txt",
            event: "modified",
            sha256: null,
          });
        }

        var payload = {
          machine_id: id,
          hostname: hostname,
          username: "browser-ui",
          firewall: { enabled_all_profiles: fwOff ? false : true },
          defender: { realtime_enabled: defOff ? false : true },
          bitlocker: { system_drive_protected: blOff ? false : true },
          windows_update: { last_update_days_ago: wuStale ? 45 : 5 },
          document_changes: docChanges,
        };

        fetch("/ingest", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-api-key": apiKey,
          },
          body: JSON.stringify(payload),
        })
          .then(function (r) {
            return r.json().then(function (j) {
              return { ok: r.ok, status: r.status, body: j };
            });
          })
          .then(function (res) {
            out.textContent =
              (res.ok ? "OK " : "Error " + res.status + " ") + JSON.stringify(res.body, null, 2);
          })
          .catch(function (e) {
            out.textContent = "Request failed: " + e;
          });
      });
    }
  }

  /* ---- LAN snippets ---- */
  var ipInput = document.getElementById("lan-server-ip");
  var cmdPre = document.getElementById("lan-cmd-snippet");
  var psPre = document.getElementById("lan-ps-snippet");
  if (ipInput && cmdPre && psPre) {
    function updateSnippets() {
      var raw = ipInput.value.trim();
      var ip = raw || "YOUR_LAN_IP";
      var base = "http://" + ip + ":8000";
      cmdPre.textContent =
        "set MOJ_SERVER_URL=" +
        base +
        "\r\nset MOJ_API_KEY=DEMO-KEY-CHANGE-ME\r\nREM Then: activate venv, cd agent, python agent.py";
      psPre.textContent =
        '$env:MOJ_SERVER_URL = "' +
        base +
        '"\r\n$env:MOJ_API_KEY = "DEMO-KEY-CHANGE-ME"\r\n# cd project\\agent; ..\\.venv\\Scripts\\python.exe agent.py';
    }
    ipInput.addEventListener("input", updateSnippets);
    updateSnippets();
  }
})();
