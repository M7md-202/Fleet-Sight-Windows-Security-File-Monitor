(function () {
  function fmtUtc(isoValue) {
    if (!isoValue) return "—";
    var raw = String(isoValue);
    if (!/[zZ]$|[+\-]\d{2}:\d{2}$/.test(raw)) raw += "Z";
    var d = new Date(raw);
    if (isNaN(d.getTime())) return String(isoValue).replace("T", " ").replace("Z", "");
    try {
      return new Intl.DateTimeFormat(undefined, {
        year: "numeric",
        month: "short",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
        timeZoneName: "short",
      }).format(d);
    } catch (e) {
      return d.toLocaleString();
    }
  }

  function rowHtml(item) {
    var online = String(item.status || "").toLowerCase() === "online";
    var cls = online ? "low" : "med";
    return (
      "<tr>" +
      '<td><span class="risk-pill ' +
      cls +
      '">' +
      (item.status || "offline") +
      "</span></td>" +
      '<td><strong class="device-name">' +
      (item.display_name || item.hostname || "") +
      "</strong><div class=\"cell-muted\">" +
      (item.device_id || "") +
      '</div><div style="margin-top:.45rem;"><button type="button" class="btn btn-ghost btn-device-rename" data-device-id="' +
      (item.device_id || "") +
      '">Rename</button> <button type="button" class="btn btn-ghost btn-device-remove" data-device-id="' +
      (item.device_id || "") +
      '">Disconnect</button></div></td>' +
      "<td>" +
      (item.username || "—") +
      "</td>" +
      "<td>" +
      (item.platform || "windows") +
      "</td>" +
      '<td><time class="moj-ts" data-utc="' + (item.last_seen_at || "") + '">' + fmtUtc(item.last_seen_at) + "</time></td>" +
      "<td>" +
      (item.last_ip || "—") +
      "</td>" +
      "</tr>"
    );
  }

  async function removeDevice(deviceId, rowEl) {
    if (!deviceId) return;
    if (!window.confirm("Disconnect this device from MOJ Monitor?")) return;
    try {
      var res = await fetch("/api/v1/devices/" + encodeURIComponent(deviceId), {
        method: "DELETE",
      });
      if (!res.ok) throw new Error("HTTP " + res.status);
      if (rowEl && rowEl.parentNode) {
        rowEl.parentNode.removeChild(rowEl);
      }
      var body = document.getElementById("device-status-body");
      var empty = document.getElementById("device-status-empty");
      if (body && !body.querySelector("tr") && empty) {
        empty.style.display = "";
      }
    } catch (e) {
      window.alert("Could not disconnect device. Please retry.");
    }
  }

  async function renameDevice(deviceId, rowEl) {
    if (!deviceId) return;
    var nameEl = rowEl && rowEl.querySelector ? rowEl.querySelector(".device-name") : null;
    var current = nameEl ? String(nameEl.textContent || "").trim() : "";
    var next = window.prompt("Enter a display name for this device:", current);
    if (next == null) return;
    next = String(next).trim();
    if (!next) {
      window.alert("Display name cannot be empty.");
      return;
    }
    try {
      var res = await fetch("/api/v1/devices/" + encodeURIComponent(deviceId), {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ display_name: next }),
      });
      if (!res.ok) throw new Error("HTTP " + res.status);
      if (nameEl) nameEl.textContent = next;
    } catch (e) {
      window.alert("Could not rename device. Please retry.");
    }
  }

  async function refreshDevices() {
    var body = document.getElementById("device-status-body");
    var empty = document.getElementById("device-status-empty");
    if (!body && !empty) return;
    try {
      var res = await fetch("/api/v1/devices/status", { cache: "no-store" });
      if (!res.ok) return;
      var data = await res.json();
      var items = data.items || [];
      if (!items.length) {
        if (body) body.innerHTML = "";
        if (empty) empty.style.display = "";
        return;
      }
      if (empty) empty.style.display = "none";
      if (body) {
        body.innerHTML = items.map(rowHtml).join("");
      }
    } catch (e) {
      // ignore transient errors
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    document.addEventListener("click", function (ev) {
      var btn = ev.target && ev.target.closest ? ev.target.closest(".btn-device-remove") : null;
      if (btn) {
        var tr = btn.closest("tr");
        removeDevice(btn.getAttribute("data-device-id") || "", tr);
        return;
      }
      var renameBtn = ev.target && ev.target.closest ? ev.target.closest(".btn-device-rename") : null;
      if (!renameBtn) return;
      var renameRow = renameBtn.closest("tr");
      renameDevice(renameBtn.getAttribute("data-device-id") || "", renameRow);
    });
    refreshDevices();
    setInterval(refreshDevices, 10000);
  });
})();
