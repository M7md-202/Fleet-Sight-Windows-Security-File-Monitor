(function () {
  function el(id) {
    return document.getElementById(id);
  }

  function selectedMachineId() {
    var sel = el("fim-device-select");
    return (sel && sel.value ? String(sel.value).trim() : "");
  }

  function setStatus(msg, isErr) {
    var box = el("fim-device-folder-status");
    if (!box) return;
    box.textContent = msg || "";
    box.className = "fim-policy-status" + (isErr ? " is-error" : "");
  }

  function escapeHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function api(path, method, payload) {
    var r = await fetch(path, {
      method: method || "GET",
      headers: { "Content-Type": "application/json" },
      body: payload ? JSON.stringify(payload) : undefined,
    });
    var data = await r.json().catch(function () { return {}; });
    if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
    return data;
  }

  function renderList(machineId, folders) {
    var host = el("fim-device-watchlist");
    if (!host) return;
    if (!machineId) {
      host.innerHTML = '<p class="tool-panel-desc muted-sm">Choose a device to view and edit watched folders.</p>';
      return;
    }
    if (!folders || !folders.length) {
      host.innerHTML = '<p class="tool-panel-desc muted-sm">No watched folders configured for this PC yet.</p>';
      return;
    }
    host.innerHTML =
      '<ul class="compact">' +
      folders
        .map(function (p) {
          return (
            '<li style="display:flex;align-items:center;justify-content:space-between;gap:.6rem;">' +
            '<code class="fim-path">' + escapeHtml(p) + "</code>" +
            '<button type="button" class="btn btn-ghost fim-device-folder-remove" data-folder-path="' + escapeHtml(p) + '">Remove</button>' +
            "</li>"
          );
        })
        .join("") +
      "</ul>";
  }

  async function refreshFolders() {
    var mid = selectedMachineId();
    if (!mid) {
      renderList("", []);
      return;
    }
    try {
      var data = await api("/api/v1/devices/" + encodeURIComponent(mid) + "/folders", "GET");
      renderList(mid, data.watched_folders || []);
    } catch (err) {
      renderList(mid, []);
      setStatus(err.message || String(err), true);
    }
  }

  async function addFolder() {
    var mid = selectedMachineId();
    var input = el("fim-device-folder-path");
    var path = input && input.value ? String(input.value).trim() : "";
    if (!mid) {
      setStatus("Select a PC first.", true);
      return;
    }
    if (!path) {
      setStatus("Enter a folder path.", true);
      return;
    }
    try {
      await api("/api/v1/devices/" + encodeURIComponent(mid) + "/folders", "POST", { folder_path: path });
      if (input) input.value = "";
      setStatus("Folder added for selected PC.", false);
      await refreshFolders();
    } catch (err) {
      setStatus(err.message || String(err), true);
    }
  }

  async function removeFolder(path) {
    var mid = selectedMachineId();
    if (!mid || !path) return;
    try {
      await api("/api/v1/devices/" + encodeURIComponent(mid) + "/folders", "DELETE", { folder_path: path });
      setStatus("Folder removed.", false);
      await refreshFolders();
    } catch (err) {
      setStatus(err.message || String(err), true);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var addBtn = el("fim-device-folder-add");
    var select = el("fim-device-select");
    var host = el("fim-device-watchlist");
    if (addBtn) addBtn.addEventListener("click", addFolder);
    if (select) select.addEventListener("change", function () {
      setStatus("", false);
      refreshFolders();
    });
    if (host) {
      host.addEventListener("click", function (ev) {
        var btn = ev.target && ev.target.closest ? ev.target.closest(".fim-device-folder-remove") : null;
        if (!btn) return;
        removeFolder(btn.getAttribute("data-folder-path") || "");
      });
    }
    refreshFolders();
  });
})();
