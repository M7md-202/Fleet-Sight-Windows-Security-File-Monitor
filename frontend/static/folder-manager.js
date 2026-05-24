(function () {
  function el(id) {
    return document.getElementById(id);
  }

  function setStatus(msg, err) {
    var n = el("folder-manage-status");
    if (!n) return;
    n.textContent = msg || "";
    n.className = "fim-policy-status" + (err ? " is-error" : "");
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

  function currentDeviceId() {
    var sel = el("fim-device-select");
    return (sel && sel.value ? String(sel.value).trim() : "");
  }

  var rows = [];

  function drawList() {
    var list = el("folder-managed-list");
    var q = (el("folder-search-input").value || "").toLowerCase();
    if (!list) return;
    list.innerHTML = "";
    rows
      .filter(function (r) { return (r.display_name || "").toLowerCase().includes(q); })
      .forEach(function (r) {
        var row = document.createElement("div");
        row.className = "folder-row";
        row.innerHTML =
          '<div class="folder-row-title">' + r.display_name + '</div>' +
          '<div class="cell-muted"><code class="inline-code">' + r.folder_path + "</code></div>";
        var actions = document.createElement("div");
        actions.className = "folder-row-actions";
        var rename = document.createElement("button");
        rename.className = "btn btn-ghost";
        rename.textContent = "Rename";
        rename.onclick = async function () {
          var next = prompt("New folder name", r.display_name);
          if (!next) return;
          var did = currentDeviceId();
          await api("/api/v1/folders/" + encodeURIComponent(r.id), "PATCH", { display_name: next, device_id: did || undefined });
          r.display_name = next;
          drawList();
        };
        var del = document.createElement("button");
        del.className = "btn btn-ghost";
        del.textContent = "Delete";
        del.onclick = async function () {
          var did = currentDeviceId();
          var path = "/api/v1/folders/" + encodeURIComponent(r.id);
          if (did) path += "?device_id=" + encodeURIComponent(did);
          await api(path, "DELETE");
          rows = rows.filter(function (x) { return x.id !== r.id; });
          drawList();
        };
        actions.appendChild(rename);
        actions.appendChild(del);
        row.appendChild(actions);
        list.appendChild(row);
      });
  }

  async function refreshList() {
    var did = currentDeviceId();
    if (!did) {
      rows = [];
      drawList();
      setStatus("Select a PC first to manage monitored folders.", false);
      return;
    }
    var out = await api("/api/v1/folders" + (did ? ("?device_id=" + encodeURIComponent(did)) : ""));
    rows = out.items || [];
    drawList();
  }

  document.addEventListener("DOMContentLoaded", function () {
    var previewBtn = el("folder-preview-btn");
    var submitBtn = el("folder-submit-btn");
    var search = el("folder-search-input");
    var previewList = el("folder-preview-list");
    if (!previewBtn || !submitBtn || !previewList) return;

    previewBtn.addEventListener("click", async function () {
      try {
        var out = await api("/api/v1/folders/preview", "POST", {
          folder_path: el("folder-path-input").value,
          device_id: currentDeviceId() || undefined,
        });
        previewList.innerHTML = (out.items || []).map(function (n) { return "<li>" + n + "</li>"; }).join("");
        if (out.note) setStatus(out.note, false);
        else setStatus("Folder preview loaded.", false);
      } catch (err) {
        setStatus(err.message, true);
      }
    });

    submitBtn.addEventListener("click", async function () {
      try {
        await api("/api/v1/folders", "POST", {
          display_name: el("folder-display-name").value,
          folder_path: el("folder-path-input").value,
          device_id: currentDeviceId() || undefined,
        });
        setStatus("Folder submitted and added to monitoring list.", false);
        await refreshList();
      } catch (err) {
        setStatus(err.message, true);
      }
    });

    search.addEventListener("input", drawList);
    var devSel = el("fim-device-select");
    if (devSel) {
      devSel.addEventListener("change", function () {
        refreshList().catch(function () {});
      });
    }
    refreshList().catch(function () {});
  });
})();
