/**
 * File + security timelines, polling, desktop notifications (auto-request permission).
 */
(function () {
  var LS_NOTIFY = "moj_desktop_fim";

  function pollIntervalMs() {
    if (window.MojSettings && typeof MojSettings.getActivityPollMs === "function") {
      return MojSettings.getActivityPollMs();
    }
    return 8000;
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

  function el(id) {
    return document.getElementById(id);
  }

  function setNotifyStatus(msg, isErr) {
    var box = el("clog-notify-status");
    if (!box) return;
    box.textContent = msg || "";
    box.className = "fim-policy-status" + (isErr ? " is-error" : "");
  }

  function autoEnableDesktopNotifications() {
    if (!("Notification" in window)) {
      setNotifyStatus("This browser does not support notifications.", true);
      return;
    }
    if (window.MojSettings) {
      if (!MojSettings.get("desktopNotify")) {
        setNotifyStatus("Desktop notifications are off. Turn them on under Settings or enable the master toggle there after granting permission.");
        return;
      }
      if (!MojSettings.shouldAutoRequestPermission()) {
        if (Notification.permission === "granted") {
          MojSettings.optInDesktopAfterGrant();
          setNotifyStatus("Desktop notifications are on for high-risk events (browser already allowed).");
        } else {
          setNotifyStatus("Automatic permission requests are disabled in Settings. Use the button below or open Settings.");
        }
        return;
      }
    }
    try {
      if (Notification.permission === "granted") {
        if (window.MojSettings) MojSettings.optInDesktopAfterGrant();
        else localStorage.setItem(LS_NOTIFY, "1");
        setNotifyStatus("Desktop notifications are on for high-risk events.");
        return;
      }
      if (Notification.permission === "denied") {
        setNotifyStatus("Notifications are blocked. In browser site settings, set Notifications to Allow for this page.", true);
        return;
      }
      Notification.requestPermission().then(function (p) {
        if (p === "granted") {
          if (window.MojSettings) MojSettings.optInDesktopAfterGrant();
          else localStorage.setItem(LS_NOTIFY, "1");
          setNotifyStatus("Desktop notifications enabled automatically.");
          try {
            new Notification("MOJ Monitor", { body: "You will get alerts for high-risk file and security events." });
          } catch (e) {}
        } else {
          setNotifyStatus("Click “Request notification permission again” if you want Windows toasts.");
        }
      });
    } catch (e) {
      setNotifyStatus("Could not request notifications: " + (e.message || String(e)), true);
    }
  }

  function desktopNotify(title, body, uniqueId) {
    try {
      if (!("Notification" in window) || Notification.permission !== "granted") return;
      if (window.MojSettings) {
        if (!MojSettings.shouldDesktopNotifyBase()) return;
      } else if (typeof localStorage === "undefined" || localStorage.getItem(LS_NOTIFY) !== "1") return;
      var tag = "moj-" + (uniqueId != null ? String(uniqueId) : String(body).slice(0, 32));
      new Notification(title, { body: body, tag: tag });
    } catch (e) {}
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtTimestamp(raw) {
    var v = String(raw || "").trim();
    if (!v) return "—";
    if (!/[zZ]$|[+\-]\d{2}:\d{2}$/.test(v)) v += "Z";
    var d = new Date(v);
    if (isNaN(d.getTime())) return String(raw).replace("T", " ").replace("Z", "");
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

  function riskLabel(sev, noise, evt) {
    if (noise) return "Filtered noise";
    if (evt === "indexed") return "Baseline snapshot";
    if (sev === "high") return "High risk";
    if (sev === "medium") return "Elevated";
    return "Informational";
  }

  function detailHtml(ev) {
    if (ev.change_summary) {
      return '<p class="timeline-detail muted-sm">' + escapeHtml(ev.change_summary) + "</p>";
    }
    var e = String(ev.event || "").toLowerCase();
    if (e === "modified" && ev.sha256)
      return '<p class="timeline-detail muted-sm">File contents likely changed (new SHA-256 recorded).</p>';
    if (e === "modified")
      return '<p class="timeline-detail muted-sm">Modified event (hash not stored—file may be large or locked).</p>';
    if (e === "indexed")
      return '<p class="timeline-detail muted-sm">Recorded during folder inventory (baseline snapshot).</p>';
    if (e === "created")
      return '<p class="timeline-detail muted-sm">New file appeared under a watched folder.</p>';
    if (e === "deleted")
      return '<p class="timeline-detail muted-sm">File removed from a watched folder.</p>';
    if (e === "moved")
      return '<p class="timeline-detail muted-sm">File renamed or moved.</p>';
    return "";
  }

  function buildItemLi(ev) {
    var noise = !!ev.noise;
    var sev = ev.severity || "info";
    var evt = ev.event || "";
    var t = ev.received_at || "";
    var li = document.createElement("li");
    li.className = "timeline-item sev-" + sev + (noise ? " is-noise" : "");
    li.setAttribute("data-event-id", String(ev.id));
    li.setAttribute("data-machine-id", String(ev.machine_id || ""));
    li.setAttribute("data-category", String(ev.category || "integrity"));
    li.setAttribute("data-severity", sev);
    li.setAttribute("data-noise", noise ? "1" : "0");
    var risk = riskLabel(sev, noise, String(evt).toLowerCase());
    var path = escapeHtml(ev.path || "");
    var host = escapeHtml(ev.hostname || "");
    var user = escapeHtml(ev.username || "");
    var ip = escapeHtml(String(ev.client_ip || "—"));
    var mid = escapeHtml(ev.machine_id || "");
    var evs = escapeHtml(evt);
    var hash = ev.sha256
      ? '<div class="cell-muted hash-snip">sha256 ' + escapeHtml(ev.sha256.slice(0, 24)) + "…</div>"
      : "";
    li.innerHTML =
      '<div class="timeline-track"><span class="timeline-dot" aria-hidden="true"></span></div>' +
      '<div class="timeline-body">' +
      '<div class="timeline-meta">' +
      '<time class="timeline-time" datetime="' +
      escapeHtml(t) +
      '">' +
      escapeHtml(fmtTimestamp(t)) +
      "</time>" +
      '<span class="timeline-risk risk-' +
      sev +
      (noise ? " noise" : "") +
      '">' +
      escapeHtml(risk) +
      "</span></div>" +
      '<div class="timeline-who"><strong>' +
      host +
      "</strong>" +
      (user ? '<span class="cell-muted"> · ' + user + "</span>" : "") +
      ' <span class="timeline-ip">' +
      ip +
      "</span> " +
      '<span class="cell-muted mono-snip">' +
      mid +
      "</span></div>" +
      '<div class="timeline-change"><span class="fim-ev">' +
      evs +
      '</span> <code class="fim-path">' +
      path +
      "</code>" +
      detailHtml(ev) +
      hash +
      "</div></div>";
    return li;
  }

  function ensureCategoryList(category, title) {
    var ul = el("timeline-" + category + "-list");
    if (ul) return ul;
    var root = el("change-log-root");
    if (!root) return null;
    var hint = root.querySelector(".empty-hint");
    if (hint) hint.remove();
    var sec = document.createElement("section");
    sec.className = "timeline-section";
    sec.innerHTML = '<h2 class="tool-panel-title">' + escapeHtml(title) + "</h2>";
    ul = document.createElement("ul");
    ul.className = "timeline";
    ul.id = "timeline-" + category + "-list";
    sec.appendChild(ul);
    root.appendChild(sec);
    return ul;
  }

  var selectedMachineId = "";

  function normalizeDeviceId(v) {
    return String(v || "").trim().toLowerCase();
  }

  function applyNoiseFilter() {
    var cb = el("clog-hide-noise");
    var hide = cb && cb.checked;
    var selectedNorm = normalizeDeviceId(selectedMachineId);
    document.querySelectorAll("#change-log-root .timeline-item").forEach(function (li) {
      var rowNorm = normalizeDeviceId(li.getAttribute("data-machine-id"));
      var hideForDevice = selectedNorm && rowNorm !== selectedNorm;
      if (hideForDevice || (hide && li.getAttribute("data-noise") === "1")) li.style.display = "none";
      else li.style.display = "";
    });
    document.querySelectorAll("#security-log-root .timeline-item").forEach(function (li) {
      var rowNorm = normalizeDeviceId(li.getAttribute("data-machine-id"));
      var hideForDevice = selectedNorm && rowNorm !== selectedNorm;
      li.style.display = hideForDevice ? "none" : "";
    });
  }

  function severityRank(sev) {
    var s = String(sev || "info").toLowerCase();
    if (s === "high") return 0;
    if (s === "medium") return 1;
    if (s === "low") return 2;
    return 3;
  }

  function sortTimelineList(ul, mode, isSecurity) {
    if (!ul) return;
    var items = Array.from(ul.querySelectorAll(".timeline-item"));
    items.sort(function (a, b) {
      if (mode === "severity") {
        return severityRank(a.getAttribute("data-severity")) - severityRank(b.getAttribute("data-severity"));
      }
      if (mode === "action") {
        var ta = isSecurity
          ? (a.querySelector(".sec-issues li") && a.querySelector(".sec-issues li").textContent) || ""
          : (a.querySelector(".fim-ev") && a.querySelector(".fim-ev").textContent) || "";
        var tb = isSecurity
          ? (b.querySelector(".sec-issues li") && b.querySelector(".sec-issues li").textContent) || ""
          : (b.querySelector(".fim-ev") && b.querySelector(".fim-ev").textContent) || "";
        return ta.localeCompare(tb);
      }
      var da = a.querySelector(".timeline-time") ? a.querySelector(".timeline-time").getAttribute("datetime") || "" : "";
      var db = b.querySelector(".timeline-time") ? b.querySelector(".timeline-time").getAttribute("datetime") || "" : "";
      return db.localeCompare(da);
    });
    var frag = document.createDocumentFragment();
    items.forEach(function (it) { frag.appendChild(it); });
    ul.appendChild(frag);
  }

  function applySorting() {
    var mode = (el("alog-sort-by") && el("alog-sort-by").value) || "timeline";
    sortTimelineList(el("timeline-integrity-list"), mode, false);
    sortTimelineList(el("timeline-confidentiality-list"), mode, false);
    sortTimelineList(el("timeline-deleted-list"), mode, false);
    sortTimelineList(el("security-timeline-list"), mode, true);
  }

  var maxId = 0;
  var maxReportId = 0;

  function clearFileLists() {
    ["timeline-integrity-list", "timeline-confidentiality-list", "timeline-deleted-list"].forEach(function (id) {
      var ul = el(id);
      if (ul) ul.innerHTML = "";
    });
  }

  function clearSecurityList() {
    var ul = el("security-timeline-list");
    if (ul) ul.innerHTML = "";
  }

  function setSelectedDevice(v) {
    selectedMachineId = String(v || "").trim();
    var a = el("clog-device-select");
    var b = el("clog-device-select-sec");
    if (a && a.value !== selectedMachineId) a.value = selectedMachineId;
    if (b && b.value !== selectedMachineId) b.value = selectedMachineId;
    maxId = 0;
    maxReportId = 0;
    var root = el("change-log-root");
    var sroot = el("security-log-root");
    if (root) root.setAttribute("data-max-id", "0");
    if (sroot) sroot.setAttribute("data-max-report-id", "0");
    clearFileLists();
    clearSecurityList();
    applyNoiseFilter();
    pollFiles();
    pollSecurity();
  }

  function mergeNewEvents(events) {
    if (!events || !events.length) return;
    var lists = {
      integrity: ensureCategoryList("integrity", "Category 1: Modified / Integrity"),
      confidentiality: ensureCategoryList("confidentiality", "Category 2: Confidentiality / Access"),
      deleted: ensureCategoryList("deleted", "Category 3: Deleted"),
    };
    if (!lists.integrity || !lists.confidentiality || !lists.deleted) return;
    var frags = {
      integrity: document.createDocumentFragment(),
      confidentiality: document.createDocumentFragment(),
      deleted: document.createDocumentFragment(),
    };
    var batch = events.slice().reverse();
    batch.forEach(function (ev) {
      var category = ev.category || "integrity";
      if (!frags[category]) category = "integrity";
      if (document.querySelector('#change-log-root .timeline-item[data-event-id="' + ev.id + '"]')) return;
      if (ev.severity === "high" && !ev.noise) {
        if (!window.MojSettings || MojSettings.shouldDesktopNotifyFile()) {
          desktopNotify(
            "MOJ Monitor — high-risk file change",
            (ev.hostname || "") + ": " + (ev.event || "") + " — " + (ev.path || ""),
            "fim-" + ev.id
          );
        }
      }
      frags[category].appendChild(buildItemLi(ev));
    });
    Object.keys(lists).forEach(function (k) {
      lists[k].insertBefore(frags[k], lists[k].firstChild);
    });
  }

  async function pollFiles() {
    var root = el("change-log-root");
    if (!root) return;
    maxId = parseInt(root.getAttribute("data-max-id"), 10) || maxId || 0;
    try {
      var q = "/api/v1/fim/timeline?after_id=" + maxId + "&limit=120";
      if (selectedMachineId) q += "&device_id=" + encodeURIComponent(selectedMachineId);
      var r = await fetch(apiUrl(q), {
        cache: "no-store",
        mode: "cors",
      });
      if (!r.ok) return;
      var data = await r.json();
      var evs = data.events || [];
      if (typeof data.max_id === "number" && data.max_id > maxId) {
        maxId = data.max_id;
        root.setAttribute("data-max-id", String(maxId));
      }
      mergeNewEvents(evs);
      applyNoiseFilter();
      applySorting();
    } catch (e) {}
  }

  function buildSecurityLi(row) {
    var li = document.createElement("li");
    li.className = "timeline-item sev-" + (row.severity || "info");
    li.setAttribute("data-sec-id", String(row.id));
    li.setAttribute("data-machine-id", String(row.machine_id || ""));
    li.setAttribute("data-severity", row.severity || "info");
    var t = row.received_at || "";
    var issues = row.issues || [];
    var ulIssues = issues
      .map(function (it) {
        var lv = escapeHtml(it.level || "info");
        return '<li class="sec-issue-lvl-' + lv + '">' + escapeHtml(it.text || "") + "</li>";
      })
      .join("");
    li.innerHTML =
      '<div class="timeline-track"><span class="timeline-dot"></span></div>' +
      '<div class="timeline-body">' +
      '<div class="timeline-meta">' +
      '<time class="timeline-time" datetime="' + escapeHtml(t) + '">' +
      escapeHtml(fmtTimestamp(t)) +
      "</time>" +
      '<span class="timeline-risk risk-' +
      escapeHtml(row.severity || "info") +
      '">Risk ' +
      escapeHtml(String(row.risk_score)) +
      "/100</span></div>" +
      '<div class="timeline-who"><strong>' +
      escapeHtml(row.hostname || "") +
      '</strong><span class="cell-muted"> · ' +
      escapeHtml(row.username || "") +
      '</span> <span class="cell-muted mono-snip">' +
      escapeHtml(row.machine_id || "") +
      "</span></div>" +
      '<ul class="sec-issues compact">' +
      ulIssues +
      "</ul></div>";
    return li;
  }

  function ensureSecurityList() {
    var ul = el("security-timeline-list");
    if (ul) return ul;
    var root = el("security-log-root");
    if (!root) return null;
    var hint = root.querySelector(".empty-hint");
    if (hint) hint.remove();
    var sec = document.createElement("section");
    sec.className = "timeline-section";
    sec.innerHTML = "<h2 class=\"tool-panel-title\">Vulnerable or risky check-ins</h2>";
    ul = document.createElement("ul");
    ul.className = "timeline timeline-security";
    ul.id = "security-timeline-list";
    sec.appendChild(ul);
    root.appendChild(sec);
    return ul;
  }

  function mergeSecurityEvents(rows) {
    if (!rows || !rows.length) return;
    var ul = ensureSecurityList();
    if (!ul) return;
    var frag = document.createDocumentFragment();
    var batch = rows.slice().reverse();
    batch.forEach(function (row) {
      if (document.querySelector('#security-timeline-list [data-sec-id="' + row.id + '"]')) return;
      if (row.severity === "high") {
        if (!window.MojSettings || MojSettings.shouldDesktopNotifySecurity()) {
          var first = (row.issues && row.issues[0] && row.issues[0].text) || "Security issue";
          desktopNotify("MOJ Monitor — device security", (row.hostname || "") + ": " + first, "sec-" + row.id);
        }
      }
      frag.appendChild(buildSecurityLi(row));
    });
    ul.insertBefore(frag, ul.firstChild);
  }

  async function pollSecurity() {
    var root = el("security-log-root");
    if (!root) return;
    maxReportId = parseInt(root.getAttribute("data-max-report-id"), 10) || maxReportId || 0;
    try {
      var q = "/api/v1/security/timeline?after_id=" + maxReportId + "&limit=80";
      if (selectedMachineId) q += "&device_id=" + encodeURIComponent(selectedMachineId);
      var r = await fetch(apiUrl(q), {
        cache: "no-store",
        mode: "cors",
      });
      if (!r.ok) return;
      var data = await r.json();
      if (typeof data.max_id === "number" && data.max_id > maxReportId) {
        maxReportId = data.max_id;
        root.setAttribute("data-max-report-id", String(maxReportId));
      }
      mergeSecurityEvents(data.events || []);
      applySorting();
    } catch (e) {}
  }

  function initNotifyButton() {
    var btn = el("btn-fim-desktop-notify");
    if (!btn) return;
    btn.addEventListener("click", function () {
      if ("Notification" in window && Notification.permission === "denied") {
        setNotifyStatus("Still blocked by browser permission. Allow notifications for this site, then click again.", true);
      }
      autoEnableDesktopNotifications();
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var root = el("change-log-root");
    if (root) maxId = parseInt(root.getAttribute("data-max-id"), 10) || 0;
    var sroot = el("security-log-root");
    if (sroot) maxReportId = parseInt(sroot.getAttribute("data-max-report-id"), 10) || 0;
    autoEnableDesktopNotifications();
    initNotifyButton();
    var noiseCb = el("clog-hide-noise");
    if (noiseCb && window.MojSettings && MojSettings.get("activityLogHideNoiseDefault")) {
      noiseCb.checked = true;
    }
    if (noiseCb) noiseCb.addEventListener("change", applyNoiseFilter);
    var deviceSelect = el("clog-device-select");
    var deviceSelectSec = el("clog-device-select-sec");
    if (deviceSelect) selectedMachineId = deviceSelect.value || "";
    if (deviceSelectSec && !selectedMachineId) selectedMachineId = deviceSelectSec.value || "";
    if (deviceSelect) deviceSelect.addEventListener("change", function () { setSelectedDevice(deviceSelect.value || ""); });
    if (deviceSelectSec) deviceSelectSec.addEventListener("change", function () { setSelectedDevice(deviceSelectSec.value || ""); });
    var sortBy = el("alog-sort-by");
    if (sortBy) sortBy.addEventListener("change", applySorting);
    applyNoiseFilter();
    applySorting();
    pollFiles();
    pollSecurity();
    var pollMs = pollIntervalMs();
    setInterval(pollFiles, pollMs);
    setInterval(pollSecurity, pollMs);
  });
})();
