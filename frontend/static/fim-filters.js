/**
 * Client-side FIM row filtering (severity + noisy extensions).
 */
(function () {
  var selectedMachineId = "";

  function norm(v) {
    return String(v || "").trim().toLowerCase();
  }

  function apply(root) {
    if (!root) return;
    var hideTmp = root.querySelector(".fim-filter-hide-tmp");
    var hideLog = root.querySelector(".fim-filter-hide-log");
    var hideInfo = root.querySelector(".fim-filter-hide-info");
    var hideNoise = root.querySelector(".fim-filter-hide-noise");

    function rowMatches(row) {
      var path = (row.getAttribute("data-fim-path") || "").toLowerCase();
      var sev = (row.getAttribute("data-severity") || "info").toLowerCase();
      var noise = row.getAttribute("data-noise") === "1";
      var machineId = row.getAttribute("data-machine-id") || "";

      if (norm(selectedMachineId) && norm(machineId) && norm(machineId) !== norm(selectedMachineId)) return false;

      if (hideNoise && hideNoise.checked && noise) return false;
      if (hideInfo && hideInfo.checked && sev === "info") return false;
      if (hideTmp && hideTmp.checked && path.endsWith(".tmp")) return false;
      if (hideLog && hideLog.checked && path.endsWith(".log")) return false;
      return true;
    }

    function refresh() {
      root.querySelectorAll("[data-fim-filter-row]").forEach(function (row) {
        row.style.display = rowMatches(row) ? "" : "none";
      });
    }

    [hideTmp, hideLog, hideInfo, hideNoise].forEach(function (cb) {
      if (cb) cb.addEventListener("change", refresh);
    });
    refresh();
  }

  document.addEventListener("DOMContentLoaded", function () {
    var deviceSelect = document.getElementById("fim-device-select");
    if (deviceSelect) {
      selectedMachineId = deviceSelect.value || "";
      deviceSelect.addEventListener("change", function () {
        selectedMachineId = deviceSelect.value || "";
        document.querySelectorAll("[data-fim-filter-root]").forEach(apply);
      });
    }
    document.querySelectorAll("[data-fim-filter-root]").forEach(apply);
  });
})();
