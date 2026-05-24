(function () {
  var STORAGE_KEY = "moj_fleetsight_sidebar_collapsed";
  var layout = document.getElementById("app-layout");
  var btn = document.getElementById("sidebar-toggle");
  var sidebar = document.getElementById("app-sidebar");
  if (!layout || !btn || !sidebar) return;

  function setCollapsed(collapsed) {
    layout.classList.toggle("sidebar-collapsed", collapsed);
    btn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    btn.setAttribute("aria-label", collapsed ? "Expand sidebar" : "Collapse sidebar");
    try {
      localStorage.setItem(STORAGE_KEY, collapsed ? "1" : "0");
    } catch (e) {}
  }

  function readStored() {
    try {
      return localStorage.getItem(STORAGE_KEY) === "1";
    } catch (e) {
      return false;
    }
  }

  setCollapsed(readStored());

  btn.addEventListener("click", function () {
    setCollapsed(!layout.classList.contains("sidebar-collapsed"));
  });
})();
