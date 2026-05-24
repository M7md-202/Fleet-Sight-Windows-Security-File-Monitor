/**
 * Persist checklist state in localStorage (browser-only; helps operators track remediation).
 */
(function () {
  function load(key) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : {};
    } catch {
      return {};
    }
  }

  function save(key, obj) {
    try {
      localStorage.setItem(key, JSON.stringify(obj));
    } catch {
      /* ignore quota */
    }
  }

  document.querySelectorAll("[data-checklist]").forEach(function (root) {
    const storageKey = root.getAttribute("data-checklist");
    if (!storageKey) return;
    const state = load(storageKey);

    root.querySelectorAll('input[type="checkbox"][data-check-id]').forEach(function (cb) {
      const id = cb.getAttribute("data-check-id");
      cb.checked = !!state[id];
      cb.addEventListener("change", function () {
        state[id] = cb.checked;
        save(storageKey, state);
      });
    });
  });
})();
