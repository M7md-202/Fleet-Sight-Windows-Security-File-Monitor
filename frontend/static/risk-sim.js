(function () {
  var root = document.getElementById("risk-sim");
  if (!root || !root.dataset) return;

  var W = {
    fw: Number(root.dataset.fw) || 0,
    def: Number(root.dataset.def) || 0,
    bl: Number(root.dataset.bl) || 0,
    wu: Number(root.dataset.wu) || 0,
    fimBase: Number(root.dataset.fimBase) || 0,
    fimExtra: Number(root.dataset.fimExtra) || 0,
    fimCap: Number(root.dataset.fimCap) || 0,
  };

  var out = document.getElementById("sim-score-out");
  function calc() {
    var s = 0;
    var cb = function (id) {
      var el = document.getElementById(id);
      return el && el.checked;
    };
    if (cb("sim-fw")) s += W.fw;
    if (cb("sim-def")) s += W.def;
    if (cb("sim-bl")) s += W.bl;
    if (cb("sim-wu")) s += W.wu;
    var nEl = document.getElementById("sim-fim-n");
    var n = nEl ? parseInt(nEl.value, 10) || 0 : 0;
    if (n > 0) {
      s += W.fimBase + Math.min(W.fimCap, W.fimExtra * Math.max(0, n - 1));
    }
    s = Math.min(100, s);
    if (out) out.textContent = String(s);
  }

  ["sim-fw", "sim-def", "sim-bl", "sim-wu"].forEach(function (id) {
    var el = document.getElementById(id);
    if (el) el.addEventListener("change", calc);
  });
  var nEl = document.getElementById("sim-fim-n");
  if (nEl) nEl.addEventListener("input", calc);
  calc();
})();
