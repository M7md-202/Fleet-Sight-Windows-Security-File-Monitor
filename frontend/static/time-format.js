/**
 * Normalize backend UTC timestamps and render in local timezone.
 */
(function () {
  function parseUtc(raw) {
    var s = String(raw || "").trim();
    if (!s) return null;
    if (!/[zZ]$|[+\-]\d{2}:\d{2}$/.test(s)) s += "Z";
    var d = new Date(s);
    if (isNaN(d.getTime())) return null;
    return d;
  }

  function fmtLocal(d) {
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

  function apply(selector, attrName) {
    document.querySelectorAll(selector).forEach(function (node) {
      var raw = node.getAttribute(attrName);
      var d = parseUtc(raw);
      if (!d) return;
      node.textContent = fmtLocal(d);
      node.setAttribute("title", d.toISOString().replace("T", " ").replace("Z", " UTC"));
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    apply("time.moj-ts[data-utc]", "data-utc");
    apply("time.timeline-time[datetime]", "datetime");
  });
})();
