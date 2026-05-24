(function () {
  var ta = document.getElementById("fim-note");
  if (!ta) return;
  var key = "moj-fim-note";
  try {
    ta.value = localStorage.getItem(key) || "";
  } catch (e) {}
  ta.addEventListener("input", function () {
    try {
      localStorage.setItem(key, ta.value);
    } catch (e) {}
  });
})();
