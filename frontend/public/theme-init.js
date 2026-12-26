// Applies the saved theme before first paint (zero-flash). Kept as an external
// file, not an inline script, so the Content-Security-Policy can forbid inline JS.
(function () {
  try {
    var valid = ["gold", "dark", "light", "system", "dim", "high-contrast", "terminal", "oled"];
    var saved = localStorage.getItem("cyberguard-theme");
    var mode = valid.indexOf(saved) !== -1 ? saved : "gold";
    var resolved =
      mode === "system"
        ? window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
          ? "dark"
          : "light"
        : mode;
    document.documentElement.setAttribute("data-theme", resolved);
    if (resolved === "light") {
      document.documentElement.classList.remove("dark");
    } else {
      document.documentElement.classList.add("dark");
    }
  } catch (e) {
    document.documentElement.setAttribute("data-theme", "gold");
    document.documentElement.classList.add("dark");
  }
})();
