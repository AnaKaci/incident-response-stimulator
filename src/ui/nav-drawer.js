// Slide-out sidebar: the menu button opens it; tapping outside, Escape or choosing a page closes it.
(function setupNavDrawer() {
  const toggle = document.getElementById("navToggle");
  const nav = document.getElementById("appNav");
  const backdrop = document.getElementById("navBackdrop");
  if (!toggle || !nav || !backdrop) return;

  function setOpen(open) {
    document.body.classList.toggle("nav-open", open);
    toggle.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
    if (open) {
      const current = nav.querySelector(".nav-btn.active") || nav.querySelector(".nav-btn:not(:disabled)");
      if (current) current.focus({ preventScroll: true });
    }
  }

  toggle.addEventListener("click", () => setOpen(!document.body.classList.contains("nav-open")));
  backdrop.addEventListener("click", () => setOpen(false));
  const closeBtn = document.getElementById("navClose");
  if (closeBtn) closeBtn.addEventListener("click", () => { setOpen(false); toggle.focus(); });
  nav.addEventListener("click", event => {
    if (event.target.closest(".nav-btn")) setOpen(false);
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && document.body.classList.contains("nav-open")) {
      setOpen(false);
      toggle.focus();
    }
  });
  // Leaving the workspace (Switch role) always leaves the menu closed.
  new MutationObserver(() => {
    if (!document.body.classList.contains("is-logged-in")) setOpen(false);
  }).observe(document.body, { attributes: true, attributeFilter: ["class"] });
})();
