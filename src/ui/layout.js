// Layout helpers around the simulator: the header link, the exercise "More" menu,
// the help pop-ups and "About this page". None of these change what the simulator does.
(function setupFocusLayout() {
  const STORE_KEY = "incident-response-simulator-layout";
  let prefs = {};
  try { prefs = JSON.parse(window.localStorage.getItem(STORE_KEY) || "{}"); } catch (error) { prefs = {}; }
  const savePrefs = () => {
    try { window.localStorage.setItem(STORE_KEY, JSON.stringify(prefs)); } catch (error) { /* layout still works */ }
  };

  // Skip link: moves focus past the menu without adding a # to the address.
  const skipLink = document.getElementById("skipLink");
  const mainContent = document.getElementById("mainContent");
  if (skipLink && mainContent) {
    skipLink.addEventListener("click", event => {
      event.preventDefault();
      mainContent.focus();
    });
  }

  // The header title goes to the Dashboard (or Scenarios while no exercise is running).
  const homeLink = document.getElementById("homeLink");
  if (homeLink) {
    homeLink.addEventListener("click", event => {
      event.preventDefault();
      if (!document.body.classList.contains("is-logged-in")) return;
      const dashboard = document.querySelector('.nav-btn[data-page="warroom"]');
      const scenarios = document.querySelector('.nav-btn[data-page="scenarios"]');
      const target = dashboard && !dashboard.disabled ? dashboard : scenarios;
      if (target) target.click();
      window.scrollTo({ top: 0 });
    });
  }

  // "More" menu in the incident bar.
  const menuToggle = document.getElementById("exerciseMenuToggle");
  const menu = document.getElementById("exerciseMenu");
  if (menuToggle && menu) {
    const setMenu = open => {
      menu.hidden = !open;
      menuToggle.setAttribute("aria-expanded", String(open));
    };
    menuToggle.addEventListener("click", event => {
      event.stopPropagation();
      setMenu(menu.hidden);
    });
    menu.addEventListener("click", event => {
      if (event.target.closest("button")) setMenu(false);
    });
    document.addEventListener("click", event => {
      if (!menu.hidden && !event.target.closest(".exercise-menu-wrap")) setMenu(false);
    });
    document.addEventListener("keydown", event => {
      if (event.key === "Escape" && !menu.hidden) {
        setMenu(false);
        menuToggle.focus();
      }
    });
  }

  // Help pop-up: the full guide (sidebar "Help", and once on the first sign-in)
  // and "About this page" pop-ups built from each page's description.
  const helpModal = document.getElementById("helpModal");
  const helpTitle = document.getElementById("helpModalTitle");
  const helpBody = document.getElementById("helpModalBody");
  const helpClose = document.getElementById("helpModalClose");
  const GUIDE_HTML = `
    <section class="help-section">
      <h3>Your goal</h3>
      <p>You're one member of an incident response team. Work through the incident in your role until it can be closed with a report.</p>
    </section>
    <section class="help-section">
      <h3>How each step works</h3>
      <ol>
        <li><b>Check your objective</b> on the Dashboard. The row at the top shows every objective in the exercise and which one you're on.</li>
        <li><b>Do the highlighted step.</b> Its button takes you to the right page and marks the control to use.</li>
        <li><b>Follow the bar at the top of each page.</b> It always shows your next step. "Show me" points at it when it's on the page you're on.</li>
      </ol>
      <p>Some steps belong to another role. The guide says so, and <b>Switch role</b> lets you play that part.</p>
    </section>
    <section class="help-section">
      <h3>When you're stuck</h3>
      <p>Some steps offer a hint. Each hint takes 5 points off your role's score, and a second one tells you more than the first.</p>
    </section>
    <section class="help-section">
      <h3>Finding your way</h3>
      <p>The menu button at the top left opens the list of pages your role can use. The page for your next step is tagged <b>Next</b>. Pages unlock once a scenario is running. Busy pages are split into tabs, so you only see one part at a time. <b>About this page</b> explains what a page is for.</p>
    </section>
    <section class="help-section">
      <h3>Saving</h3>
      <p>Your progress saves itself every few seconds, and to your account about once a minute. <b>Save exercise</b>, under <b>More</b>, saves right away. Refresh the page or sign in on another device and you'll pick up where you left off.</p>
    </section>
    <section class="help-section">
      <h3>Classes</h3>
      <p>With a code from your teacher you can join a class on the <b>Classes</b> page. Teachers make a class there and see which steps their students are on.</p>
    </section>
    <section class="help-section">
      <h3>Controls</h3>
      <p><b>Pause simulation</b> stops the clock. <b>More</b> has Save, Resume saved, Restart and the speed setting. <b>Switch role</b> lets you play the same incident from another seat.</p>
    </section>
    <section class="help-section">
      <h3>The four roles</h3>
      <ul>
        <li><b>SOC Analyst:</b> checks alerts, collects evidence and escalates.</li>
        <li><b>Incident Commander:</b> decides on containment and keeps everyone informed.</li>
        <li><b>AppSec Engineer:</b> reproduces the flaw, fixes the code and tests the fix.</li>
        <li><b>Legal / Compliance:</b> works out what data was exposed and who must be told.</li>
      </ul>
    </section>`;
  let lastFocus = null;
  function openHelp(title, html) {
    if (!helpModal) return;
    lastFocus = document.activeElement;
    helpTitle.textContent = title;
    helpBody.innerHTML = html;
    helpModal.hidden = false;
    helpClose.focus();
  }
  function closeHelp() {
    if (!helpModal || helpModal.hidden) return;
    helpModal.hidden = true;
    if (lastFocus && lastFocus.focus) lastFocus.focus();
  }
  if (helpModal) {
    helpClose.addEventListener("click", closeHelp);
    helpModal.addEventListener("click", event => { if (event.target === helpModal) closeHelp(); });
    document.addEventListener("keydown", event => { if (event.key === "Escape") closeHelp(); });
    const helpNav = document.getElementById("helpNavBtn");
    if (helpNav) helpNav.addEventListener("click", () => openHelp("How to use the simulator", GUIDE_HTML));
    // First sign-in into a role: show the guide once.
    new MutationObserver(() => {
      if (document.body.classList.contains("is-logged-in") && !prefs.helpSeen) {
        prefs.helpSeen = true;
        savePrefs();
        window.setTimeout(() => openHelp("How to use the simulator", GUIDE_HTML), 400);
      }
    }).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  }

  // "About this page": the description under each page title moves into a pop-up.
  // The Dashboard is left alone: its texts are the live objective, not help.
  document.querySelectorAll(".page-section:not([data-page-section='warroom']) > .panel").forEach(panel => {
    const heading = panel.querySelector("h2");
    const intro = heading && heading.nextElementSibling && heading.nextElementSibling.matches("p.small") ? heading.nextElementSibling : null;
    if (!heading || !intro || panel.dataset.aboutReady) return;
    panel.dataset.aboutReady = "true";
    intro.classList.add("page-intro-hidden");
    const about = document.createElement("button");
    about.type = "button";
    about.className = "about-page-btn";
    about.textContent = "About this page";
    about.setAttribute("aria-haspopup", "dialog");
    // Title and "About this page" share one row, so spacing below the title is the same everywhere.
    const row = document.createElement("div");
    row.className = "page-title-row";
    heading.insertAdjacentElement("beforebegin", row);
    row.appendChild(heading);
    row.appendChild(about);
    about.addEventListener("click", () => {
      const text = intro.textContent.trim();
      openHelp(heading.textContent.trim(), `<section class="help-section"><p>${text.replace(/[&<>]/g, ch => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[ch]))}</p></section>`);
    });
  });

  // Keep a heading and the short description right under it together (4px apart),
  // so the space to the content below always comes from the container's gap.
  document.querySelectorAll(".dashboard h2 + p.small, .dashboard h3 + p.small").forEach(desc => {
    const heading = desc.previousElementSibling;
    if (!heading || heading.parentElement.classList.contains("heading-block") || desc.classList.contains("page-intro-hidden")) return;
    const block = document.createElement("div");
    block.className = "heading-block";
    heading.insertAdjacentElement("beforebegin", block);
    block.appendChild(heading);
    block.appendChild(desc);
  });
})();
