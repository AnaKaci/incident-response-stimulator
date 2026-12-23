// Page views: a busy page is split into panes with one tab row, and only one pane shows at a time.
//
//   <div class="view-tabs" data-view-tabs="assets" aria-label="Assets views">
//     <button data-view-tab="services">Services</button>
//     <button data-view-tab="tasks" data-view-roles="soc commander">Tasks</button>
//   </div>
//   <div data-pane="assets:services">…</div>
//
// A tab row with the "is-steps" class is a workflow: its tabs carry a number and a done/locked state.
(function setupPageViews() {
  const groups = new Map();
  const listeners = [];

  const paneOf = (name, view) => document.querySelector(`[data-pane="${name}:${view}"]`);
  const visibleTabs = group => group.tabs.filter(tab => !tab.hidden);

  function show(name, view, { focus = false } = {}) {
    const group = groups.get(name);
    if (!group) return;
    const tab = visibleTabs(group).find(item => item.dataset.viewTab === view) || visibleTabs(group)[0];
    if (!tab) return;
    group.current = tab.dataset.viewTab;
    group.tabs.forEach(item => {
      const selected = item === tab;
      item.setAttribute("aria-selected", String(selected));
      item.tabIndex = selected ? 0 : -1;
      const pane = paneOf(name, item.dataset.viewTab);
      if (pane) pane.hidden = !selected;
    });
    if (focus) tab.focus();
    listeners.forEach(listener => listener(name, group.current));
  }

  function init(root = document) {
    root.querySelectorAll("[data-view-tabs]").forEach(list => {
      const name = list.dataset.viewTabs;
      const tabs = [...list.querySelectorAll("[data-view-tab]")];
      groups.set(name, { list, tabs, current: null });
      list.setAttribute("role", "tablist");
      tabs.forEach((tab, index) => {
        const view = tab.dataset.viewTab;
        const pane = paneOf(name, view);
        tab.type = "button";
        tab.classList.add("view-tab");
        tab.id = `tab-${name}-${view}`;
        tab.setAttribute("role", "tab");
        const steps = list.classList.contains("is-steps");
        tab.innerHTML = `${steps ? `<span class="view-tab-num" aria-hidden="true">${index + 1}</span>` : ""}<span class="view-tab-label">${tab.innerHTML}</span><span class="view-tab-count" hidden></span>`;
        if (pane) {
          pane.id = pane.id || `pane-${name}-${view}`;
          pane.setAttribute("role", "tabpanel");
          pane.setAttribute("aria-labelledby", tab.id);
          tab.setAttribute("aria-controls", pane.id);
        }
        tab.addEventListener("click", () => show(name, view));
      });
      list.addEventListener("keydown", event => {
        const move = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
        if (!move && event.key !== "Home" && event.key !== "End") return;
        event.preventDefault();
        const shown = visibleTabs(groups.get(name));
        const at = shown.findIndex(tab => tab.dataset.viewTab === groups.get(name).current);
        const next = event.key === "Home" ? 0 : event.key === "End" ? shown.length - 1 : (at + move + shown.length) % shown.length;
        show(name, shown[next].dataset.viewTab, { focus: true });
      });
      show(name, tabs[0].dataset.viewTab);
    });
  }

  // Tabs can belong to some roles only; a pane the new role cannot see gives way to its first one.
  function setRole(role) {
    groups.forEach((group, name) => {
      group.tabs.forEach(tab => {
        const allowed = tab.dataset.viewRoles;
        tab.hidden = Boolean(allowed) && !allowed.split(" ").includes(role);
      });
      show(name, group.current);
    });
  }

  // Start every page on its first pane again (a new or restarted exercise).
  function reset() {
    groups.forEach((group, name) => show(name, null));
  }

  // Open whatever panes and folded details an element sits in, so it can be pointed at.
  function reveal(element) {
    let node = element;
    while (node && node !== document.body) {
      if (node.dataset && node.dataset.pane) show(...node.dataset.pane.split(":"));
      if (node.tagName === "DETAILS") node.open = true;
      node = node.parentElement;
    }
  }

  // Tab extras: a new label, a count beside it, or a workflow state ("done", "current", "locked").
  function mark(name, view, { label, count, status } = {}) {
    const tab = groups.get(name)?.tabs.find(item => item.dataset.viewTab === view);
    if (!tab) return;
    if (label !== undefined) tab.querySelector(".view-tab-label").textContent = label;
    if (count !== undefined) {
      const badge = tab.querySelector(".view-tab-count");
      badge.hidden = !count;
      badge.textContent = count || "";
    }
    if (status !== undefined) {
      tab.dataset.status = status;
      const words = { done: "done", locked: "not open yet" }[status];
      const text = tab.querySelector(".view-tab-label").textContent;
      if (words) tab.setAttribute("aria-label", `${text}, ${words}`);
      else tab.removeAttribute("aria-label");
    }
  }

  window.PageViews = {
    init,
    show,
    reveal,
    setRole,
    reset,
    mark,
    current: name => groups.get(name)?.current || null,
    onChange: listener => listeners.push(listener)
  };
})();
