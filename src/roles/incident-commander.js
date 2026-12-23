(function registerIncidentCommanderPartials() {
  window.SimulatorRolePartials = window.SimulatorRolePartials || {};
  window.SimulatorRolePartials.incidentCommander = {
    // Dashboard: the one decision the commander owns, each option with its trade-off beside it.
    decision: `
        <section class="panel commander-only" id="commanderWarRoom">
          <h2 id="commanderDecisionTitle">Decide containment</h2>
          <p id="commanderSituation"></p>
          <div class="option-list" id="commanderDecisionActions"></div>
        </section>`,
    situation: `<div class="commander-only" id="commandMetrics"></div>`,
    people: `
        <div data-pane="room:people">
          <div class="split">
            <div>
              <h3>Where each team is</h3>
              <dl class="kv" id="stakeholderStatus"></dl>
            </div>
            <div>
              <h3>Latest briefings</h3>
              <dl class="kv is-prose" id="commanderBriefings"></dl>
            </div>
          </div>
        </div>`,
    impact: `
        <div class="split commander-only">
          <div>
            <h3>Business impact</h3>
            <dl class="kv" id="commanderBusinessImpact"></dl>
          </div>
          <div>
            <h3>Attack summary</h3>
            <dl class="kv is-prose" id="commanderAttackSummary"></dl>
          </div>
        </div>`,
    log: `
        <div class="commander-only">
          <h3>Decision log</h3>
          <div class="entry-list" id="commanderDecisionLog"></div>
        </div>`
  };
})();
