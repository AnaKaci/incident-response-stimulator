(function registerAppSecEngineerPartials() {
  window.SimulatorRolePartials = window.SimulatorRolePartials || {};
  window.SimulatorRolePartials.appsecEngineer = {
    situation: `<div class="appsec-only" id="appsecMetrics"></div>`,
    overview: `
        <div data-pane="room:overview">
          <p class="pane-lead">Read-only incident context from SOC. AppSec owns reproduction, root cause, patch validation, and deployment request.</p>
          <dl class="kv" id="appsecWarRoomSummary"></dl>
          <div class="actions">
            <button class="btn primary" type="button" data-page-shortcut="appsec">Open AppSec workspace</button>
            <button class="btn" type="button" data-page-shortcut="ai">Ask AI AppSec Assistant</button>
          </div>
        </div>`,
    // One step on screen at a time, in the order the fix is made.
    workspace: `
        <div class="page-section" data-page-section="appsec">
          <section class="panel simulation-card">
            <h2>AppSec Remediation Workspace</h2>
            <p class="small">Reproduce the exploit safely, trace it to code, apply a real fix, validate it, and request deployment approval.</p>
            <div class="view-tabs is-steps" data-view-tabs="appsec" aria-label="Remediation steps">
              <button data-view-tab="handoff">Handoff</button>
              <button data-view-tab="reproduce">Reproduce</button>
              <button data-view-tab="inspect">Inspect code</button>
              <button data-view-tab="patch">Patch</button>
              <button data-view-tab="test">Test</button>
              <button data-view-tab="deploy">Deploy</button>
            </div>
            <div data-pane="appsec:handoff">
              <h3>SOC to AppSec handoff</h3>
              <div class="stack" id="appsecHandoff"></div>
              <div class="actions"><button class="btn primary" id="acceptAppsecHandoffBtn" type="button">Accept handoff</button></div>
            </div>
            <div data-pane="appsec:reproduce">
              <h3>Exploit reproduction lab</h3>
              <p>Capture a normal request first, then run the injected one and compare.</p>
              <div class="table-scroll"><table class="data-table" id="appsecRepro"></table></div>
              <div class="actions">
                <button class="btn" id="runBaselineBtn" type="button">Run baseline</button>
                <button class="btn primary" id="runExploitBtn" type="button">Run safely</button>
              </div>
            </div>
            <div data-pane="appsec:inspect">
              <h3>Code inspection</h3>
              <div class="code-window" id="appsecCode"></div>
              <h4 id="rootCauseQuestion" hidden>Which line causes the flaw?</h4>
              <div class="option-list is-stacked" id="rootCauseOptions" role="group" aria-labelledby="rootCauseQuestion"></div>
              <div class="feedback" id="rootCauseFeedback" aria-live="polite"></div>
              <div class="actions">
                <button class="btn" id="inspectCodeBtn" type="button">Inspect code</button>
                <button class="btn primary" id="confirmRootCauseBtn" type="button">Confirm root cause</button>
              </div>
            </div>
            <div data-pane="appsec:patch">
              <h3>Patch builder</h3>
              <p>Choose the change that removes the cause.</p>
              <div class="option-list" id="patchBuilder"></div>
              <div class="feedback" id="patchFeedback" aria-live="polite"></div>
              <div class="actions"><button class="btn primary" id="applyPatchBtn" type="button">Apply selected patch</button></div>
            </div>
            <div data-pane="appsec:test">
              <h3>Security regression tests</h3>
              <div id="appsecTests" class="readiness-list"></div>
              <div class="actions"><button class="btn primary" id="testPatchBtn" type="button">Run test suite</button></div>
            </div>
            <div data-pane="appsec:deploy">
              <h3>Deployment package</h3>
              <div class="stack" id="deploymentPackage"></div>
              <div class="actions"><button class="btn primary" id="deployPatchBtn" type="button">Request deployment</button></div>
            </div>
            <div class="step-foot" data-step-foot="appsec"></div>
          </section>
        </div>`
  };
})();
