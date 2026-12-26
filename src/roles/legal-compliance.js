(function registerLegalCompliancePartials() {
  window.SimulatorRolePartials = window.SimulatorRolePartials || {};
  window.SimulatorRolePartials.legalCompliance = {
    situation: `<div class="legal-only" id="complianceMetrics"></div>`,
    // One step on screen at a time, in the order the assessment is made.
    workspace: `
        <div class="page-section" data-page-section="legal">
          <section class="panel simulation-card">
            <h2>Data Breach Assessment Workspace</h2>
            <p class="small">Determine what happened to personal data, whether notification duties may apply, what can be communicated, and what evidence must be preserved.</p>
            <p class="page-status">Regulatory clock <b class="incident-clock" id="regClock">NOT STARTED</b></p>
            <div class="view-tabs is-steps" data-view-tabs="legal" aria-label="Assessment steps">
              <button data-view-tab="handoff">Handoff</button>
              <button data-view-tab="data">Data types</button>
              <button data-view-tab="exposure">Exposure</button>
              <button data-view-tab="decision">Decision</button>
              <button data-view-tab="record">Notices and record</button>
            </div>
            <div data-pane="legal:handoff">
              <h3>Legal handoff</h3>
              <div class="stack" id="legalHandoff"></div>
              <div class="actions"><button class="btn primary" id="acceptLegalHandoffBtn" type="button">Accept legal handoff</button></div>
            </div>
            <div data-pane="legal:data">
              <h3>Data classification</h3>
              <p>Mark each kind of personal data the evidence shows was read. The Personal Data record in the Evidence Center lists what each log says.</p>
              <div class="check-list" id="dataClassificationGrid"></div>
            </div>
            <div data-pane="legal:exposure">
              <h3>Exposure assessment</h3>
              <div class="stack" id="exposureAssessment"></div>
              <div class="feedback" id="exposureFeedback" aria-live="polite"></div>
              <div class="actions"><button class="btn primary" id="saveExposureBtn" type="button">Save assessment</button></div>
            </div>
            <div data-pane="legal:decision">
              <h3>Regulatory assessment</h3>
              <div class="stack" id="notificationDecision"></div>
              <div class="feedback" id="legalQuestions"></div>
              <label class="field" for="legalRationale">Decision rationale
                <textarea id="legalRationale" rows="4" placeholder="Which facts support this decision?"></textarea>
              </label>
              <div class="feedback" id="legalDecision" aria-live="polite"></div>
              <div class="actions"><button class="btn primary" id="recordLegalDecisionBtn" type="button">Record legal decision</button></div>
            </div>
            <div data-pane="legal:record">
              <div class="split">
                <div>
                  <h3>Notification center</h3>
                  <div class="readiness-list" id="notificationCenter"></div>
                </div>
                <div>
                  <h3>Compliance record</h3>
                  <div class="readiness-list" id="legalFacts"></div>
                </div>
              </div>
            </div>
            <div class="step-foot" data-step-foot="legal"></div>
          </section>
        </div>`
  };
})();
