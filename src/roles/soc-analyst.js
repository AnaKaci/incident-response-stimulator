(function registerSocAnalystPartials() {
  window.SimulatorRolePartials = window.SimulatorRolePartials || {};
  window.SimulatorRolePartials.socAnalyst = {
    // Dashboard, Situation panel: four rows to act on, the rest one click away.
    situation: `
        <div class="analyst-only">
          <dl class="figures">
            <div><dt>Risk</dt><dd id="risk">44%</dd><div class="bar bad"><span id="riskBar"></span></div></div>
            <div><dt>Evidence</dt><dd id="evidence">0%</dd><div class="bar warn"><span id="evidenceBar"></span></div></div>
            <div><dt>Service health</dt><dd id="serviceHealthMetric">100%</dd><div class="bar good"><span id="serviceHealthBar"></span></div></div>
            <div><dt id="recordsExposedLabel">Records accessed</dt><dd id="recordsExposed">Unknown</dd></div>
          </dl>
          <details class="more">
            <summary>More metrics</summary>
            <dl class="figures">
              <div><dt>Attacker progress</dt><dd id="attackerProgressMetric">0%</dd></div>
              <div><dt>Business impact</dt><dd id="loss">Low</dd></div>
              <div><dt>Assets affected</dt><dd id="assetsAffected">1</dd></div>
              <div><dt>Time to detect (MTTD)</dt><dd id="mttdMetric">Not yet</dd></div>
              <div><dt>Time to contain (MTTC)</dt><dd id="mttcMetric">Not yet</dd></div>
            </dl>
          </details>
        </div>`,
    // Dashboard, Live feed: the events on the left, the selected one explained on the right.
    feed: `
        <div class="list-detail analyst-only">
          <div class="pick-list" id="feed"></div>
          <div class="detail-pane" id="eventDetail" aria-live="polite"></div>
        </div>`,
    checks: `
        <div data-pane="room:checks">
          <p class="pane-lead" id="investigationNote">Run quick checks to enrich evidence and reduce uncertainty.</p>
          <div class="option-list" id="investigationGrid"></div>
        </div>`,
    impact: `
        <div class="split analyst-only">
          <div>
            <h3>Status</h3>
            <dl class="kv" id="statusLights"></dl>
          </div>
          <div>
            <h3>Pressure</h3>
            <div class="heat-list" id="impactHeat"></div>
          </div>
        </div>`,
    translation: `
        <div class="analyst-only">
          <h3>Real-world translation</h3>
          <p id="translation"></p>
          <div class="terminal" id="miniTerminal"></div>
        </div>`,
    // Phishing exercise: lock the attacker out of an account, one step on screen at a time.
    accountResponse: `
        <div class="page-section" data-page-section="response">
          <section class="panel simulation-card">
            <h2>Account Response</h2>
            <p class="small">Take a stolen account back. Save the evidence, close every way in, find the other people who typed a password, then ask to restore the account.</p>
            <div class="view-tabs is-steps" data-view-tabs="response" aria-label="Account response steps">
              <button data-view-tab="preserve">Preserve</button>
              <button data-view-tab="lockout">Lock out</button>
              <button data-view-tab="victims">Other people</button>
              <button data-view-tab="restore">Restore</button>
            </div>
            <div data-pane="response:preserve">
              <h3>Save the evidence</h3>
              <p>Later steps change the account and delete the email. Save the sign-in log, the mailbox log and a copy of the email first.</p>
              <div class="actions"><button class="btn primary" id="preserveBtn" type="button">Save the logs and the email</button></div>
            </div>
            <div data-pane="response:lockout">
              <h3>Lock the attacker out of Dana's account</h3>
              <p>Use what the records show the attacker did. Think about what still works after each step.</p>
              <div class="option-list" id="lockoutActions"></div>
              <div class="feedback" id="lockoutFeedback" aria-live="polite"></div>
            </div>
            <div data-pane="response:victims">
              <h3 id="victimTitle">Who else needs a new password?</h3>
              <p>Four other people got the same email. Check in the SIEM what each of them did, then mark who typed a password.</p>
              <div class="check-list" id="victimList" role="group" aria-labelledby="victimTitle"></div>
              <div class="feedback" id="victimFeedback" aria-live="polite"></div>
              <div class="actions"><button class="btn primary" id="confirmVictimsBtn" type="button">Reset the marked passwords</button><button class="btn" id="purgeMailBtn" type="button">Remove the email from all mailboxes</button></div>
            </div>
            <div data-pane="response:restore">
              <h3>Give Dana the account back</h3>
              <dl class="kv" id="restoreChecks"></dl>
              <div class="actions"><button class="btn primary" id="requestRestoreBtn" type="button">Ask to restore the account</button></div>
            </div>
            <div class="step-foot" data-step-foot="response"></div>
          </section>
        </div>`,
    // Ransomware exercise: disconnect, preserve, lock out, choose a backup, restore.
    systemRecovery: `
        <div class="page-section" data-page-section="recovery">
          <section class="panel simulation-card">
            <h2>System Recovery</h2>
            <p class="small">Bring encrypted servers back. Disconnect what the attacker used, save the evidence, close every way in, choose a backup you can trust and restore in the right order.</p>
            <div class="view-tabs is-steps" data-view-tabs="recovery" aria-label="System recovery steps">
              <button data-view-tab="isolate">Disconnect</button>
              <button data-view-tab="memory">Preserve</button>
              <button data-view-tab="evict">Lock out</button>
              <button data-view-tab="backup">Choose a backup</button>
              <button data-view-tab="restore">Restore</button>
            </div>
            <div data-pane="recovery:isolate">
              <h3 id="systemTitle">Which servers do you disconnect?</h3>
              <p>Mark every server the attacker used, also if it still works. They stay switched on. Each server you disconnect for no reason stops someone's work.</p>
              <div class="check-list" id="systemList" role="group" aria-labelledby="systemTitle"></div>
              <div class="feedback" id="systemFeedback" aria-live="polite"></div>
              <div class="actions"><button class="btn primary" id="confirmSystemsBtn" type="button">Disconnect the marked servers</button></div>
            </div>
            <div data-pane="recovery:memory">
              <h3>Copy the memory and the disks</h3>
              <p>Switching a server off wipes its memory. Traces of the attacker, and sometimes the encryption key, exist only there. Copy everything before you reset or rebuild anything.</p>
              <p class="small" id="memoryNote"></p>
              <div class="actions"><button class="btn primary" id="memoryBtn" type="button">Copy the memory and the disks</button></div>
            </div>
            <div data-pane="recovery:evict">
              <h3>Close every way back in</h3>
              <p>If the attacker still has an account when the servers return, they encrypt them again. Use what you found in the logs.</p>
              <div class="option-list" id="evictActions"></div>
              <div class="feedback" id="evictFeedback" aria-live="polite"></div>
            </div>
            <div data-pane="recovery:backup">
              <h3>Which copy do you restore from?</h3>
              <p>Compare the time of each copy with the time of the attacker's first sign-in. Then ask if they could have reached it.</p>
              <div class="option-list" id="backupOptions"></div>
              <div class="feedback" id="backupFeedback" aria-live="polite"></div>
            </div>
            <div data-pane="recovery:restore">
              <h3>What comes back first?</h3>
              <p>IT rebuilds one server at a time on a separate network. Sales can't take orders until app-02 runs. HR and Projects can work on paper for two days. Pick the next server.</p>
              <div class="option-list" id="restoreOrder"></div>
              <div class="feedback" id="restoreFeedback" aria-live="polite"></div>
              <p class="small" id="reconnectNote"></p>
              <div class="actions"><button class="btn primary" id="requestReconnectBtn" type="button">Ask to reconnect the servers</button></div>
            </div>
            <div class="step-foot" data-step-foot="recovery"></div>
          </section>
        </div>`,
    // The WAF alert flow is split over three pages: the alert decision itself,
    // the attack map, and the SOC terminal. Each page does one job.
    incidentFlow: `
        <div class="page-section analyst-only waf-alert-page" data-page-section="wafalert">
        <section class="panel incident waf-decision">
          <div class="incident-head">
            <div>
              <div class="pill-row" id="phaseTags"></div>
              <h2 id="phaseTitle"></h2>
            </div>
            <div class="clock" id="clock">09:12</div>
          </div>
          <div class="view-tabs" data-view-tabs="waf" aria-label="WAF alert views">
            <button data-view-tab="decide">Decision</button>
            <button data-view-tab="briefing">Phase briefing</button>
          </div>
          <div data-pane="waf:decide">
            <div class="questions" id="questions">
              <div class="story" id="story"></div>
              <h3 id="choicesTitle">What do you do?</h3>
              <div class="option-list" id="choices" role="group" aria-labelledby="choicesTitle"></div>
              <div class="outcome" id="outcome" aria-live="polite"></div>
              <div class="actions">
                <button class="btn primary" id="next" type="button" disabled>Next question</button>
              </div>
            </div>
            <div class="questions" id="questionsDone" hidden>
              <h3>You have answered all the questions</h3>
              <p id="questionsDoneText"></p>
              <div class="actions">
                <button class="btn primary" id="finish" type="button">Open final report</button>
              </div>
            </div>
          </div>
          <div data-pane="waf:briefing">
            <p class="pane-lead">What the attacker is doing, what defenders must prove, and the business pressure in this phase.</p>
            <dl class="kv is-prose" id="briefingGrid"></dl>
          </div>
        </section>
        </div>

        <div class="page-section analyst-only waf-alert-page" data-page-section="attackmap">
        <section class="panel map-panel" id="mapPanel" data-view="attack">
          <div class="map-head">
            <div class="map-label">
              <h2>Attack Path</h2>
              <p class="small" id="mapCaption">SQLi traffic is probing the portal.</p>
            </div>
            <span class="map-status" id="attackBadge">Live exploit</span>
            <div class="segmented view-buttons" id="viewButtons" role="group" aria-label="Map view">
              <button type="button" data-view="attack" aria-pressed="true">Attack path</button>
              <button type="button" data-view="killchain" aria-pressed="false">Kill chain</button>
              <button type="button" data-view="data" aria-pressed="false">Data exposure</button>
            </div>
          </div>
          <div class="map-stage" id="mapStage">
            <canvas id="attackMap" aria-hidden="true"></canvas>
            <div class="map-nodes" id="mapNodes"></div>
          </div>
          <div class="map-info" aria-live="polite">
            <div class="node-inspector" id="nodeInspector"></div>
            <div class="killchain-detail" id="killchainDetail"></div>
            <p class="data-note">Estimated share of each data type within the attacker's reach.</p>
          </div>
        </section>
        </div>

        <div class="page-section analyst-only waf-alert-page" data-page-section="terminal">
        <section class="panel simulation-card">
          <h2>SOC Terminal</h2>
          <p class="small">Run simulated commands against the incident's logs and systems. Pick a command below to put it in the prompt, then press Run.</p>
          <div class="soc-terminal">
            <div class="terminal-output" id="socTerminalOutput"></div>
            <div class="terminal-input-row">
              <span>analyst@soc&gt;</span>
              <input id="socCommandInput" type="text" autocomplete="off" spellcheck="false" placeholder="Type a command, for example help" aria-label="Terminal command">
              <button class="btn primary" id="socCommandRun" type="button">Run</button>
            </div>
          </div>
          <dl class="command-groups" aria-label="Commands you can try">
            <div>
              <dt>Look</dt>
              <dd>
                <button class="query-chip" type="button" data-terminal-command="help">help</button>
                <button class="query-chip" type="button" data-terminal-command="timeline">timeline</button>
                <button class="query-chip" type="button" data-terminal-command="search ip 198.51.100.24">search ip 198.51.100.24</button>
                <button class="query-chip" type="button" data-terminal-command="search user admin">search user admin</button>
              </dd>
            </div>
            <div>
              <dt>Preserve</dt>
              <dd><button class="query-chip" type="button" data-terminal-command="snapshot db">snapshot db</button></dd>
            </div>
            <div>
              <dt>Contain</dt>
              <dd>
                <button class="query-chip" type="button" data-terminal-command="block sqli">block sqli</button>
                <button class="query-chip" type="button" data-terminal-command="block 198.51.100.24">block 198.51.100.24</button>
                <button class="query-chip" type="button" data-terminal-command="isolate web-01">isolate web-01</button>
              </dd>
            </div>
          </dl>
        </section>
        </div>`
  };
})();
