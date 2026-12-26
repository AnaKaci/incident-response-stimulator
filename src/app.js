
    const state = {
      scenarioId: "sql-injection",
      scenarioTitle: "SQL Injection Data Exposure",
      scenarioStarted: false,
      difficulty: "Intermediate",
      scenarioSeed: "sql-injection-2026-0812",
      playerKnowledge: { initialFacts: [], unknowns: [] },
      runtimeHypotheses: [],
      runtimeIocs: [],
      runtimeAssets: [],
      runtimeServices: [],
      runtimeTasks: [],
      hypothesisOverrides: {},
      siemQuery: "search src_ip=\"198.51.100.24\"",
      siemResults: null,
      selectedSiemEventId: null,
      evidenceRecords: {},
      customHypotheses: [],
      notificationHistory: [],
      phase: 0,
      selected: false,
      activeTab: "",
      activeEvent: 0,
      visualView: "attack",
      selectedNode: null,
      selectedKillStep: 0,
      checks: {},
      appliedRecs: {},
      loggedIn: false,
      selectedLoginRole: null,
      user: null,
      role: "SOC Analyst",
      wafAlertOpened: false,
      answeredMessages: {},
      selectedEvidence: {},
      collectedEvidence: {},
      selectedKillEvent: null,
      killAssignments: {},
      approvals: [],
      patchTested: false,
      patchDeployed: false,
      legalAnswer: "",
      selectedInbox: "",
      inboxStatuses: {},
      selectedEvidenceRow: null,
      objectiveStep: 0,
      objectiveSeen: {},
      pendingMetricDelta: {},
      reportReadiness: 0,
      attackerProgress: 0,
      stageIndex: 0,
      attackerHold: 0,
      paused: false,
      demoSpeed: 1,
      serviceHealth: 100,
      detectedTime: null,
      containmentTime: null,
      elapsedSeconds: 0,
      recordsExposed: null,
      incidentClock: {
        detectedAt: null,
        acknowledgedAt: null,
        escalatedAt: null,
        containedAt: null,
        recoveredAt: null,
        closedAt: null
      },
      handoffs: {
        commander: { version: 0, updatedAt: null, summary: "No SOC handoff yet." },
        appsec: { version: 0, updatedAt: null, summary: "No remediation handoff yet." },
        legal: { version: 0, updatedAt: null, summary: "No legal handoff yet." }
      },
      handoffViews: { commander: 0, appsec: 0, legal: 0 },
      injectsSeen: {},
      supportComplaints: 0,
      monitoringStableSince: null,
      recoveryAuthorized: false,
      terminalLines: ["SOC TERMINAL READY", "type 'help' to list commands"],
      liveTick: 0,
      score: 0,
      risk: 44,
      evidence: 0,
      loss: 0,
      history: [],
      actionTimeline: [
        { time: "09:12", actor: "System", action: "WAF alert received for customer-portal-prod" }
      ],
      evidenceNotes: {}
      ,
      commanderAccepted: false,
      commandDecision: null,
      commandComms: {}
      ,
      commanderSlaBreached: false,
      commandSeconds: 0,
      appsecHandoffAccepted: false,
      appsecBaselineRun: false,
      appsecExploitReproduced: false,
      appsecTraceInspected: false,
      appsecRootCauseConfirmed: false,
      appsecSelectedPatch: "",
      appsecPatchApplied: false,
      appsecDeploymentRequested: false,
      legalHandoffAccepted: false,
      legalDataClasses: {},
      legalExposureSaved: false,
      legalBreachStatus: "PENDING",
      legalRiskLevel: "PENDING",
      legalAuthorityNotification: "PENDING",
      legalSubjectNotification: "PENDING",
      legalRationale: "",
      legalDraft: "",
      legalDecisionRecorded: false,
      legalClockStartedAt: null,
      legalComms: {},
      ...freshAssessment()
    };

    function hydrateRolePartials() {
      const partials = window.SimulatorRolePartials || {};
      document.querySelectorAll("[data-role-partial]").forEach(slot => {
        const [role, section] = (slot.dataset.rolePartial || "").split(":");
        const html = partials[role]?.[section];
        if (typeof html !== "string") {
          slot.remove();
          return;
        }
        const template = document.createElement("template");
        template.innerHTML = html.trim();
        slot.replaceWith(template.content.cloneNode(true));
      });
    }

    hydrateRolePartials();
    window.PageViews.init();

    const $ = id => document.getElementById(id);
    const els = {
      clock: $("clock"),
      phaseTitle: $("phaseTitle"),
      phaseTags: $("phaseTags"),
      story: $("story"),
      choices: $("choices"),
      outcome: $("outcome"),
      feed: $("feed"),
      tabs: $("tabs"),
      evidenceExplain: $("evidenceExplain"),
      evidenceLog: $("evidenceLog"),
      translation: $("translation"),
      phases: $("phases"),
      inboxNavBtn: $("inboxNavBtn"),
      commandMetrics: $("commandMetrics"),
      next: $("next"),
      finish: $("finish"),
      restart: $("restart"),
      report: $("report"),
      loginPanel: $("loginPanel"),
      attackerProgressMetric: $("attackerProgressMetric"),
      risk: $("risk"),
      evidence: $("evidence"),
      loss: $("loss"),
      assetsAffected: $("assetsAffected"),
      recordsExposed: $("recordsExposed"),
      riskBar: $("riskBar"),
      evidenceBar: $("evidenceBar"),
      mttdMetric: $("mttdMetric"),
      mttcMetric: $("mttcMetric"),
      serviceHealthMetric: $("serviceHealthMetric"),
      serviceHealthBar: $("serviceHealthBar"),
      incidentTimer: $("incidentTimer"),
      attackerStage: $("attackerStage"),
      socTerminalOutput: $("socTerminalOutput"),
      socCommandInput: $("socCommandInput"),
      socCommandRun: $("socCommandRun"),
      objectiveTitle: $("objectiveTitle"),
      objectiveText: $("objectiveText"),
      missionBar: $("missionBar"),
      missionJourney: $("missionJourney"),
      missionSteps: $("missionSteps"),
      ctfToggle: $("ctfToggle"),
      evidenceLogRows: $("evidenceLogRows"),
      eventInspector: $("eventInspector"),
      collectedEvidenceList: $("collectedEvidenceList"),
      toastStack: $("toastStack"),
      mapCaption: $("mapCaption"),
      attackBadge: $("attackBadge"),
      flagTerminal: $("flagTerminal"),
      miniTerminal: $("miniTerminal"),
      eventDetail: $("eventDetail"),
      investigationGrid: $("investigationGrid"),
      investigationNote: $("investigationNote"),
      briefingGrid: $("briefingGrid"),
      statusLights: $("statusLights"),
      impactHeat: $("impactHeat"),
      aiAnswer: $("aiAnswer"),
      promptRow: $("promptRow"),
      recommendations: $("recommendations"),
      aiStream: $("aiStream"),
      tickerTrack: $("tickerTrack"),
      confidenceRows: $("confidenceRows"),
      evidenceTimeline: $("evidenceTimeline"),
      evidenceTimelineTitle: $("evidenceTimelineTitle"),
      evidenceGameTitle: $("evidenceGameTitle"),
      evidenceGameIntro: $("evidenceGameIntro"),
      killLabDetail: $("killLabDetail"),
      killSimText: $("killSimText"),
      phaseRealScene: $("phaseRealScene"),
      phaseVisualTitle: $("phaseVisualTitle"),
      phaseVisualMetric: $("phaseVisualMetric"),
      livePacket: $("livePacket"),
      liveSiem: $("liveSiem"),
      liveDb: $("liveDb"),
      liveResponder: $("liveResponder"),
      livePacketLabel: $("livePacketLabel"),
      liveSiemLabel: $("liveSiemLabel"),
      liveDbLabel: $("liveDbLabel"),
      liveResponderLabel: $("liveResponderLabel"),
      roleGrid: $("roleGrid"),
      roleBrief: $("roleBrief"),
      commsGrid: $("commsGrid"),
      evidencePicker: $("evidencePicker"),
      reportReadiness: $("reportReadiness"),
      reportChecklist: $("reportChecklist"),
      reportPreview: $("reportPreview"),
      generatedReport: $("generatedReport"),
      generateReportBtn: $("generateReportBtn"),
      closeIncidentBtn: $("closeIncidentBtn"),
      socInbox: $("socInbox"),
      warRoomNavBtn: $("warRoomNavBtn"),
      reportBuilderNavBtn: $("reportBuilderNavBtn"),
      aiPanelTitle: $("aiPanelTitle"),
      reportBuilderTitle: $("reportBuilderTitle"),
      reportBuilderIntro: $("reportBuilderIntro"),
      inboxTitle: $("inboxTitle"),
      inboxIntro: $("inboxIntro"),
      killGameEvents: $("killGameEvents"),
      killGameBuckets: $("killGameBuckets"),
      killGameStatus: $("killGameStatus"),
      appsecCode: $("appsecCode"),
      appsecTests: $("appsecTests"),
      appsecMetrics: $("appsecMetrics"),
      phasePanelTitle: $("phasePanelTitle"),
      appsecHandoff: $("appsecHandoff"),
      appsecRepro: $("appsecRepro"),
      appsecWarRoomSummary: $("appsecWarRoomSummary"),
      runBaselineBtn: $("runBaselineBtn"),
      runExploitBtn: $("runExploitBtn"),
      confirmRootCauseBtn: $("confirmRootCauseBtn"),
      patchBuilder: $("patchBuilder"),
      applyPatchBtn: $("applyPatchBtn"),
      deploymentPackage: $("deploymentPackage"),
      inspectCodeBtn: $("inspectCodeBtn"),
      testPatchBtn: $("testPatchBtn"),
      deployPatchBtn: $("deployPatchBtn"),
      regClock: $("regClock"),
      legalFacts: $("legalFacts"),
      legalDecision: $("legalDecision"),
      complianceMetrics: $("complianceMetrics"),
      legalHandoff: $("legalHandoff"),
      acceptAppsecHandoffBtn: $("acceptAppsecHandoffBtn"),
      acceptLegalHandoffBtn: $("acceptLegalHandoffBtn"),
      dataClassificationGrid: $("dataClassificationGrid"),
      exposureAssessment: $("exposureAssessment"),
      saveExposureBtn: $("saveExposureBtn"),
      notificationDecision: $("notificationDecision"),
      legalRationale: $("legalRationale"),
      recordLegalDecisionBtn: $("recordLegalDecisionBtn"),
      notificationCenter: $("notificationCenter"),
      approvalQueue: $("approvalQueue"),
      requestIsolationBtn: $("requestIsolationBtn"),
      requestLegalBtn: $("requestLegalBtn"),
      eventDrawer: $("eventDrawer"),
      contextMenu: $("contextMenu"),
      recentActions: $("recentActions"),
      pauseSimulationBtn: $("pauseSimulationBtn"),
      saveExerciseBtn: $("saveExerciseBtn"),
      resumeExerciseBtn: $("resumeExerciseBtn"),
      demoSpeedSelect: $("demoSpeedSelect"),
      scenarioCatalog: $("scenarioCatalog"),
      scenarioDifficulty: $("scenarioDifficulty"),
      difficultyNote: $("difficultyNote"),
      scenarioUpcoming: $("scenarioUpcoming"),
      scenarioUpcomingPanel: $("scenarioUpcomingPanel"),
      scenarioNavBtn: $("scenarioNavBtn"),
      siemQueryForm: $("siemQueryForm"),
      siemQueryInput: $("siemQueryInput"),
      siemTelemetryCount: $("siemTelemetryCount"),
      queryExamples: $("queryExamples"),
      siemSummary: $("siemSummary"),
      siemTable: $("siemTable"),
      hypothesisGrid: $("hypothesisGrid"),
      knowledgeBadge: $("knowledgeBadge"),
      hypothesisForm: $("hypothesisForm"),
      newHypothesisTitle: $("newHypothesisTitle"),
      serviceHealthGrid: $("serviceHealthGrid"),
      containmentActionGrid: $("containmentActionGrid"),
      assetStateGrid: $("assetStateGrid"),
      incidentTaskList: $("incidentTaskList"),
      toolChain: $("toolChain"),
      viewButtons: $("viewButtons"),
      nodeInspector: $("nodeInspector"),
      killchainDetail: $("killchainDetail"),
      commanderDecisionTitle: $("commanderDecisionTitle"),
      commanderSituation: $("commanderSituation"),
      commanderDecisionActions: $("commanderDecisionActions"),
      stakeholderStatus: $("stakeholderStatus"),
      commanderDecisionLog: $("commanderDecisionLog"),
      commanderAttackSummary: $("commanderAttackSummary"),
      commanderBriefings: $("commanderBriefings"),
      commanderBusinessImpact: $("commanderBusinessImpact")
    };

    // ---- Rendering helpers ----

    // Replace an element's content only when it really changed. The live tick re-renders every few
    // seconds; skipping unchanged HTML keeps keyboard focus and open details where the student left them.
    // Returns true when the content was replaced, so listeners are attached once.
    const htmlCache = new WeakMap();
    function setHTML(element, html) {
      if (!element || htmlCache.get(element) === html) return false;
      const open = new Set([...element.querySelectorAll("details[open][data-key]")].map(item => item.dataset.key));
      element.innerHTML = html;
      htmlCache.set(element, html);
      element.querySelectorAll("details[data-key]").forEach(item => { if (open.has(item.dataset.key)) item.open = true; });
      return true;
    }

    function setText(element, text) {
      if (element && element.textContent !== text) element.textContent = text;
    }

    // Label and value rows for a <dl class="kv">.
    function kvRows(rows) {
      return rows.map(([label, value]) => `<div><dt>${label}</dt><dd>${value}</dd></div>`).join("");
    }

    // One line of a log: the time, then what happened.
    function entryRow(time, text, tag = "p") {
      return `<${tag} class="entry"><time>${time}</time><span>${text}</span></${tag}>`;
    }

    // Statuses are stored in capitals ("NOT STARTED"); in running interface text they read as a sentence.
    const ACRONYMS = ["SLA", "SOC", "SQL", "WAF", "DB", "IP", "CTO", "DPO", "EST."];
    function calm(value) {
      const text = String(value).replace(/\s*✓\s*$/, "");
      const words = text.split(" ");
      if (!/[A-Z]{3}/.test(text) || !words.every(word => /^[A-Z/.,\-–]+$/.test(word) || /^[\d,.:%]+$/.test(word))) return text;
      const lower = words.map(word => ACRONYMS.includes(word) && word !== "EST." ? word : word.toLowerCase()).join(" ");
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    }

    // Situation values: grey while nothing is established, amber while it is being worked on.
    function statusTone(value) {
      if (/^(unknown|unconfirmed|not |0 \/|--)/i.test(value)) return "quiet";
      if (/^(under (assessment|review)|in progress|pending|suspected|partial|likely|potential)/i.test(value)) return "warn";
      return "";
    }

    // The Situation panel: four rows up front, the rest folded under "More metrics".
    // Cells are built once and then only updated, so ticking clocks never rebuild the panel.
    function renderFigures(container, items) {
      if (!container) return;
      const labels = items.map(item => item[0]).join("|");
      if (container.dataset.figures !== labels) {
        const cells = list => list.map(item => `<div><dt>${item[0]}</dt><dd></dd></div>`).join("");
        container.dataset.figures = labels;
        container.innerHTML = `<dl class="figures">${cells(items.slice(0, 4))}</dl>
          ${items.length > 4 ? `<details class="more"><summary>More metrics</summary><dl class="figures">${cells(items.slice(4))}</dl></details>` : ""}`;
      }
      container.querySelectorAll("dd").forEach((cell, index) => {
        const [, value, tone = statusTone(value)] = items[index];
        setText(cell, calm(value));
        cell.className = tone ? `is-${tone}` : "";
      });
    }

    // A step-by-step workspace (AppSec, Legal). Steps are { view, label, done, open, locked },
    // where "locked" says what has to happen before the step opens.
    function currentStep(steps) {
      return steps.find(step => !step.done) || steps[steps.length - 1];
    }

    function renderStepFlow(name, steps) {
      const now = currentStep(steps);
      steps.forEach(step => {
        window.PageViews.mark(name, step.view, { status: step.done ? "done" : !step.open ? "locked" : step === now ? "current" : "open" });
        const pane = document.querySelector(`[data-pane="${name}:${step.view}"]`);
        if (pane) pane.classList.toggle("is-locked", !step.open);
      });
      const at = steps.findIndex(step => step.view === window.PageViews.current(name));
      const step = steps[at];
      const foot = document.querySelector(`[data-step-foot="${name}"]`);
      if (!step || !foot) return;
      let html = "";
      let goTo = null;
      if (!step.open) {
        goTo = now;
        html = `<p>${step.locked}</p>${now !== step ? `<button class="btn" type="button">Go to ${now.label}</button>` : ""}`;
      } else if (step.done && steps[at + 1]) {
        goTo = steps[at + 1];
        html = `<p>This step is done.</p><button class="btn primary" type="button">Continue to ${goTo.label}</button>`;
      }
      if (setHTML(foot, html)) {
        const button = foot.querySelector("button");
        if (button) button.addEventListener("click", () => window.PageViews.show(name, goTo.view, { focus: true }));
      }
      foot.hidden = !html;
    }

    let savedSearches = [
      ["The alert's source address", 'search src_ip="198.51.100.24"'],
      ["All WAF alerts", "WAFLogs | sort timestamp asc"],
      ["Largest database reads", "DatabaseLogs | sort records_read desc | take 10"],
      ["Sign-ins as admin", 'AuthLogs | where username == "admin"'],
      ["Requests by status", "HTTPLogs | summarize count by status_code"]
    ];
    const defaultSiemFields = ["timestamp", "source", "hostname", "src_ip", "username", "event_type", "action", "severity", "summary"];
    let siemOnlyNotable = null;
    let openThread = null;

    const nodeInfo = {
      attacker: ["Attacker", "External source sending SQLi payloads and probing export paths."],
      waf: ["WAF", "Can detect, block, or rate-limit exploit patterns before they hit the app."],
      app: ["Web App", "The vulnerable customer endpoint that turns user input into SQL."],
      db: ["Database", "Contains customer data and audit logs needed for scope analysis."],
      soc: ["SOC", "Coordinates triage, evidence, containment, and monitoring."],
      legal: ["Legal", "Determines notification obligations from confirmed incident facts."]
    };

    let investigations = [
      { id: "ioc", label: "Hunt IoCs", desc: "Search IP, payload, user-agent, and session IDs.", score: 4, risk: -3, evidence: 7, note: "IoC hunt completed. Evidence quality improved and uncertainty dropped." },
      { id: "snapshot", label: "Snapshot logs", desc: "Preserve WAF, HTTP, DB, and IAM records.", score: 5, risk: -1, evidence: 9, note: "Logs preserved. Chain of custody is stronger." },
      { id: "owner", label: "Assign owners", desc: "SOC, engineering, legal, and business owner aligned.", score: 4, risk: -4, evidence: 3, note: "Owners assigned. Response speed and coordination improved." }
    ];

    const flowNames = ["Detect", "Scope", "Contain", "Recover", "Report"];
    const attackerStages = ["RECON", "RECONNAISSANCE", "INITIAL ACCESS", "EXECUTION", "PERSISTENCE", "PRIVILEGE ESCALATION", "DEFENSE EVASION", "CREDENTIAL ACCESS", "DISCOVERY", "LATERAL MOVEMENT", "COLLECTION", "COMMAND AND CONTROL", "EXFILTRATION", "IMPACT", "EXPLOITATION", "DATA ACCESS", "CONTAINMENT", "REMEDIATION", "RECOVERY", "CLOSED"];

    let evidenceGameRows = [
      { id: "E-001", source: "HTTP", suspicious: false, confidence: "Low", ip: "198.51.100.24", time: "09:10:21", sourceHost: "web-prod-01", text: "09:10:21 GET /customers?id=12 200", details: "Normal customer lookup. Useful as baseline but not proof of exploitation." },
      { id: "E-002", source: "HTTP", suspicious: false, confidence: "Low", ip: "203.0.113.8", time: "09:10:25", sourceHost: "web-prod-01", text: "09:10:25 GET /customers?id=13 200", details: "Normal response from a different address. Helps compare response size." },
      { id: "E-003", source: "HTTP", suspicious: true, confidence: "High", ip: "198.51.100.24", time: "09:10:28", sourceHost: "web-prod-01", text: "09:10:28 GET /customers?id=12 UNION SELECT email,password_hash FROM users--", details: "Exploit payload returned HTTP 200 with response bytes 48,212, far above baseline." },
      { id: "E-004", source: "WAF", suspicious: true, confidence: "Medium", ip: "198.51.100.24", time: "09:10:35", sourceHost: "edge-waf-02", text: "09:10:35 SQLI_GENERIC_17 source=198.51.100.24 confidence=63%", details: "Signature matched UNION SELECT, comment marker, and customer endpoint path." },
      { id: "E-005", source: "DB", suspicious: true, confidence: "High", ip: "198.51.100.24", time: "09:11:44", sourceHost: "db-prod-01", text: "09:11:44 web_portal_ro accessed users records=247", details: "DB audit confirms unauthorized access to 247 customer records through the web role. External exfiltration is not established." },
      { id: "E-006", source: "IAM", suspicious: true, confidence: "Medium", ip: "198.51.100.24", time: "09:27:08", sourceHost: "iam-prod", text: "09:27:08 admin login FAILED from new ASN after hash access", details: "The login failed, so this shows an attempt to use the stolen hashes. It does not prove the admin account was compromised." },
      { id: "E-007", source: "Support", suspicious: true, confidence: "Medium", ip: "n/a", time: "09:19:33", sourceHost: "support-desk", text: "09:19:33 customer reports seeing another customer's profile data", details: "Customer report creates business impact, but technical correlation is still required." },
      { id: "E-008", source: "Support", suspicious: true, confidence: "Medium", ip: "n/a", time: "09:19:22", sourceHost: "support-queue", text: "09:19:22 customers report seeing another customer's profile data", details: "Customer-impact signal. Confirms unauthorized access risk, but does not establish external exfiltration." }
    ];

    let inboxAlerts = [
      { id: "waf", sev: "HIGH", title: "Possible SQL Injection", asset: "customer-portal-prod", real: true, sourceIp: "198.51.100.24", destination: "web-prod-01 / /customers", rule: "WAF SQLI_GENERIC_17", timestamp: "09:10:35", request: "GET /customers?id=12 UNION SELECT email,password_hash FROM users--", related: ["17 HTTP requests", "247 customer records accessed", "DB-8841 rows=247", "response bytes +420%"], detail: "Response size +420%. DB read anomaly 76 sec after the payload. Source 198.51.100.24. External exfiltration is not established." },
      { id: "travel", sev: "MEDIUM", title: "Impossible travel", asset: "finance-admin", real: false, sourceIp: "203.0.113.44", destination: "idp-prod / finance-admin", rule: "IAM_TRAVEL_04", timestamp: "09:11:31", request: "SAML login from new VPN egress", related: ["Tirana to Frankfurt", "11 minutes", "no customer portal session", "no DB anomaly"], detail: "Tirana to Frankfurt in 11 minutes. Known corporate VPN: unknown. No DB anomaly linked." },
      { id: "powershell", sev: "LOW", title: "PowerShell execution", asset: "workstation-23", real: false, sourceIp: "10.18.42.23", destination: "workstation-23", rule: "EDR_SCRIPT_12", timestamp: "09:09:48", request: "powershell.exe -File inventory.ps1", related: ["signed script", "IT change window", "software-deploy.exe parent", "no lateral movement"], detail: "Signed inventory script, IT change window active, parent process software-deploy.exe." },
      { id: "dns", sev: "MEDIUM", title: "Suspicious DNS", asset: "marketing-laptop", real: false, sourceIp: "10.44.8.91", destination: "tracking-cdn.example", rule: "DNS_VOLUME_09", timestamp: "09:15:12", request: "high-volume DNS to tracking CDN", related: ["browser process", "ad campaign active", "no privileged access", "not linked to portal"], detail: "High DNS volume to tracking CDN. Asset has no customer portal session or privileged access." }
    ];

    // Everything that belongs to one scenario. The pages below read the running one through activeCase;
    // a scenario without its own version of a text or function gets the SQL injection one.
    const sqlInjectionCase = {
      id: "sql-injection",
      incidentId: "INC-2026-0812",
      lesson: sqlInjectionLesson,
      story: sqlInjectionStory,
      questionnaire: true,
      target: "customer-portal-prod",
      system: "Customer portal",
      exposedData: "Customer records",
      firstQuery: 'search src_ip="198.51.100.24"',
      attackerIp: "198.51.100.24",
      alertId: "waf",
      keyRecords: ["E-003", "E-004", "E-005"],
      keyRecordNames: "WAF, HTTP or DB",
      dataRecord: "E-005",
      impactRecords: ["E-005", "E-007", "E-008"],
      records: 247,
      people: "247 confirmed",
      sources: { HTTPLogs: "HTTP", WAFLogs: "WAF", DatabaseLogs: "DB", AuthLogs: "IAM" },
      riskLevel: "MODERATE",
      technicalAppendix: "HTTP payload, WAF alert, DB audit and IAM events from SOC. Supporting material, not a legal conclusion.",
      recovery: ["Patch", "approved", "not approved"],
      preservation: ["No database snapshot", "Snapshot taken before containment", "Snapshot taken after containment changed the system"],
      deployed: { action: "patch_deployed", commander: "PATCH-204 approved; waiting for stable production monitoring window.", legal: "Remediation deployed; legal can include recovery status in disposition." },
      stable: { commander: "Post-deployment monitoring stable: SQLi attempts blocked, DB anomalies 0, service health normal.", log: "Monitoring window stable: SQLi attempts 14, successful exploitation 0, DB anomalies 0", toast: "Production monitoring window is stable." },
      blockers: { fix: "Exploit remediation not deployed", monitoring: "Production monitoring window not stable" },
      evidenceRows: evidenceGameRows, inboxAlerts, savedSearches, investigations
    };
    let activeCase = sqlInjectionCase;
    let lesson = activeCase.lesson;
    let phases = activeCase.story;

    function useCase(id) {
      activeCase = [phishingCase, ransomwareCase].find(item => item.id === id) || sqlInjectionCase;
      ({ lesson, story: phases, evidenceRows: evidenceGameRows, inboxAlerts, savedSearches, investigations } = activeCase);
      document.querySelectorAll("[data-case-only]").forEach(item => { item.hidden = item.dataset.caseOnly !== activeCase.id; });
      setText($("caseTarget"), activeCase.target);
      setText($("detectionAbout"), lesson.detection.about);
      setText($("detectionLead"), lesson.detection.lead);
      $("ruleQuery").placeholder = lesson.detection.placeholder;
      setText($("realCaseTitle"), `Real case: ${lesson.realCase.name}`);
      setText($("realCaseLead"), lesson.realCase.lead);
    }

    // The pages a role can open in the running scenario.
    const allowedPages = role => [...(activeCase.pages ? activeCase.pages[role] || ["scenarios"] : roleAccess[role].pages), "classes"];
    const opensIdle = page => page === "scenarios" || page === "classes";
    const alertStatus = () => state.inboxStatuses[activeCase.alertId];

    const killGameItems = [
      { id: "kg1", text: "GET /admin/export", phase: "Recon" },
      { id: "kg2", text: "UNION SELECT users", phase: "Exploit" },
      { id: "kg3", text: "users table queried", phase: "Enumerate" },
      { id: "kg4", text: "WAF rule set to block", phase: "Contain" },
      { id: "kg5", text: "scope report generated", phase: "Recover" }
    ];

    const killChainDetails = [
      ["Recon", "The attacker probes routes, parameters, and export paths to discover where input reaches SQL."],
      ["Exploit", "The attacker confirms SQL Injection with UNION SELECT and begins extracting fields."],
      ["Enumerate", "The attacker scans table names, row counts, and sensitive columns to increase impact."],
      ["Contain", "Defenders block payloads, rotate credentials, preserve evidence, and deploy a tested patch."],
      ["Recover", "Teams validate clean state, report scope, notify stakeholders, and add durable controls."]
    ];

    const killChainSims = [
      {
        text: "Recon is the quiet first stage. The attacker is not stealing data yet; they are learning routes, parameters, response shapes, and hidden export functions.",
        tools: [
          ["Proxy", "Capture /customers?id=12 and compare normal vs unusual responses."],
          ["Access logs", "Look for repeated parameter changes, 404 discovery, and admin path probing."],
          ["SIEM", "Correlate source IP, user-agent, and frequency before exploitation starts."]
        ]
      },
      {
        text: "Exploit is where the CTF flag becomes a real incident. The payload proves that user input can change the SQL query and expose data.",
        tools: [
          ["WAF", "Detect UNION SELECT, information_schema, comment markers, and stacked-query attempts."],
          ["DB audit", "Confirm table scans and unusual row counts from the web application role."],
          ["SOC ticket", "Open severity-high incident and preserve the first exploit timestamps."]
        ]
      },
      {
        text: "Enumeration expands impact. The attacker tries to discover table names, sensitive columns, row counts, and useful credentials.",
        tools: [
          ["Query logs", "Identify which tables and columns were accessed."],
          ["IAM", "Check whether service credentials were reused or rotated too slowly."],
          ["Data map", "Classify affected records: email, phone, password hashes, payment references."]
        ]
      },
      {
        text: "Containment must stop active exploitation without destroying evidence or causing unnecessary downtime.",
        tools: [
          ["WAF block", "Move verified SQLi rule from monitor to block mode."],
          ["Patch pipeline", "Deploy the tested fix with health monitoring."],
          ["Credential rotation", "Rotate web_portal_ro and reduce database permissions."]
        ]
      },
      {
        text: "Recovery proves that the system is clean and the organization learned. This is where the incident becomes a permanent security improvement.",
        tools: [
          ["Validation", "Confirm no payloads pass and no suspicious DB reads continue."],
          ["Report", "Document timeline, scope, impact, decisions, and unknowns."],
          ["Runbook", "Create response playbook, SAST rule, and future tabletop exercise."]
        ]
      }
    ];

    const promptLabels = {
      next: "What should we do next?",
      exec: "Explain this to executives",
      legal: "What does legal need?"
    };

    const roles = [
      ["SOC Analyst", "Prioritize alerts, preserve evidence, and build a timeline from signals."],
      ["Incident Commander", "Coordinate owners, decisions, business impact, and response tempo."],
      ["AppSec Engineer", "Validate root cause, patch safely, and prevent the vulnerability from returning."],
      ["Legal/Compliance", "Separate confirmed facts from assumptions and manage notification obligations."]
    ];

    const demoAccounts = {
      "maya.chen": {
        name: "Maya Chen",
        username: "maya.chen",
        role: "SOC Analyst",
        shift: "Morning",
        clearance: "IR-L2",
        accessLevel: "L2 Incident Response"
      },
      "commander": {
        name: "Arben K.",
        username: "commander",
        role: "Incident Commander",
        shift: "On-call",
        clearance: "IR-CMD",
        accessLevel: "Incident Command"
      },
      "appsec": {
        name: "Nora Patel",
        username: "appsec",
        role: "AppSec Engineer",
        shift: "Product Security",
        clearance: "APPSEC-L3",
        accessLevel: "Application Security"
      },
      "legal": {
        name: "Elira Hoxha",
        username: "legal",
        role: "Legal/Compliance",
        shift: "Compliance Desk",
        clearance: "GRC-L2",
        accessLevel: "Legal Review"
      }
    };

    const SESSION_KEY = "incident-response-simulator-session";

    const roleAccess = {
      "SOC Analyst": {
        home: "warroom",
        pages: ["scenarios", "warroom", "wafalert", "attackmap", "terminal", "inbox", "siem", "detection", "hypotheses", "assets", "evidence", "ai", "approvals", "reportbuilder", "realcase"],
        modules: ["Scenarios", "Dashboard", "WAF Alert", "Attack Map", "SOC Terminal", "SOC Inbox", "Mini SIEM", "Detection Lab", "Hypotheses", "Assets", "Evidence Center", "AI Copilot", "Approvals", "Report Builder", "Real Case"],
        console: ["access granted: SIEM, WAF, HTTP logs", "primary mission: validate alert and preserve evidence", "restricted: legal notification authority"]
      },
      "Incident Commander": {
        home: "warroom",
        pages: ["scenarios", "warroom", "inbox", "hypotheses", "assets", "comms", "approvals", "ai", "reportbuilder", "realcase"],
        modules: ["Scenarios", "Dashboard", "Incident Updates", "Hypotheses", "Assets", "Crisis Comms", "Approvals", "AI Command Advisor", "Executive Report", "Real Case"],
        console: ["access granted: status board, comms, business impact", "primary mission: coordinate owners and decisions", "restricted: raw credential material"]
      },
      "AppSec Engineer": {
        home: "warroom",
        pages: ["scenarios", "warroom", "appsec", "siem", "hypotheses", "assets", "evidence", "ai", "reportbuilder", "realcase"],
        modules: ["Scenarios", "Dashboard", "AppSec Workspace", "Mini SIEM", "Hypotheses", "Assets", "AppSec Evidence", "AI AppSec Assistant", "Remediation Report", "Real Case"],
        console: ["access granted: code trace, reproduction lab, patch pipeline, regression tests", "primary mission: reproduce, confirm root cause, remediate, and request deployment", "restricted: incident declaration, legal notification, executive containment authority"]
      },
      "Legal/Compliance": {
        home: "warroom",
        pages: ["scenarios", "warroom", "legal", "hypotheses", "assets", "comms", "evidence", "ai", "reportbuilder", "realcase"],
        modules: ["Scenarios", "Dashboard", "Legal Assessment", "Hypotheses", "Assets", "Communications Approval", "Compliance Evidence", "AI Legal Assistant", "Compliance Report", "Real Case"],
        console: ["access granted: incident facts, data categories, communication drafts", "primary mission: assess notification duties and document legal decision", "restricted: raw exploit tooling and production remediation"]
      }
    };

    const EXERCISE_SAVE_KEY = "incident-response-simulator-exercise";
    // Saved exercises are kept per signed-in account, so two people on one browser never mix.
    function exerciseKey() {
      const uid = window.SimAuth && window.SimAuth.user ? window.SimAuth.user.uid : "guest";
      return `${EXERCISE_SAVE_KEY}:${uid}`;
    }
    const simulationTools = window.IRSimulation || {};
    let scenarioRuntime = null;
    let scenarioCatalog = simulationTools.catalog || [];

    // The WAF alert questionnaire is answered once per account. Its answers and the final report
    // are kept apart from the exercise save, so restarting an exercise never clears them.
    let questionnaire = null;
    const questionnaireKey = () => exerciseKey().replace(EXERCISE_SAVE_KEY, "incident-response-simulator-questionnaire");
    const allAnswered = () => phases.every((phase, index) => state.history[index]);

    function saveQuestionnaire() {
      const store = () => {
        try { window.localStorage.setItem(questionnaireKey(), JSON.stringify(questionnaire)); } catch (error) { /* the account copy still works */ }
      };
      questionnaire.synced = false;
      store();
      const authApi = window.SimAuth;
      if (!authApi || !authApi.user) return;
      const uid = authApi.user.uid;
      const record = questionnaire;
      authApi.saveProfile({ questionnaire: JSON.stringify(record) }).then(() => {
        if (questionnaire !== record || authApi.user?.uid !== uid) return;
        record.synced = true;
        store();
      }).catch(() => { /* sent again at the next sign-in */ });
    }

    async function loadQuestionnaire() {
      let record = null;
      try { record = JSON.parse(window.localStorage.getItem(questionnaireKey()) || "null"); } catch (error) { record = null; }
      const isLocal = Boolean(record?.answers);
      if (!isLocal) {
        try { record = JSON.parse((await window.SimAuth.loadProfile())?.questionnaire || "null"); } catch (error) { record = null; }
      }
      return { record: record?.answers?.length === sqlInjectionStory.length ? record : null, resend: isLocal && !record.synced };
    }

    function completeQuestionnaire() {
      if (!activeCase.questionnaire) return;
      state.answersCarried = false;
      questionnaire = { completedAt: new Date().toISOString(), answers: state.history.slice(), report: buildReport() };
      saveQuestionnaire();
    }

    // A later exercise reuses the saved answers; its phases then move on with the objectives.
    function carryAnswers() {
      if (!activeCase.questionnaire) return;
      state.history = questionnaire.answers.slice();
      state.answersCarried = true;
      state.score += questionnaire.answers.reduce((sum, item) => sum + (item.score || 0), 0);
      state.phase = Math.min(state.objectiveStep || 0, phases.length - 1);
    }

    function renderQuestionnaire() {
      if (!activeCase.questionnaire) return;
      const done = Boolean(questionnaire);
      $("questions").hidden = done;
      $("questionsDone").hidden = !done;
      els.phaseTitle.textContent = done ? "WAF alert" : current().title;
      if (!done) return;
      if (state.role === "SOC Analyst" && state.scenarioStarted && !allAnswered()) carryAnswers();
      const date = new Date(questionnaire.completedAt).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
      $("questionsDoneText").textContent = `You finished on ${date}. Your answers are saved, so you won't be asked again. You can read them in the final report.`;
    }

    function openFinalReport() {
      // The run that was answered can still move on, so its report is rebuilt; later runs show the saved one.
      if (state.answersCarried) return showReport(questionnaire.report);
      showReport();
    }

    function saveSession(account) {
      try {
        const uid = window.SimAuth && window.SimAuth.user ? window.SimAuth.user.uid : null;
        window.localStorage.setItem(SESSION_KEY, JSON.stringify({ username: account.username, uid }));
      } catch (error) {
        // Training still works if storage is unavailable.
      }
    }

    function clearSavedSession() {
      try {
        window.localStorage.removeItem(SESSION_KEY);
      } catch (error) {
        // Nothing to clear when storage is unavailable.
      }
    }

    function restoreSavedSession() {
      try {
        const saved = JSON.parse(window.localStorage.getItem(SESSION_KEY) || "null");
        const account = saved?.username ? demoAccounts[saved.username] : null;
        // Only reopen a role that this same signed-in account picked; anyone else chooses again.
        const uid = window.SimAuth && window.SimAuth.user ? window.SimAuth.user.uid : null;
        if (!account || !uid || saved.uid !== uid) {
          clearSavedSession();
          return;
        }
        state.user = account;
        state.role = account.role;
        state.loggedIn = true;
        state.selectedLoginRole = null;
      } catch (error) {
        clearSavedSession();
      }
    }

    const comms = [
      ["cto", "urgent", "CTO", "Are customers exposed right now?", "Reply with current risk, confirmed facts, and next update time."],
      ["legal", "urgent", "Legal", "Do we have a reportable breach?", "Answer with data classes, confidence level, and unknowns."],
      ["support", "", "Support", "Customers are asking why profiles look wrong.", "Provide safe customer-facing wording and escalation path."],
      ["dev", "", "Engineering", "Patch is ready. Can we deploy?", "Approve only with evidence preserved, WAF plan, and health monitoring."]
    ];

    const reportEvidence = [
      ["http", "HTTP logs", "Shows exploit payload, source IP, route, and timestamps."],
      ["db", "DB audit", "Proves table scans and affected data classes."],
      ["waf", "WAF alert", "Confirms SQLi signatures and containment blocking."],
      ["iam", "IAM logs", "Shows service account use and credential rotation."],
      ["support", "Customer ticket", "Connects technical incident to real customer impact."],
      ["patch", "Patch diff", "Documents the fix in the code."]
    ];

    const phaseBriefings = [
      {
        attacker: "Testing SQLi payloads, enumerating tables, and learning which fields can be extracted.",
        defender: "Decide whether this is active exploitation, preserve first evidence, and assign an incident owner.",
        business: "Customer data may be involved, but the facts are still incomplete.",
        success: "Incident opened, evidence preserved, and no destructive changes made before triage."
      },
      {
        attacker: "Moving from proof-of-exploit to larger table scans and possible credential discovery.",
        defender: "Build a defensible scope from SIEM, DB audit, IAM, WAF, and customer reports.",
        business: "Legal and leadership need confidence: confirmed, likely, and unknown exposure.",
        success: "Clear timeline, affected data classes, related accounts, and confidence level."
      },
      {
        attacker: "Repeating payloads while the endpoint is still reachable and the WAF is not fully blocking.",
        defender: "Reduce active risk with WAF controls, credential rotation, and a tested application patch.",
        business: "The portal has active users, so containment must avoid unnecessary downtime.",
        success: "Exploit path blocked, patch deployed, service monitored, and evidence retained."
      },
      {
        attacker: "No longer passing SQLi payloads, but the organization still needs to close gaps.",
        defender: "Finalize timeline, scope, actions, and long-term controls.",
        business: "Executives need impact, obligations, recovery status, and prevention plan.",
        success: "Evidence-backed report, runbook, owners, and engineering security improvements."
      }
    ];

    function money(value) {
      if (value >= 1000000) return `€${(value / 1000000).toFixed(1)}M`;
      if (value >= 1000) return `€${Math.round(value / 1000)}k`;
      return `€${value}`;
    }

    function duration(value) {
      if (value === null || value === undefined) return "--";
      const minutes = Math.floor(value / 60).toString().padStart(2, "0");
      const seconds = Math.floor(value % 60).toString().padStart(2, "0");
      return `${minutes}:${seconds}`;
    }

    function durationBetween(start, end) {
      if (start === null || start === undefined || end === null || end === undefined) return "--";
      return duration(Math.max(0, end - start));
    }

    function clamp(value, min, max) {
      return Math.max(min, Math.min(max, value));
    }

    function current() {
      return phases[state.phase];
    }

    function typeText(element, text) {
      element.textContent = "";
      let i = 0;
      const step = () => {
        element.textContent = text.slice(0, i);
        i += 1;
        if (i <= text.length) window.setTimeout(step, 11);
      };
      step();
    }

    function incidentTime(offsetSeconds = state.elapsedSeconds) {
      const baseMinutes = 12 + Math.floor(offsetSeconds / 60);
      const hours = 9 + Math.floor(baseMinutes / 60);
      const minutes = baseMinutes % 60;
      return `${String(hours).padStart(2, "0")}:${String(minutes).padStart(2, "0")}`;
    }

    function logAction(action, actor = state.user ? state.user.name : state.role) {
      state.actionTimeline.push({ time: incidentTime(), actor, action });
      if (state.actionTimeline.length > 24) state.actionTimeline.shift();
      renderRecentActions();
    }

    function escapeHtml(value) {
      return simulationTools.escapeHTML ? simulationTools.escapeHTML(value) : String(value ?? "").replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        "\"": "&quot;",
        "'": "&#39;"
      })[char]);
    }

    function currentScenario() {
      return scenarioCatalog.find(item => item.id === state.scenarioId) || scenarioCatalog[0] || null;
    }

    function initializeScenarioRuntime(snapshot = null) {
      if (!simulationTools.createRuntime) return;
      scenarioRuntime = simulationTools.createRuntime(state.scenarioId, {
        difficulty: state.difficulty,
        seed: state.scenarioSeed,
        snapshot
      });
      syncRuntimeState();
    }

    function syncRuntimeState() {
      if (!scenarioRuntime) return null;
      const publicState = scenarioRuntime.getPublicState(state.collectedEvidence);
      state.scenarioTitle = publicState.scenario.title;
      state.playerKnowledge = publicState.playerKnowledge;
      state.runtimeHypotheses = publicState.hypotheses;
      state.runtimeIocs = publicState.iocs;
      state.runtimeAssets = publicState.assets;
      state.runtimeServices = publicState.services;
      state.runtimeTasks = publicState.tasks;
      state.evidenceRecords = { ...state.evidenceRecords, ...publicState.evidenceRecords };
      if (publicState.services.length) {
        const lowestHealth = Math.min(...publicState.services.map(item => Number(item.health ?? 100)));
        state.serviceHealth = clamp(Math.min(state.serviceHealth, lowestHealth), 0, 100);
      }
      return publicState;
    }

    function scenarioIntroText() {
      const scenario = currentScenario();
      if (!scenario) return "Select a scenario to begin the exercise.";
      return `${scenario.title}. Difficulty: ${state.difficulty}. Status: ${state.scenarioStarted ? "ACTIVE" : "NOT STARTED"}.`;
    }

    function renderScenarioSelection() {
      if (!els.scenarioCatalog) return;
      if (els.scenarioDifficulty) els.scenarioDifficulty.value = state.difficulty;
      const modes = simulationTools.difficultyModes || {};
      const mode = modes[state.difficulty] || modes.Intermediate || {};
      const roleScenarios = state.loggedIn
        ? scenarioCatalog.filter(scenario => (scenario.availableRoles || []).includes(state.role))
        : scenarioCatalog;
      if (els.difficultyNote) {
        const summary = state.difficulty === "Beginner" ? "Direct hints, fewer false positives, and more complete logs." : state.difficulty === "Intermediate" ? "Hints that depend on what you found, and some noise in the logs." : state.difficulty === "Advanced" ? "Minimal hints, incomplete logs, more competing alerts, and faster attacker pressure." : "No direct hints, misleading indicators, log gaps, clock skew, and anti-forensics.";
        els.difficultyNote.textContent = `${summary} ${Math.round((mode.falsePositiveRate || 0) * 100)}% false positives, ${Math.round((mode.logCompleteness || 0) * 100)}% complete logs, ${mode.attackerPressure || 1}x attacker pressure.`;
      }
      // Scenarios that can be played lead the page; the ones still being written are a short list below.
      els.scenarioCatalog.innerHTML = roleScenarios.filter(scenario => scenario.referenceImplementation).map(scenario => {
        const active = state.scenarioId === scenario.id && state.scenarioStarted;
        return `<article class="scenario-lead">
          <div>
            <h3>${escapeHtml(scenario.title)}</h3>
            <p>${escapeHtml(scenario.description)}</p>
            <div class="actions">
              <button class="btn primary" type="button" data-start-scenario="${escapeHtml(scenario.id)}">${active ? "Restart Exercise" : "Start Exercise"}</button>
              <button class="btn ghost" type="button" data-preview-scenario="${escapeHtml(scenario.id)}">Preview briefing</button>
            </div>
          </div>
          <dl class="kv">${kvRows([
            ["Category", escapeHtml(scenario.category)],
            ["Environment", escapeHtml(scenario.environment)],
            ["Complexity", escapeHtml(scenario.complexity || "guided exercise")],
            ["Roles", escapeHtml((scenario.availableRoles || []).join(", "))]
          ])}</dl>
        </article>`;
      }).join("");
      const upcoming = roleScenarios.filter(scenario => !scenario.referenceImplementation);
      if (els.scenarioUpcomingPanel) els.scenarioUpcomingPanel.hidden = !upcoming.length;
      if (els.scenarioUpcoming) {
        els.scenarioUpcoming.innerHTML = upcoming.map(scenario => `<li>
          <div class="line-text"><b>${escapeHtml(scenario.title)}</b><span>${escapeHtml(scenario.category)}</span></div>
          <button class="btn ghost" type="button" data-preview-scenario="${escapeHtml(scenario.id)}" aria-label="Preview ${escapeHtml(scenario.title)}">Preview</button>
        </li>`).join("");
      }
      document.querySelectorAll("[data-start-scenario]").forEach(button => {
        button.addEventListener("click", () => startScenario(button.dataset.startScenario));
      });
      document.querySelectorAll("#scenarioCatalog [data-preview-scenario], #scenarioUpcoming [data-preview-scenario]").forEach(button => {
        button.addEventListener("click", () => previewScenario(button.dataset.previewScenario));
      });
    }

    function startScenario(id) {
      const scenario = scenarioCatalog.find(item => item.id === id) || scenarioCatalog[0];
      if (!scenario) return;
      if (!scenario.referenceImplementation) {
        toast("Scenario seed", "This scenario is still a seed and can't be started yet.", "bad");
        return;
      }
      state.scenarioId = scenario.id;
      state.scenarioTitle = scenario.title;
      state.difficulty = els.scenarioDifficulty ? els.scenarioDifficulty.value : (scenario.difficulty || "Intermediate");
      state.scenarioSeed = scenario.seed || `${scenario.id}-seed`;
      state.scenarioStarted = true;
      useCase(scenario.id);
      initializeScenarioRuntime();
      restart();
      state.scenarioStarted = true;
      renderLogin();
      showPage(roleAccess[state.role].home);
      logAction(`Started scenario: ${scenario.title} (${state.difficulty})`, "Exercise Control");
      toast("Exercise started", `${scenario.title} is active at ${state.difficulty} difficulty.`);
      if (state.user) openRoleBriefing(state.user);
    }

    function previewScenario(id) {
      const scenario = scenarioCatalog.find(item => item.id === id);
      if (!scenario) return;
      openDrawer("Scenario Briefing", `<div class="report-section"><strong>${escapeHtml(scenario.title)}</strong><span>${escapeHtml(scenario.description)}</span></div>
        <div class="report-section"><strong>Category</strong><span>${escapeHtml(scenario.category)}</span></div>
        <div class="report-section"><strong>Environment</strong><span>${escapeHtml(scenario.environment)}</span></div>
        <div class="report-section"><strong>Available roles</strong><span>${escapeHtml((scenario.availableRoles || []).join(", "))}</span></div>
        <div class="report-section"><strong>Ground truth</strong><span>Hidden from responder interface. Available only to the simulation engine and instructor/debug paths.</span></div>`);
    }

    function renderSiem() {
      if (!els.siemTable || !scenarioRuntime) return;
      if (els.siemQueryInput) els.siemQueryInput.value = state.siemQuery;
      if (!state.siemResults) state.siemResults = scenarioRuntime.queryTelemetry(state.siemQuery);
      const publicState = syncRuntimeState();
      if (els.siemTelemetryCount) {
        const count = scenarioRuntime.getTelemetryCount ? scenarioRuntime.getTelemetryCount() : 0;
        els.siemTelemetryCount.textContent = `${count.toLocaleString()} synthetic events in this environment. Select a value in the table to search for it.`;
      }
      if (els.queryExamples && setHTML(els.queryExamples, savedSearches.map(([name, query]) => `<button class="query-chip" type="button" data-query-example="${escapeHtml(query)}" title="${escapeHtml(query)}" aria-pressed="${query === state.siemQuery}">${escapeHtml(name)}</button>`).join(""))) {
        els.queryExamples.querySelectorAll("[data-query-example]").forEach(button => button.addEventListener("click", () => {
          state.siemQuery = button.dataset.queryExample;
          runSiemQuery(state.siemQuery);
        }));
      }
      const result = state.siemResults;
      const rows = result.rows || [];
      const notable = rows.filter(row => ["MEDIUM", "HIGH", "CRITICAL"].includes(String(row.severity || "").toUpperCase()));
      // Lower difficulties open on the events worth reading; the harder ones start with everything.
      const canFilter = !result.aggregate && notable.length > 0 && notable.length < rows.length;
      const onlyNotable = canFilter && (siemOnlyNotable ?? ["Beginner", "Intermediate"].includes(state.difficulty));
      const shown = onlyNotable ? notable : rows;
      const total = Number(result.total || 0);
      if (setHTML($("queryHelp"), queryHelpHTML())) {
        $("queryHelp").querySelectorAll("[data-query-try]").forEach(button => button.addEventListener("click", () => runSiemQuery(button.dataset.queryTry)));
      }
      if (result.errors?.length) {
        els.siemSummary.innerHTML = `<h3>The SIEM can't read that query</h3><ul class="finding-list is-problem">${result.errors.map(item => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`;
        els.siemTable.innerHTML = "";
        return;
      }
      if (els.siemSummary) {
        // Beginners are told what a result means; from Intermediate up, students work it out.
        const discoveries = state.difficulty === "Beginner" ? result.discoveries || [] : [];
        els.siemSummary.innerHTML = `<div class="result-head">
            <h3>${total.toLocaleString()} matching ${total === 1 ? "event" : "events"}</h3>
            ${canFilter ? `<div class="segmented" role="group" aria-label="Events to show">
              <button type="button" data-siem-filter="notable" aria-pressed="${onlyNotable}">Medium and high (${notable.length})</button>
              <button type="button" data-siem-filter="all" aria-pressed="${!onlyNotable}">All (${rows.length.toLocaleString()})</button>
            </div>` : ""}
          </div>
          ${discoveries.length ? `<ul class="finding-list">${discoveries.map(item => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : total ? "" : `<p>Nothing matched. Check the spelling of the value, or use contains in place of ==.</p>`}
          ${result.hint ? `<p class="hint-line"><b>Tip</b> ${escapeHtml(result.hint)}</p>` : ""}`;
        els.siemSummary.querySelectorAll("[data-siem-filter]").forEach(button => button.addEventListener("click", () => {
          siemOnlyNotable = button.dataset.siemFilter === "notable";
          renderSiem();
        }));
      }
      if (result.aggregate) {
        els.siemTable.innerHTML = `<thead><tr><th>Value</th><th>Count</th></tr></thead><tbody>${result.aggregate.map(row => `<tr><td>${escapeHtml(row.value)}</td><td>${row.count}</td></tr>`).join("")}</tbody>`;
        return;
      }
      // A query that names its own columns ("project") keeps them; otherwise the table shows the six that tell the story.
      const columns = result.fields && result.fields.join() !== defaultSiemFields.join()
        ? result.fields.map(field => [field, row => formatSiemCell(row, field)])
        : [
            ["Time", row => formatSiemCell(row, "timestamp")],
            ["Severity", row => `<span class="sev is-${escapeHtml(String(row.severity || "low").toLowerCase())}">${escapeHtml(String(row.severity || "LOW").toLowerCase())}</span>`],
            ["What happened", row => escapeHtml(window.IRSimulation.describeEvent(row))],
            ["Log", row => escapeHtml(String(row.source || "").replace(/Logs$/, ""))],
            ["Source IP", row => formatSiemCell(row, "src_ip")],
            ["User", row => formatSiemCell(row, "username")]
          ];
      els.siemTable.innerHTML = `<thead><tr>${columns.map(([name]) => `<th scope="col">${escapeHtml(name)}</th>`).join("")}<th scope="col"><span class="sr-only">Action</span></th></tr></thead>
        <tbody>${shown.map(row => {
          const collected = row.evidenceId && state.collectedEvidence[row.evidenceId];
          return `<tr>
          ${columns.map(([, cell]) => `<td>${cell(row)}</td>`).join("")}
          <td><div class="row-actions"><button class="text-btn" type="button" data-siem-event="${escapeHtml(row.event_id)}">Inspect</button>${collected ? `<span class="in-case">In case file</span>` : state.ruledOut[row.event_id] ? `<span class="in-case is-out">Ruled out</span>` : `<button class="text-btn" type="button" data-siem-evidence="${escapeHtml(row.event_id)}" aria-label="Add ${escapeHtml(row.event_id)} to the case">Add to case</button>`}</div></td>
        </tr>`;
        }).join("")}</tbody>`;
      els.siemTable.querySelectorAll("[data-pivot-field]").forEach(button => button.addEventListener("click", () => pivotSiem(button.dataset.pivotField, button.dataset.pivotValue)));
      els.siemTable.querySelectorAll("[data-siem-evidence]").forEach(button => button.addEventListener("click", async () => {
        await addToCase(button.dataset.siemEvidence);
        renderSiem();
      }));
      els.siemTable.querySelectorAll("[data-siem-event]").forEach(button => button.addEventListener("click", () => inspectSiemEvent(button.dataset.siemEvent)));
      renderHypotheses();
      renderAssetsAndTasks();
      if (publicState) renderObjective();
    }

    function formatSiemCell(row, field) {
      const value = row[field] ?? row[field.replace(/[A-Z]/g, letter => `_${letter.toLowerCase()}`)] ?? "";
      const pivotable = ["src_ip", "username", "hostname", "session_id", "uri"].includes(field) && value && value !== "n/a";
      if (!pivotable) return escapeHtml(field === "timestamp" && value ? value.replace("2026-08-25T", "").replace("2026-08-24T", "Yesterday ").replace(".000Z", "Z") : value);
      return `<button class="pivot-link" type="button" data-pivot-field="${escapeHtml(field)}" data-pivot-value="${escapeHtml(value)}">${escapeHtml(value)}</button>`;
    }

    function queryHelpHTML() {
      const help = lesson.queryHelp;
      return `<p>Start with a log source, then add steps after a |. Each step works on what the one before it kept.</p>
        <dl class="kv is-prose">${help.steps.map(([label, query]) => `<div><dt>${label}</dt><dd class="query-try"><code>${escapeHtml(query)}</code><button class="text-btn" type="button" data-query-try="${escapeHtml(query)}" aria-label="Run the example: ${escapeHtml(label.toLowerCase())}">Run</button></dd></div>`).join("")}</dl>
        <h4>Fields you can use</h4>
        <dl class="kv is-prose">${help.fields.map(([source, fields]) => `<div><dt>${source}</dt><dd>${fields}</dd></div>`).join("")}<div><dt>Comparisons</dt><dd>${escapeHtml(help.compare)}</dd></div></dl>`;
    }

    // Evidence quality rises the first time a finding turns up, not every time the query is repeated.
    function countDiscoveries(result, each, max) {
      const fresh = result.discoveries.filter(item => !state.discoveriesSeen[item]);
      fresh.forEach(item => { state.discoveriesSeen[item] = true; });
      state.evidence = clamp(state.evidence + Math.min(max, fresh.length * each), 0, 100);
      return fresh;
    }

    function runSiemQuery(raw) {
      if (!scenarioRuntime) return;
      const query = String(raw || "").trim();
      state.siemQuery = query;
      state.siemResults = scenarioRuntime.queryTelemetry(query);
      const output = scenarioRuntime.formatTerminalResult({ ...state.siemResults, discoveries: [] });
      if (!state.siemResults.errors?.length) {
        state.terminalLines.push(`SIEM query completed: ${state.siemResults.total} matches`);
        state.terminalLines.push(output.split("\n").slice(0, 6).join("\n"));
      }
      const fresh = countDiscoveries(state.siemResults, 2, 6);
      if (fresh.length) {
        state.attackerHold = Math.max(state.attackerHold, 20);
        logAction("SIEM search returned events linked to the alert");
        if (state.difficulty === "Beginner") toast("SIEM finding", fresh[0]);
      }
      syncRuntimeState();
      renderTerminal();
      renderSiem();
      renderMetrics();
      renderHypotheses();
      renderReportBuilder();
    }

    // ----- Detection Lab: the student writes a rule, tests it on a practice log, then deploys it on new traffic -----
    function ruleResultHTML(result, unseen) {
      if (result.errors.length) return problemList("The rule can't run yet.", result.errors);
      const list = (title, rows) => rows.length ? `<h4>${title}</h4><ul class="line-list">${rows.map(row => `<li><div class="line-text"><b><code>${escapeHtml(lesson.detection.title(row))}</code></b><span>${escapeHtml(row.why)}</span></div></li>`).join("")}</ul>` : "";
      return `<h3>${unseen ? `On new ${lesson.detection.noun}s` : "On the practice log"}</h3>
        <dl class="signal-row"><div><dt>Attacks caught</dt><dd>${result.caught.length} of ${result.attacks}</dd></div><div><dt>False alarms</dt><dd>${result.falseAlarms.length} of ${result.normal} normal ${lesson.detection.noun}s</dd></div>${unseen ? `<div><dt>Best score so far</dt><dd>${state.rule.best.score} out of 100</dd></div>` : ""}</dl>
        ${list("Attacks it missed", result.missed)}${list(`Normal ${lesson.detection.noun}s it flagged`, result.falseAlarms)}
        ${!result.missed.length && !result.falseAlarms.length ? `<p>${unseen ? "It caught every attack and flagged nothing else." : `No misses and no false alarms here. The real test is ${lesson.detection.noun}s it has never seen.`}</p>` : ""}`;
    }

    function renderDetection() {
      const field = $("ruleQuery");
      if (!field) return;
      if (field.value !== state.rule.draft) field.value = state.rule.draft;
      const { last, draft, deploys } = state.rule;
      $("deployRuleBtn").disabled = !last || last.query !== draft.trim();
      setText($("deployRuleBtn"), deploys ? "Deploy again (15 points)" : "Deploy the rule");
      setHTML($("ruleResult"), last ? ruleResultHTML(runRule(last.query, last.set), last.set === "unseen") : "");
      setHTML($("practiceLog"), `<thead><tr>${lesson.detection.columns.map(([name]) => `<th scope="col">${name}</th>`).join("")}</tr></thead><tbody>${detectionRows("practice").map(row => `<tr>${lesson.detection.columns.map(([, field]) => `<td>${typeof row[field] === "number" ? row[field].toLocaleString("en-US") : field === "uri" ? `<code>${escapeHtml(row.uri)}</code>` : escapeHtml(row[field])}</td>`).join("")}</tr>`).join("")}</tbody>`);
    }

    function testRuleDraft() {
      const query = state.rule.draft.trim();
      const result = runRule(query, "practice");
      state.rule.last = result.errors.length ? null : { query, set: "practice" };
      renderDetection();
      if (result.errors.length) setHTML($("ruleResult"), ruleResultHTML(result, false));
    }

    function deployRuleDraft() {
      const query = state.rule.draft.trim();
      const result = deployRule(query);
      if (result.errors.length) return;
      state.rule.last = { query, set: "unseen" };
      logAction(`Detection rule deployed: ${result.caught.length} of ${result.attacks} attacks caught, ${result.falseAlarms.length} false alarms`);
      renderDetection();
      renderObjective();
    }

    function pivotSiem(field, value) {
      const query = `search ${field}="${value}"`;
      state.siemQuery = query;
      runSiemQuery(query);
    }

    function inspectSiemEvent(eventId) {
      const row = state.siemResults?.rows?.find(item => item.event_id === eventId);
      if (!row) return;
      const pivots = [["src_ip", "Source IP"], ["username", "User"], ["hostname", "Host"], ["session_id", "Session"]].filter(([field]) => row[field] && row[field] !== "n/a");
      openDrawer("SIEM Event", `<p>${escapeHtml(window.IRSimulation.describeEvent(row))}</p>
        <dl class="kv">${kvRows([["Event", escapeHtml(row.event_id)], ["Log source", escapeHtml(row.source)], ...pivots.map(([field, label]) => [label, `<button class="pivot-link" type="button" data-drawer-pivot="${field}">${escapeHtml(row[field])}</button>`])])}</dl>
        <details class="more"><summary>Raw event</summary><pre class="code-window">${escapeHtml(JSON.stringify(window.IRSimulation.publicRow(row), null, 2))}</pre></details>`);
      els.eventDrawer.querySelectorAll("[data-drawer-pivot]").forEach(button => button.addEventListener("click", () => {
        closeDrawer();
        pivotSiem(button.dataset.drawerPivot, row[button.dataset.drawerPivot]);
      }));
    }

    function renderHypotheses() {
      if (!els.hypothesisGrid) return;
      syncRuntimeState();
      const runtimeHypotheses = scenarioRuntime ? scenarioRuntime.evaluateHypotheses(state.collectedEvidence) : [];
      const custom = state.customHypotheses.map(item => ({
        ...item,
        calculatedConfidence: null,
        attachedEvidence: []
      }));
      const hypotheses = runtimeHypotheses.concat(custom);
      if (els.knowledgeBadge) els.knowledgeBadge.textContent = `${state.playerKnowledge.initialFacts.length} known facts, ${state.playerKnowledge.unknowns.length} unknowns`;
      const changed = setHTML(els.hypothesisGrid, hypotheses.map(hypothesis => {
        const call = state.hypothesisOverrides[hypothesis.id] || "";
        const records = hypothesis.attachedEvidence?.length || 0;
        const evidence = hypothesis.attachedEvidence?.length ? hypothesis.attachedEvidence.join(", ") : "No evidence attached";
        const contradictions = hypothesis.contradictions?.length ? hypothesis.contradictions.join("; ") : "None documented";
        const id = escapeHtml(hypothesis.id);
        return `<article class="hypothesis">
          <div class="hypothesis-main">
            <h3>${escapeHtml(hypothesis.title)}</h3>
            <p>${hypothesis.calculatedConfidence === null ? "Your own hypothesis. No record is linked to it." : `${records} of your collected records ${records === 1 ? "supports" : "support"} it`}</p>
          </div>
          <div class="hypothesis-confidence">
            ${hypothesis.calculatedConfidence === null ? "" : `<span><b>${hypothesis.calculatedConfidence}%</b> confidence</span>
            <div class="confidence-meter" aria-hidden="true"><span style="width:${hypothesis.calculatedConfidence}%"></span></div>`}
          </div>
          <label class="hypothesis-status">Your call
            <select data-hypothesis-status="${id}" aria-label="Your call on: ${escapeHtml(hypothesis.title)}">
              <option value="" ${call ? "" : "selected"} disabled>Choose a verdict</option>
              ${["Confirmed", "Likely", "Possible", "Unlikely", "Rejected", "Needs More Evidence"].map(status => `<option value="${status}" ${status === call ? "selected" : ""}>${status}</option>`).join("")}
            </select>
          </label>
          <details class="more" data-key="${id}">
            <summary>Evidence for and against</summary>
            <dl class="kv is-prose">${kvRows([["Supporting", escapeHtml(evidence)], ["Contradicting", escapeHtml(contradictions)]])}</dl>
          </details>
        </article>`;
      }).join(""));
      if (!changed) return;
      els.hypothesisGrid.querySelectorAll("[data-hypothesis-status]").forEach(select => select.addEventListener("change", () => {
        state.hypothesisOverrides[select.dataset.hypothesisStatus] = select.value;
        logAction(`Hypothesis updated: ${select.dataset.hypothesisStatus} -> ${select.value}`);
        renderHypotheses();
        renderObjective();
        els.hypothesisGrid.querySelector(`[data-hypothesis-status="${select.dataset.hypothesisStatus}"]`)?.focus();
        renderReportBuilder();
      }));
    }

    function addCustomHypothesis() {
      const title = (els.newHypothesisTitle?.value || "").trim();
      if (title.length < 8) {
        toast("Hypothesis too short", "Add a specific statement responders can prove or reject.", "bad");
        return;
      }
      const id = `HYP-CUSTOM-${String(state.customHypotheses.length + 1).padStart(2, "0")}`;
      state.customHypotheses.push({ id, title, status: "Needs More Evidence", baseConfidence: 12, supportingEvidence: [], confirmingEvidence: [], contradictions: [] });
      els.newHypothesisTitle.value = "";
      logAction(`Created hypothesis: ${title}`);
      renderHypotheses();
    }

    function renderAssetsAndTasks() {
      if (!els.assetStateGrid) return;
      syncRuntimeState();
      const statusCell = (value, good) => `<span class="state ${good ? "is-good" : "is-warn"}">${escapeHtml(value)}</span>`;
      setHTML(els.serviceHealthGrid, `<thead><tr><th scope="col">Service</th><th scope="col">Status</th><th scope="col">Business impact</th><th scope="col">Health</th></tr></thead>
        <tbody>${state.runtimeServices.map(service => `<tr>
          <th scope="row">${escapeHtml(service.name)}</th>
          <td>${statusCell(service.status, /healthy/i.test(service.status))}</td>
          <td>${escapeHtml(service.businessImpact || "Unknown")}</td>
          <td class="health-cell"><span>${Number(service.health ?? 100)}%</span><div class="bar ${Number(service.health ?? 100) >= 80 ? "good" : Number(service.health ?? 100) >= 50 ? "warn" : "bad"}" aria-hidden="true"><span style="width:${Number(service.health ?? 100)}%"></span></div></td>
        </tr>`).join("")}</tbody>`);
      if (setHTML(els.containmentActionGrid, (activeCase.containment ? activeCase.containment(state.role) : [
        ["waf_block", "Deploy scoped WAF block", "Stops known SQLi pattern with limited availability impact."],
        ["block_ip", "Block current source IP", "Fast but incomplete; attacker may switch infrastructure."],
        ["rotate_db_credential", "Rotate DB credential", "Cuts replay path; can break portal if app secret is not updated."],
        ["isolate_asset", state.role === "SOC Analyst" ? "Request portal isolation" : "Isolate customer portal", state.role === "SOC Analyst" ? "Takes the portal offline, so the Incident Commander has to approve it." : "Strong containment, high business impact and reduced live visibility."]
      ]).map(action => `<button class="option" type="button" data-runtime-action="${action[0]}"><strong>${action[1]}</strong><span>${action[2]}</span></button>`).join(""))) {
        els.containmentActionGrid.querySelectorAll("[data-runtime-action]").forEach(button => button.addEventListener("click", () => applyRuntimeAction(button.dataset.runtimeAction)));
      }
      setHTML(els.assetStateGrid, `<thead><tr><th scope="col">System</th><th scope="col">Criticality</th><th scope="col">Security</th><th scope="col">Running</th><th scope="col">Isolation</th><th scope="col">Logging</th><th scope="col">Sessions</th></tr></thead>
        <tbody>${state.runtimeAssets.map(asset => `<tr>
          <th scope="row">${escapeHtml(asset.name || asset.id)}<span>${escapeHtml(asset.type)}</span></th>
          <td>${escapeHtml(String(asset.criticality || "Unknown").toLowerCase())}</td>
          <td>${statusCell(asset.securityState, /^(healthy|secure|contained|monitoring|protected)/i.test(asset.securityState))}</td>
          <td>${statusCell(asset.operationalStatus, /healthy/i.test(asset.operationalStatus))}</td>
          <td>${escapeHtml(asset.isolation)}</td>
          <td>${escapeHtml(asset.logging)}</td>
          <td>${Number(asset.activeSessions || 0).toLocaleString()}</td>
        </tr>`).join("")}</tbody>`);
      const openTasks = state.runtimeTasks.filter(task => !["done", "cancelled"].includes(String(task.status || "").toLowerCase())).length;
      window.PageViews.mark("assets", "tasks", { count: openTasks });
      if (setHTML(els.incidentTaskList, state.runtimeTasks.map(task => `<li>
        <div class="line-text"><b>${escapeHtml(task.title)}</b><span>${escapeHtml(task.owner)}, ${escapeHtml(String(task.priority).toLowerCase())} priority, ${escapeHtml(String(task.phase).toLowerCase())}</span></div>
        <select data-task-status="${escapeHtml(task.id)}" aria-label="Status of ${escapeHtml(task.title)}">
          ${["Pending", "Active", "Blocked", "Done", "Cancelled"].map(status => `<option value="${status}" ${status.toLowerCase() === String(task.status || "").toLowerCase() ? "selected" : ""}>${status}</option>`).join("")}
        </select>
      </li>`).join(""))) {
        els.incidentTaskList.querySelectorAll("[data-task-status]").forEach(select => select.addEventListener("change", () => {
          if (scenarioRuntime) scenarioRuntime.updateTask(select.dataset.taskStatus, select.value, state.user ? state.user.name : state.role);
          logAction(`Task ${select.dataset.taskStatus} set to ${select.value}`);
          renderAssetsAndTasks();
        }));
      }
    }

    function applyRuntimeAction(action) {
      if (!scenarioRuntime) return;
      if (!["SOC Analyst", "Incident Commander"].includes(state.role)) return;
      // The Commander's containment is one decision, whichever page it is made on.
      if (action.startsWith("open_")) return showPage(action.slice(5));
      const decision = { waf_block: "targeted", block_ip: "blockip", isolate_asset: "isolate", contain_account: "targeted", password_only: "blockip", email_shutdown: "isolate", contain_servers: "targeted", supplier_only: "blockip", network_shutdown: "isolate" }[action];
      if (state.role === "Incident Commander" && decision) {
        applyCommanderDecision(decision);
        syncRuntimeState();
        renderAssetsAndTasks();
        return;
      }
      if (action === "isolate_asset") {
        requestPortalIsolation();
        return;
      }
      let runtimeEvents = [];
      if (action === "waf_block") {
        runtimeEvents = scenarioRuntime.recordDefenderAction("waf_block");
        state.risk = clamp(state.risk - 12, 0, 100);
        state.appliedRecs.contain = true;
        state.containmentTime = state.elapsedSeconds;
      }
      if (action === "block_ip") {
        runtimeEvents = scenarioRuntime.recordDefenderAction("block_ip", { ip: "198.51.100.24" });
        state.risk = clamp(state.risk - 4, 0, 100);
        state.attackerProgress = clamp(state.attackerProgress + 8, 0, 100);
      }
      if (action === "rotate_db_credential") {
        runtimeEvents = scenarioRuntime.recordDefenderAction("rotate_db_credential", { appSecretUpdated: false });
        state.risk = clamp(state.risk - 8, 0, 100);
        state.serviceHealth = clamp(state.serviceHealth - 18, 0, 100);
        state.loss += 18000;
      }
      runtimeEvents.forEach(applyRuntimeEvent);
      logAction(`Containment action executed: ${action}`);
      syncRuntimeState();
      renderAssetsAndTasks();
      renderMetrics();
      renderReportBuilder();
    }

    function applyRuntimeEvent(event) {
      if (!event) return;
      state.notificationHistory.push({ ...event, time: incidentTime() });
      logAction(event.message || event.title, "Attacker Engine");
      toast(event.title || "Simulation event", event.message || "Scenario state changed.", "event");
    }

    let lastCloudSaveAt = 0;

    function saveExerciseState(showToast = true, toCloud = true) {
      const payload = {
        savedAt: new Date().toISOString(),
        state: {
          scenarioId: state.scenarioId,
          scenarioTitle: state.scenarioTitle,
          scenarioStarted: state.scenarioStarted,
          difficulty: state.difficulty,
          scenarioSeed: state.scenarioSeed,
          phase: state.phase,
          selected: state.selected,
          activeTab: state.activeTab,
          checks: state.checks,
          appliedRecs: state.appliedRecs,
          role: state.role,
          wafAlertOpened: state.wafAlertOpened,
          answeredMessages: state.answeredMessages,
          selectedEvidence: state.selectedEvidence,
          collectedEvidence: state.collectedEvidence,
          evidenceRecords: state.evidenceRecords,
          hypothesisOverrides: state.hypothesisOverrides,
          customHypotheses: state.customHypotheses,
          approvals: state.approvals,
          patchTested: state.patchTested,
          patchDeployed: state.patchDeployed,
          inboxStatuses: state.inboxStatuses,
          objectiveStep: state.objectiveStep,
          reportReadiness: state.reportReadiness,
          attackerProgress: state.attackerProgress,
          serviceHealth: state.serviceHealth,
          detectedTime: state.detectedTime,
          containmentTime: state.containmentTime,
          elapsedSeconds: state.elapsedSeconds,
          recordsExposed: state.recordsExposed,
          incidentClock: state.incidentClock,
          handoffs: state.handoffs,
          handoffViews: state.handoffViews,
          injectsSeen: state.injectsSeen,
          terminalLines: state.terminalLines,
          score: state.score,
          risk: state.risk,
          evidence: state.evidence,
          loss: state.loss,
          history: state.history,
          answersCarried: state.answersCarried,
          actionTimeline: state.actionTimeline,
          evidenceNotes: state.evidenceNotes,
          commanderAccepted: state.commanderAccepted,
          commandDecision: state.commandDecision,
          commandComms: state.commandComms,
          appsecHandoffAccepted: state.appsecHandoffAccepted,
          appsecBaselineRun: state.appsecBaselineRun,
          appsecExploitReproduced: state.appsecExploitReproduced,
          appsecTraceInspected: state.appsecTraceInspected,
          appsecRootCauseConfirmed: state.appsecRootCauseConfirmed,
          appsecPatchApplied: state.appsecPatchApplied,
          appsecDeploymentRequested: state.appsecDeploymentRequested,
          legalHandoffAccepted: state.legalHandoffAccepted,
          legalDataClasses: state.legalDataClasses,
          legalExposureSaved: state.legalExposureSaved,
          legalDecisionRecorded: state.legalDecisionRecorded,
          legalComms: state.legalComms,
          legalBreachStatus: state.legalBreachStatus,
          legalRiskLevel: state.legalRiskLevel,
          legalAuthorityNotification: state.legalAuthorityNotification,
          legalSubjectNotification: state.legalSubjectNotification,
          legalRationale: state.legalRationale,
          legalDraft: state.legalDraft,
          legalClockStartedAt: state.legalClockStartedAt,
          appsecSelectedPatch: state.appsecSelectedPatch,
          commanderSlaBreached: state.commanderSlaBreached,
          commandSeconds: state.commandSeconds,
          monitoringStableSince: state.monitoringStableSince,
          recoveryAuthorized: state.recoveryAuthorized,
          supportComplaints: state.supportComplaints,
          stageIndex: state.stageIndex,
          objectiveSeen: state.objectiveSeen,
          paused: state.paused,
          ...Object.fromEntries(Object.keys(freshAssessment()).map(key => [key, state[key]]))
        },
        runtime: scenarioRuntime ? scenarioRuntime.serialize() : null
      };
      try {
        window.localStorage.setItem(exerciseKey(), JSON.stringify(payload));
      } catch (error) {
        // The account copy below still works without browser storage.
      }
      updateResumeButton();
      const authApi = window.SimAuth;
      if (authApi && authApi.user && toCloud) {
        lastCloudSaveAt = Date.now();
        window.Classroom?.share();
        authApi.saveProgress(payload)
          .then(() => { if (showToast) toast("Exercise saved", "Progress saved to your account."); })
          .catch(() => { if (showToast) toast("Saved on this device only", "Your account copy couldn't be saved. Try again in a moment.", "bad"); });
      } else if (showToast) {
        toast("Exercise saved", "Progress saved in this browser.");
      }
    }

    function updateResumeButton() {
      if (!els.resumeExerciseBtn) return;
      let hasSave = Boolean(window.SimAuth && window.SimAuth.user);
      try { hasSave = hasSave || Boolean(window.localStorage.getItem(exerciseKey())); } catch (error) { /* keep account state */ }
      els.resumeExerciseBtn.hidden = !hasSave;
    }

    async function resumeExerciseState() {
      let payload = null;
      let source = "this browser";
      const authApi = window.SimAuth;
      if (authApi && authApi.user) {
        try {
          payload = await authApi.loadProgress();
          if (payload) source = "your account";
        } catch (error) {
          toast("Couldn't reach your account", "Trying the copy saved in this browser.", "bad");
        }
      }
      try {
        if (!payload) payload = JSON.parse(window.localStorage.getItem(exerciseKey()) || "null");
      } catch (error) {
        payload = null;
      }
      applySavedExercise(payload, source);
    }

    function applySavedExercise(payload, source, quiet = false) {
      try {
        if (!payload?.state) {
          toast("No saved exercise", "Start and save an exercise first.", "bad");
          return;
        }
        Object.assign(state, freshAssessment(), payload.state);
        // Saves from before the answer checks had the correct patch selected from the start.
        if (!payload.state.attempts && !state.appsecPatchApplied) state.appsecSelectedPatch = "";
        // Older saves kept the "recorded" mark but lost the decision itself, so Legal can record it again.
        if (state.legalDecisionRecorded && !state.legalRationale) state.legalDecisionRecorded = false;
        if (els.legalRationale) els.legalRationale.value = state.legalRationale || state.legalDraft || "";
        state.paused = Boolean(payload.state.paused);
        if (els.pauseSimulationBtn) els.pauseSimulationBtn.textContent = state.paused ? "Resume simulation" : "Pause simulation";
        useCase(state.scenarioId);
        initializeScenarioRuntime(payload.runtime);
        state.scenarioStarted = true;
        state.answersCarried = Boolean(payload.state.answersCarried);
        if (state.role === "SOC Analyst") {
          if (activeCase.questionnaire && !questionnaire && allAnswered()) completeQuestionnaire();
          else if (activeCase.questionnaire && questionnaire && !allAnswered()) carryAnswers();
        }
        renderLogin();
        renderPhase();
        renderScenarioSelection();
        renderSiem();
        renderHypotheses();
        renderAssetsAndTasks();
        renderSocInbox();
        renderEvidenceGame();
        renderReportBuilder();
        if (quiet) return true;
        showPage(state.scenarioStarted ? roleAccess[state.role].home : "scenarios");
        toast("Exercise resumed", `${state.scenarioTitle} restored from ${source}.`);
        return true;
      } catch (error) {
        toast("Resume failed", "Saved exercise could not be parsed.", "bad");
      }
    }

    function socValidated() {
      return ["INVESTIGATING", "ESCALATED"].includes(alertStatus()) || activeCase.keyRecords.some(id => state.collectedEvidence[id]);
    }

    function socScoped() {
      return activeCase.keyRecords.every(id => state.collectedEvidence[id]);
    }

    // Once escalated, the alert stays escalated even if SOC opens it again.
    function socEscalated() {
      return alertStatus() === "ESCALATED" || state.incidentClock.escalatedAt !== null;
    }

    function commandReady() {
      return socScoped() && socEscalated() && state.approvals.some(item => item.owner === "Incident Commander" || item.type.includes("Portal") || item.type.includes("SQL"));
    }

    function appsecReady() {
      return Boolean(state.commandDecision && state.commandDecision !== "continue monitoring" && state.commandDecision !== "block source IP only");
    }

    function legalReady() {
      return socScoped() && (Boolean(state.commandDecision) || state.commandComms.legal || state.recordsExposed !== null);
    }

    function roleEngagementStatus(role) {
      if (role === "SOC Analyst") return "Active triage owner";
      if (role === "Incident Commander") return commandReady() ? "Command action required" : "Monitoring incident";
      if (role === "AppSec Engineer") return appsecReady() ? "Remediation handoff available" : "Standby - no active remediation assignment";
      if (role === "Legal/Compliance") return legalReady() ? "Legal handoff available" : "Monitoring - insufficient confirmed facts";
      return "Available";
    }

    function roleLandingDetails(role) {
      const map = {
        "SOC Analyst": {
          icon: "◉",
          title: "SOC Analyst",
          focus: "Investigation & Triage",
          summary: "Investigate alerts and build evidence.",
          status: "ACTIVE",
          statusClass: "active",
          briefing: "A HIGH-severity alert has been generated against the production customer portal. Determine whether the activity represents a real incident. Collect evidence before escalating.",
          objective: "Validate the suspicious WAF alert."
        },
        "Incident Commander": {
          icon: "◆",
          title: "Incident Commander",
          focus: "Command & Coordination",
          summary: "Coordinate response and make decisions.",
          status: commandReady() ? "ACTION REQUIRED" : "MONITORING",
          statusClass: commandReady() ? "active" : "monitoring",
          briefing: commandReady() ? "SOC has escalated an evidence-backed incident. Review confidence, business impact, containment choices, and stakeholder needs before authorizing action." : "You can monitor business health and request status updates. No command decision is required until SOC escalates confirmed evidence.",
          objective: commandReady() ? "Accept command and choose a containment path." : "Monitor the incident and keep decision context current."
        },
        "AppSec Engineer": {
          icon: "&lt;/&gt;",
          title: "AppSec Engineer",
          focus: "Application Security",
          summary: "Investigate and remediate the app.",
          status: appsecReady() ? "HANDOFF AVAILABLE" : "STANDBY",
          statusClass: appsecReady() ? "active" : "standby",
          briefing: appsecReady() ? "Commander has assigned AppSec to validate the vulnerable endpoint. Reproduce the exploit safely, confirm root cause, fix the code, and request deployment approval." : "You can review application ownership and public incident context. Remediation actions remain gated until Commander assigns AppSec.",
          objective: appsecReady() ? "Accept the remediation handoff." : "Review context without starting remediation prematurely."
        },
        "Legal/Compliance": {
          icon: "§",
          title: "Legal / Compliance",
          focus: "Legal & Regulatory Response",
          summary: "Assess data exposure and obligations.",
          status: legalReady() ? "HANDOFF AVAILABLE" : "MONITORING",
          statusClass: legalReady() ? "active" : "monitoring",
          briefing: legalReady() ? "Confirmed facts indicate possible personal-data involvement. Classify data, assess exposure, record rationale, and approve evidence-backed communications." : "You can monitor personal-data indicators and request confirmed facts. Breach conclusions remain gated until evidence supports them.",
          objective: legalReady() ? "Accept legal handoff and assess exposure." : "Monitor facts and avoid premature legal conclusions."
        }
      };
      if (activeCase.briefing) Object.assign(map["SOC Analyst"], { briefing: activeCase.briefing.soc, objective: activeCase.briefing.objective });
      return map[role] || map["SOC Analyst"];
    }

    function openRoleBriefing(account) {
      const details = roleLandingDetails(account.role);
      openDrawer(`Welcome, ${details.title}`, `
        <div class="report-section"><strong>Workspace</strong><span>${details.focus}</span></div>
        <div class="report-section"><strong>Scenario</strong><span>${activeCase.briefing ? activeCase.briefing.scenario : "INC-2026-0812 — Potential Web Exploitation against customer-portal-prod."}</span></div>
        <div class="report-section"><strong>Briefing</strong><span>${details.briefing}</span></div>
        <div class="report-section"><strong>Your first objective</strong><span>${details.objective}</span></div>
        <div class="actions"><button class="btn primary" id="startRoleBriefingBtn" type="button">${account.role === "SOC Analyst" ? "Start investigation" : "Enter workspace"}</button></div>`);
      $("startRoleBriefingBtn")?.addEventListener("click", () => closeDrawer());
    }

    function dataAccessStatus() {
      if (state.recordsExposed !== null || state.legalExposureSaved || state.legalDecisionRecorded) return String(activeCase.records);
      if (state.collectedEvidence[activeCase.dataRecord]) return `Up to ${activeCase.records}`;
      return "Unknown";
    }

    function workflowAttackStage() {
      if (state.incidentClock.closedAt !== null) return "CLOSED";
      if (state.recoveryAuthorized) return "RECOVERY";
      if (state.patchDeployed) return "REMEDIATION";
      if (scenarioRuntime) {
        const runtimeStage = scenarioRuntime.getPublicState(state.collectedEvidence).attacker?.stage;
        if (runtimeStage) return String(runtimeStage).toUpperCase();
      }
      if (state.reportReadiness >= 85 && state.patchDeployed && state.legalDecisionRecorded) return "CLOSED";
      if (state.patchDeployed) return "RECOVERY";
      if (state.appsecDeploymentRequested || state.patchTested) return "REMEDIATION";
      if (state.commandDecision || state.appliedRecs.contain || state.containmentTime !== null) return "CONTAINMENT";
      if (state.collectedEvidence["E-005"] || state.recordsExposed !== null) return "DATA ACCESS";
      if (state.collectedEvidence["E-003"] || state.collectedEvidence["E-004"] || alertStatus() === "INVESTIGATING") return "EXPLOITATION";
      if (alertStatus() === "ASSIGNED") return "INITIAL ACCESS";
      return "RECON";
    }

    function updateHandoff(target, summary) {
      const handoff = state.handoffs[target];
      if (!handoff) return;
      handoff.version += 1;
      handoff.updatedAt = state.elapsedSeconds;
      handoff.summary = summary;
    }

    function handoffLine(target) {
      const handoff = state.handoffs[target];
      if (!handoff || !handoff.version) return "No active handoff";
      const stale = state.handoffViews[target] < handoff.version;
      return `Handoff v${handoff.version} — ${handoff.summary}${stale ? " | Update available" : ""}`;
    }

    function markHandoffViewed(target) {
      if (state.handoffs[target]) state.handoffViews[target] = state.handoffs[target].version;
    }

    function closureBlockers() {
      const blockers = [];
      if (!socScoped()) blockers.push("SOC scope not complete");
      if (!state.commanderAccepted || !state.commandDecision) blockers.push("Commander decision missing");
      if (!state.patchTested || !state.patchDeployed) blockers.push(activeCase.blockers.fix);
      if (state.monitoringStableSince === null) blockers.push(activeCase.blockers.monitoring);
      if (!state.recoveryAuthorized) blockers.push("Commander recovery authorization missing");
      if (!state.legalDecisionRecorded) blockers.push("Legal disposition not recorded");
      if (Object.keys(state.legalComms).length < 2) blockers.push("Legal communications review incomplete");
      return blockers;
    }

    function maybeIncidentInjects() {
      const inject = (id, atSeconds, fn) => {
        if (state.injectsSeen[id] || state.elapsedSeconds < atSeconds) return;
        state.injectsSeen[id] = true;
        fn();
      };
      if (activeCase.injects) activeCase.injects(inject);
      else sqlInjectionInjects(inject);
      if (state.patchDeployed && state.monitoringStableSince === null && state.incidentClock.recoveredAt !== null && state.elapsedSeconds - state.incidentClock.recoveredAt >= 35) {
        state.monitoringStableSince = state.elapsedSeconds;
        updateHandoff("commander", activeCase.stable.commander);
        logAction(activeCase.stable.log, "Telemetry");
        toast("Recovery validation", activeCase.stable.toast);
      }
    }

    function sqlInjectionInjects(inject) {
      inject("support-complaints", 75, () => {
        state.supportComplaints += 7;
        state.risk = clamp(state.risk + 2, 0, 100);
        updateHandoff("commander", "Customer Support reports +7 profile-data complaints; business impact needs review.");
        updateHandoff("legal", "Customer complaints indicate possible personal-data access; facts remain incomplete.");
        logAction("Inject: Customer Support reports +7 profile-data complaints", "Customer Support");
        toast("Customer Support", "+7 profile-data complaints.", "event");
      });
      inject("new-source-ip", 135, () => {
        if (state.commandDecision === "block source IP only") state.risk = clamp(state.risk + 9, 0, 100);
        updateHandoff("commander", "WAF detected a second source IP; source-only blocking may be insufficient.");
        logAction("Inject: WAF detected a second source IP using similar SQLi payload", "WAF");
        toast("WAF", "New source IP detected.", "event");
      });
      inject("cto-status", 180, () => {
        logAction("Inject: CTO requested an executive status update", "CTO");
        if (!state.commandComms.cto) state.loss += 7000;
        toast("CTO", "Requests a status update.", "event");
      });
      inject("patch-eta-slip", 260, () => {
        if (state.appsecHandoffAccepted && !state.patchTested) {
          state.risk = clamp(state.risk + 4, 0, 100);
          updateHandoff("commander", "Engineering reports PATCH-204 ETA slipped by 10 minutes.");
          logAction("Inject: PATCH-204 ETA slipped by 10 minutes", "Engineering");
          toast("Engineering", "Patch ETA slipped by 10 minutes.", "event");
        }
      });
    }

    function renderRecentActions() {
      if (!els.recentActions) return;
      setHTML(els.recentActions, state.actionTimeline.slice(-7).reverse().map(item => entryRow(item.time, `<b>${escapeHtml(item.actor)}</b> ${escapeHtml(item.action)}`)).join(""));
    }

    // A terminal search that returned events for the attacker's IP counts as correlating related traffic.
    function relatedTrafficSearched() {
      if (activeCase.objectives) return Boolean(state.discoveriesSeen[`IOC observed: ${activeCase.attackerIp}`]);
      return state.terminalLines.some(line => line.includes("12 events found") || (/\bevents matched\b/.test(line) && line.includes("198.51.100.24")));
    }

    // Status rows: short all-caps statuses (PENDING, NOT ESTABLISHED) show as badges;
    // IDs, numbers and longer values stay plain text. A trailing check mark in the data is dropped:
    // the row's own icon already says it is done.
    function rowValue(value) {
      const text = String(value).replace(/\s*✓\s*$/, "").trim();
      const isStatus = text.length <= 28 && /^[A-Z][A-Z /\-–]*$/.test(text);
      return `<span class="row-value${isStatus ? " is-status" : ""}">${text}</span>`;
    }

    function objectiveItems() {
      if (state.role === "AppSec Engineer") {
        return [
          [
            "Reproduce and remediate suspected SQL injection",
            [
              ["Review SOC handoff", state.appsecHandoffAccepted],
              ["Reproduce exploit safely", state.appsecExploitReproduced],
              ["Inspect vulnerable endpoint", state.appsecTraceInspected]
            ]
          ],
          [
            "Confirm root cause and build fix",
            [
              ["Confirm dynamic SQL root cause", state.appsecRootCauseConfirmed],
              ["Choose a fix", Boolean(state.appsecSelectedPatch)],
              ["Apply PATCH-204", state.appsecPatchApplied]
            ]
          ],
          [
            "Validate remediation",
            [
              ["Run security regression suite", state.patchTested],
              ["Review code diff", state.appsecPatchApplied],
              ["Residual risk low", state.patchTested && state.appsecPatchApplied]
            ]
          ],
          [
            "Request production deployment",
            [
              ["Deployment package prepared", state.patchTested],
              ["Sent to Incident Commander", state.appsecDeploymentRequested || state.patchDeployed],
              ["Deployment approved", state.patchDeployed]
            ]
          ]
        ];
      }
      return [
        [
          "Validate the WAF alert",
          [
            ["Open WAF alert", state.wafAlertOpened || alertStatus() === "INVESTIGATING" || alertStatus() === "ESCALATED"],
            ["Correlate related HTTP traffic", relatedTrafficSearched() || state.collectedEvidence["E-003"]],
            ["Collect one supporting artifact", Object.keys(state.collectedEvidence).length > 0]
          ]
        ],
        [
          "Determine scope of compromise",
          [
            ["Preserve HTTP/WAF/DB evidence", socScoped()],
            ["Escalate to the commander", socEscalated()]
          ]
        ],
        [
          "Contain active exploitation",
          [
            ["Preserve snapshot", state.terminalLines.some(line => line.includes("snapshot acquired"))],
            ["Block active SQLi payload", state.appliedRecs.contain],
            ["Commander decides on containment", state.commandDecision]
          ]
        ],
        [
          "Recover and report",
          [
            ["Patch tested", state.patchTested],
            ["Production deploy requested", state.patchDeployed],
            ["Report readiness >= 80%", state.reportReadiness >= 80]
          ]
        ]
      ];
    }

    function renderMetrics() {
      els.attackerProgressMetric.textContent = `${state.attackerProgress}%`;
      els.risk.textContent = `${state.risk}%`;
      els.evidence.textContent = `${state.evidence}%`;
      els.loss.textContent = state.loss > 250000 ? "High" : state.loss > 50000 ? "Medium" : "Low";
      els.assetsAffected.textContent = String(1 + Math.floor(state.attackerProgress / 34));
      els.recordsExposed.textContent = dataAccessStatus();
      setText($("recordsExposedLabel"), activeCase.recordsLabel || "Records accessed");
      els.recordsExposed.className = `is-${statusTone(els.recordsExposed.textContent)}`;
      els.riskBar.style.width = `${state.risk}%`;
      els.evidenceBar.style.width = `${state.evidence}%`;
      const workflowStage = workflowAttackStage();
      const stageIndex = attackerStages.indexOf(workflowStage);
      if (stageIndex > state.stageIndex) {
        state.stageIndex = stageIndex;
        const ours = ["CONTAINMENT", "REMEDIATION", "RECOVERY", "CLOSED"].includes(workflowStage);
        if (state.loggedIn && state.scenarioStarted && workflowStage !== "RECONNAISSANCE") toast(ours ? "Response moved forward" : "The attacker moved on", `New stage: ${calm(workflowStage)}.`, ours ? "good" : "event");
      }
      els.attackerStage.textContent = workflowStage;
      const detected = state.detectedTime !== null;
      const contained = state.risk < 35 || state.appliedRecs.contain || state.containmentTime !== null;
      if (contained && state.containmentTime === null) state.containmentTime = state.elapsedSeconds;
      els.mttdMetric.textContent = detected ? `${Math.max(1, Math.floor(state.detectedTime / 60))}m` : "Not yet";
      els.mttcMetric.textContent = contained ? `${Math.max(2, Math.floor((state.containmentTime || state.elapsedSeconds) / 60))}m` : "Not yet";
      [els.mttdMetric, els.mttcMetric].forEach(cell => { cell.className = `is-${statusTone(cell.textContent)}`; });
      els.serviceHealthMetric.textContent = `${state.serviceHealth}%`;
      els.serviceHealthBar.style.width = `${state.serviceHealth}%`;
      const minutes = Math.floor(state.elapsedSeconds / 60).toString().padStart(2, "0");
      const seconds = (state.elapsedSeconds % 60).toString().padStart(2, "0");
      els.incidentTimer.textContent = `${minutes}:${seconds}`;
      if (state.role === "AppSec Engineer") renderAppSec();
      if (state.role === "Legal/Compliance") renderLegal();
      // Every action that moves a metric can also finish a step, so the guide follows along.
      if (state.loggedIn && state.scenarioStarted) renderObjective();
    }

    // Notifications come in four kinds: good (it worked), warn (not possible yet),
    // bad (it cost you something) and event (the incident moved without you).
    const toastIcons = {
      good: "M5 10.5l3.2 3.2L15 7",
      warn: "M10 5.5v5.5M10 14.2v.1",
      bad: "M6.5 6.5l7 7M13.5 6.5l-7 7",
      event: "M3.5 10.5h3l2-5 3 9 2-4h3"
    };
    const toastKinds = { good: "Done", warn: "Not yet", bad: "Setback", event: "Incident update" };

    function toastKind(title, type) {
      if (type === "bad" && /blocked|locked|required|incomplete|not ready|not evidenced|too short|accept command first|more info|scenario seed|^no /i.test(title)) return "warn";
      return toastIcons[type] ? type : "good";
    }

    function toast(title, message, type = "good") {
      if (!els.toastStack) return;
      const kind = toastKind(title, type);
      const key = `${kind}|${title}|${message}`;
      // Repeating the same action refreshes its notification instead of stacking copies.
      [...els.toastStack.children].filter(item => item.dataset.key === key).forEach(item => item.remove());
      const node = document.createElement("div");
      node.className = `toast is-${kind}`;
      node.dataset.key = key;
      node.innerHTML = `<span class="toast-icon" aria-hidden="true"><svg viewBox="0 0 20 20"><path d="${toastIcons[kind]}"/></svg></span>
        <div class="toast-text"><span class="sr-only">${toastKinds[kind]}: </span><b></b><p></p></div>
        <button class="toast-close" type="button" aria-label="Dismiss notification"><svg viewBox="0 0 20 20" aria-hidden="true"><path d="M6 6l8 8M14 6l-8 8"/></svg></button>`;
      node.querySelector("b").textContent = title;
      node.querySelector("p").textContent = message;
      els.toastStack.appendChild(node);
      while (els.toastStack.children.length > 3) els.toastStack.firstElementChild.remove();

      // Longer messages stay longer, and pointing at or focusing its close button holds it open.
      const stay = Math.min(9000, 3000 + (title.length + message.length) * 45);
      let timer = 0;
      const start = () => { window.clearTimeout(timer); timer = window.setTimeout(() => node.remove(), stay); };
      const hold = () => window.clearTimeout(timer);
      const close = node.querySelector(".toast-close");
      ["mouseenter", "focus"].forEach(name => close.addEventListener(name, hold));
      ["mouseleave", "blur"].forEach(name => close.addEventListener(name, start));
      close.addEventListener("click", () => { hold(); node.remove(); });
      start();
    }

    function adjustMetric(key, amount, reason) {
      if (key === "risk") state.risk = clamp(state.risk + amount, 0, 100);
      if (key === "evidence") state.evidence = clamp(state.evidence + amount, 0, 100);
      if (key === "attacker") state.attackerProgress = clamp(state.attackerProgress + amount, 0, 100);
      const names = { risk: "Risk", evidence: "Evidence", attacker: "Attacker progress" };
      const improved = key === "evidence" ? amount >= 0 : amount <= 0;
      toast(reason, `${names[key] || key} ${amount > 0 ? "up" : "down"} ${Math.abs(amount)}%`, improved ? "good" : "bad");
      renderMetrics();
    }

    // ----- Student guide -----
    // Each role works through objectives made of steps. A step says where it is done
    // (page), which control to point at (target), and, when the step belongs to
    // another role, who does it (owner). The Dashboard checklist, the "Your next step"
    // bar on every page and the "Next" tag in the menu are all drawn from this list.
    function missionObjectives() {
      const own = activeCase.objectives && activeCase.objectives();
      if (own) return own;
      const p = objectiveItems().map(objective => objective[1].map(step => Boolean(step[1])));
      if (state.role === "Incident Commander") {
        return [
          {
            title: "Take command of the incident",
            text: "Accept command, then find out what the attack is costing the business.",
            steps: [
              { label: "Read the team's updates to judge business impact", done: state.evidence >= 20 || state.approvals.length > 0, page: "inbox", target: "#socInbox" },
              { label: "The SOC Analyst escalates the incident to you", done: commandReady() || Boolean(state.commanderAccepted), owner: "SOC Analyst" },
              { label: "Accept incident command", done: Boolean(state.commanderAccepted), blocked: !commandReady() && !state.commanderAccepted, page: "warroom", target: "#commanderDecisionActions" }
            ]
          },
          {
            title: "Contain the attack",
            text: "Choose a containment decision and keep stakeholders informed.",
            steps: [
              { hint: "containment", label: "Choose a containment decision that lets AppSec start the fix", done: appsecReady(), blocked: !state.commanderAccepted, page: "warroom", target: "#commanderDecisionActions" },
              { hint: "messages", label: "Answer at least two stakeholder messages", done: Object.keys(state.commandComms).length >= 2, page: "comms", target: "#commsGrid" }
            ]
          },
          {
            title: "Recover and close",
            text: "Approve the fix, authorize recovery, then close with an executive report.",
            steps: [
              { label: "The AppSec Engineer tests the fix and requests deployment", done: Boolean(state.appsecDeploymentRequested || state.patchDeployed), owner: "AppSec Engineer" },
              { label: "Approve the patch deployment", done: Boolean(state.patchDeployed), blocked: !state.appsecDeploymentRequested, page: "approvals", target: "#approvalQueue" },
              { label: "Authorize recovery", done: Boolean(state.recoveryAuthorized), blocked: !state.patchDeployed || state.monitoringStableSince === null, wait: state.patchDeployed ? "Opens after production monitoring stays stable for a few seconds." : "", page: "warroom", target: "#commanderDecisionActions" },
              { label: "The SOC Analyst writes a detection rule for the attack", done: Boolean(state.rule.best), owner: "SOC Analyst" },
              { label: "Legal records its decision and reviews two communications", done: Boolean(state.legalDecisionRecorded) && Object.keys(state.legalComms).length >= 2, owner: "Legal/Compliance" },
              { label: "Bring report readiness to 80% or more", done: state.reportReadiness >= 80, blocked: !state.recoveryAuthorized || !state.legalDecisionRecorded, wait: "Unlocks after recovery is authorized and Legal records its decision.", page: "reportbuilder", target: "#reportChecklist" }
            ]
          }
        ];
      }
      if (state.role === "AppSec Engineer") {
        return [
          {
            title: "Reproduce the suspected SQL injection",
            text: "SOC handed off a suspected exploit. Prove it works in a safe lab and trace it to the code.",
            steps: [
              { label: "The Incident Commander assigns the fix to you", done: appsecReady() || Boolean(state.appsecHandoffAccepted), owner: "Incident Commander" },
              { label: "Accept the SOC handoff", done: p[0][0], blocked: !appsecReady() && !state.appsecHandoffAccepted, page: "appsec", target: "#acceptAppsecHandoffBtn" },
              { label: "Run the normal request so you have something to compare", done: Boolean(state.appsecBaselineRun), blocked: !state.appsecHandoffAccepted, page: "appsec", target: "#runBaselineBtn" },
              { label: "Reproduce the exploit in the safe lab", done: p[0][1], blocked: !state.appsecHandoffAccepted, page: "appsec", target: "#runExploitBtn" },
              { label: "Inspect the vulnerable endpoint's code", done: p[0][2], blocked: !state.appsecHandoffAccepted, page: "appsec", target: "#inspectCodeBtn" }
            ]
          },
          {
            title: "Confirm the root cause and build a fix",
            text: "Confirm the SQL is built from user input, then apply a fix that removes the cause.",
            steps: [
              { hint: "rootCause", label: "Pick the line of code that causes the flaw", done: p[1][0] || Boolean(state.rootCauseLine), page: "appsec", target: "#rootCauseOptions" },
              { label: "Confirm the root cause", done: p[1][0], page: "appsec", target: "#confirmRootCauseBtn" },
              { hint: "fix", label: "Choose the fix that removes the cause", done: p[1][1], page: "appsec", target: "#patchBuilder" },
              { label: "Apply PATCH-204", done: p[1][2], page: "appsec", target: "#applyPatchBtn" }
            ]
          },
          {
            title: "Prove the fix works",
            text: "Run the security tests: the fix must block the attack without breaking normal lookups.",
            steps: [
              { label: "Run the security regression tests", done: Boolean(state.patchTested && state.appsecPatchApplied), page: "appsec", target: "#testPatchBtn" }
            ]
          },
          {
            title: "Ship the fix to production",
            text: "Send PATCH-204 to the Incident Commander for approval.",
            steps: [
              { label: "Request the production deployment", done: p[3][1], page: "appsec", target: "#deployPatchBtn" },
              { label: "The Incident Commander approves the deployment", done: p[3][2], owner: "Incident Commander" }
            ]
          }
        ];
      }
      if (state.role === "Legal/Compliance") {
        const classes = Object.keys(state.legalDataClasses).filter(key => state.legalDataClasses[key]).length;
        return [
          {
            title: "Assess what data was exposed",
            text: "Review the facts, mark which kinds of personal data were involved, and avoid early breach statements.",
            steps: [
              { label: "The SOC Analyst confirms the facts and hands off to Legal", done: legalReady() || Boolean(state.legalHandoffAccepted), owner: "SOC Analyst" },
              { label: "Accept the legal handoff", done: Boolean(state.legalHandoffAccepted), blocked: !legalReady() && !state.legalHandoffAccepted, page: "legal", target: "#acceptLegalHandoffBtn" },
              { hint: "dataTypes", label: "Mark the data types the evidence supports", done: classes >= 2, blocked: !state.legalHandoffAccepted, page: "legal", target: "#dataClassificationGrid" },
              { label: "Save the exposure assessment", done: Boolean(state.legalExposureSaved), blocked: !state.legalHandoffAccepted, page: "legal", target: "#saveExposureBtn" }
            ]
          },
          {
            title: "Decide who must be notified",
            text: "Decide the breach status and notification duties, and record why.",
            steps: [
              { hint: "breach", label: "Answer the questions and cite the records", done: Boolean(state.legalDecisionRecorded) || (Object.keys(lesson.breachQuestions).every(id => state.legalAnswers[id]) && Object.values(state.legalCites).some(Boolean)), page: "legal", target: "#legalQuestions" },
              { label: "Write your reasoning in the rationale box", done: Boolean(state.legalRationale) || state.legalDraft.trim().length >= 20, page: "legal", target: "#legalRationale" },
              { label: "Record the notification decision", done: Boolean(state.legalDecisionRecorded), page: "legal", target: "#recordLegalDecisionBtn" }
            ]
          },
          {
            title: "Approve communications and close the record",
            text: "Approve only wording the evidence supports, and keep the reasoning for audit.",
            steps: [
              { hint: "messages", label: "Review at least two communications", done: Object.keys(state.legalComms).length >= 2, page: "comms", target: "#commsGrid" },
              { label: "Bring the compliance report to 85% or more", done: state.reportReadiness >= 85, page: "reportbuilder", target: "#reportChecklist" }
            ]
          }
        ];
      }
      const prefill = command => () => {
        if (!els.socCommandInput) return;
        els.socCommandInput.value = command;
      };
      return [
        {
          title: "Validate the WAF alert",
          text: "Decide whether the WAF alert is real exploitation or a false positive.",
          steps: [
            { label: "Open the WAF alert", done: p[0][0], page: "wafalert", target: questionnaire ? "#questionsDone" : "#choices" },
            { hint: "search", label: "Search the logs for traffic from the same IP", done: p[0][1], page: "terminal", target: "#socCommandRun", prepare: prefill("search ip 198.51.100.24") },
            { hint: "firstRecord", label: "Add one piece of evidence to the case", done: p[0][2], page: "evidence", target: "#evidenceLogRows" }
          ]
        },
        {
          title: "Work out what was affected",
          text: "Line up HTTP, WAF and database evidence to see which data the attacker reached.",
          steps: [
            { hint: "keyRecords", label: "Collect the HTTP, WAF and database records", done: p[1][0], page: "evidence", target: "#evidenceLogRows" },
            { label: "Open the SQL injection alert and escalate it to the Incident Commander", done: p[1][1], blocked: !p[1][0], page: "inbox", target: "#socInbox" }
          ]
        },
        {
          title: "Contain the attack",
          text: "Preserve evidence, stop the attack, then finish your analysis.",
          steps: [
            { label: "Snapshot the database to preserve evidence", done: p[2][0], page: "terminal", target: "#socCommandRun", prepare: prefill("snapshot db") },
            { label: "Block the active SQL injection payload", done: p[2][1], page: "terminal", target: "#socCommandRun", prepare: prefill("block sqli") },
            { hint: "techniques", label: "Match each collected record to an ATT&CK technique", done: collectedIds().length > 0 && collectedIds().every(id => state.attackTags[id]), page: "evidence", target: "[data-tag-evidence]" },
            { hint: "verdicts", label: "Give your verdict on the five hypotheses", done: Object.keys(lesson.hypotheses).every(id => state.hypothesisOverrides[id]), page: "hypotheses", target: "#hypothesisGrid" },
            { hint: "alerts", label: "Decide on the other three alerts in the inbox", done: falseAlarmsDecided() === 3, page: "inbox", target: "#socInbox" },
            { label: "The Incident Commander decides on containment", done: p[2][2], owner: "Incident Commander" }
          ]
        },
        {
          title: "Recover and report",
          text: "Other roles test and deploy the fix. You write a detection rule and the incident report.",
          steps: [
            { hint: "rule", label: "Write a rule that would catch this attack next time", done: Boolean(state.rule.best), page: "detection", target: "#ruleQuery" },
            { label: "The AppSec Engineer tests the patch", done: p[3][0], owner: "AppSec Engineer" },
            { label: "The patch is approved for production", done: p[3][1], owner: "Incident Commander" },
            { label: "Bring report readiness to 80% or more", done: p[3][2], blocked: !state.patchDeployed, wait: "Unlocks after the patch is live.", page: "reportbuilder", target: "#reportChecklist" }
          ]
        }
      ];
    }

    // Where the student is: the first objective of this role that is not finished, and its next undone step.
    function missionPosition() {
      const objectives = missionObjectives();
      let index = objectives.findIndex(objective => objective.steps.some(step => !step.done));
      if (index === -1) index = objectives.length - 1;
      const objective = objectives[index];
      const open = step => !step.done && !step.owner && !step.blocked;
      const next = objective.steps.find(open) || objective.steps.find(step => !step.done && step.owner) || objective.steps.find(step => !step.done) || null;
      const allDone = index === objectives.length - 1 && objective.steps.every(step => step.done);
      return { objectives, index, objective, next, allDone };
    }

    function pageName(page) {
      const button = document.querySelector(`.nav-btn[data-page="${page}"]`);
      return button ? button.textContent.trim() : "Dashboard";
    }

    // Bring the control a step needs into view and mark it for a moment.
    function spotlight(selector) {
      if (!selector) return;
      const found = [...document.querySelectorAll(selector)];
      // The control may sit in a pane that is not open yet.
      if (found[0]) window.PageViews.reveal(found[0]);
      const target = found.find(el => el.offsetParent !== null);
      if (!target) return;
      const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      target.scrollIntoView({ block: "center", behavior: reduce ? "auto" : "smooth" });
      target.classList.remove("guide-spot");
      void target.offsetWidth;
      target.classList.add("guide-spot");
      window.setTimeout(() => target.classList.remove("guide-spot"), 2600);
      if (target.matches("button, input, textarea, select")) target.focus({ preventScroll: true });
    }

    function runStep(step) {
      if (!step || step.owner || step.blocked) return;
      if (step.page && document.body.dataset.activePage !== step.page) showPage(step.page);
      if (step.prepare) step.prepare();
      window.requestAnimationFrame(() => spotlight(step.target));
    }

    function wireHint(root) {
      root.querySelector("[data-hint]")?.addEventListener("click", event => {
        takeHint(event.currentTarget.dataset.hint);
        renderObjective();
        (root.querySelector("[data-hint]") || root.querySelector(".btn.primary"))?.focus({ preventScroll: true });
      });
    }

    function stepButtonLabel(step) {
      if (!step.page || step.page === document.body.dataset.activePage) return "Show me";
      return `Go to ${pageName(step.page)}`;
    }

    function renderObjective() {
      if (state.role === "Incident Commander") {
        renderCommanderWarRoom();
        renderMissionGuide();
        return;
      }
      if (!els.objectiveText) return;
      // With saved answers there is no question to move the story on, so the objectives do it.
      const phaseDue = Math.min(state.objectiveStep, phases.length - 1);
      if ((state.answersCarried || !activeCase.questionnaire) && state.role === "SOC Analyst" && state.phase !== phaseDue) {
        state.phase = phaseDue;
        renderPhase();
      }
      const position = missionPosition();
      const { objectives, index } = position;
      // Each role has its own objectives, so each remembers how far it got.
      const seen = state.objectiveSeen[state.role] || 0;
      if (index > seen) {
        state.objectiveSeen[state.role] = index;
        logAction(`Objective complete: ${objectives[index - 1].title}`);
        toast("Objective complete", `Next objective: ${objectives[index].title}.`);
      }
      if (state.role === "SOC Analyst" && index > state.objectiveStep) {
        state.objectiveStep = index;
        renderObjective();
        return;
      }
      renderMissionGuide(position);
    }

    function renderMissionGuide(position = missionPosition()) {
      const { objectives, index, objective, next, allDone } = position;
      const activePage = document.body.dataset.activePage;
      const doneCount = objective.steps.filter(step => step.done).length;

      // Dashboard: the journey across objectives, then the current objective as a checklist.
      if (els.missionJourney && state.role !== "Incident Commander") {
        setHTML(els.missionJourney, objectives.map((item, i) => {
          const status = i < index || (allDone && i === index) ? "done" : i === index ? "current" : "upcoming";
          const word = status === "done" ? "Done" : status === "current" ? "Now" : "Later";
          return `<li class="journey-item is-${status}"${status === "current" ? ' aria-current="step"' : ""}>
            <span class="journey-num" aria-hidden="true">${i + 1}</span>
            <span class="journey-text"><b>${escapeHtml(item.title)}</b><span>${word}</span></span>
          </li>`;
        }).join(""));
        els.objectiveTitle.textContent = objective.title;
        els.objectiveText.textContent = objective.text;
        const changed = setHTML(els.missionSteps, objective.steps.map((step, i) => {
          const isNext = step === next;
          const status = step.done ? "done" : isNext ? "next" : "todo";
          const where = step.owner
            ? `Another role's step. Use Switch role to play the ${escapeHtml(step.owner)}.`
            : step.blocked ? step.wait || "Unlocks once the step above is done."
            : step.page ? `On the ${escapeHtml(pageName(step.page))} page` : "";
          // Only the next step gets a button, so there is one obvious thing to press.
          const button = isNext && !step.done && !step.owner && !step.blocked
            ? `<span class="step-actions">${hintParts(step).button}<button class="btn primary" type="button" data-mission-step="${i}">${escapeHtml(stepButtonLabel(step))}</button></span>` : "";
          return `<li class="mission-step is-${status}">
            <span class="step-mark" aria-hidden="true">${step.done ? "" : i + 1}</span>
            <span class="step-text"><b>${escapeHtml(step.label)}</b>${where ? `<span>${step.done ? "Done" : where}</span>` : ""}${isNext ? hintParts(step).text : ""}</span>
            ${button}
          </li>`;
        }).join(""));
        if (changed) {
          els.missionSteps.querySelectorAll("[data-mission-step]").forEach(button => {
            button.addEventListener("click", () => {
              const now = missionPosition();
              runStep(now.objective.steps[Number(button.dataset.missionStep)]);
            });
          });
          wireHint(els.missionSteps);
        }
      }

      // "Your next step" bar: every work page, and the Commander's Dashboard.
      if (els.missionBar) {
        const showBar = state.loggedIn && state.scenarioStarted && activePage && !opensIdle(activePage)
          && (activePage !== "warroom" || state.role === "Incident Commander");
        els.missionBar.hidden = !showBar;
        if (showBar) {
          const progress = allDone ? "" : `, ${doneCount} of ${objective.steps.length} steps done`;
          const lead = `<span class="mission-bar-objective">Objective ${index + 1} of ${objectives.length}: ${escapeHtml(objective.title)}${progress}</span>`;
          let body;
          let action = "";
          if (allDone) {
            body = `<span class="mission-bar-next"><b>All objectives done.</b> Finish the report and close the incident.</span>`;
          } else if (next && next.blocked) {
            body = `<span class="mission-bar-next"><b>Waiting:</b> ${escapeHtml(next.label)}. ${escapeHtml(next.wait || "Unlocks once the step before it is done.")}</span>`;
          } else if (next && next.owner) {
            body = `<span class="mission-bar-next"><b>Waiting on the ${escapeHtml(next.owner)}:</b> ${escapeHtml(next.label)}. Use Switch role to play that part yourself.</span>`;
          } else if (next) {
            const hint = hintParts(next);
            body = `<span class="mission-bar-next"><b>Next step:</b> ${escapeHtml(next.label)}</span>${hint.text}`;
            action = `${hint.button}<button class="btn primary" type="button" data-mission-next>${escapeHtml(stepButtonLabel(next))}</button>`;
          } else {
            body = `<span class="mission-bar-next">This objective is complete.</span>`;
          }
          if (setHTML(els.missionBar, `<div class="mission-bar-text">${lead}${body}</div>${action}`)) {
            const nextButton = els.missionBar.querySelector("[data-mission-next]");
            if (nextButton) nextButton.addEventListener("click", () => runStep(missionPosition().next));
            wireHint(els.missionBar);
          }
        }
      }

      // Menu: tag the page where the next step happens.
      const nextPage = state.scenarioStarted && next && !next.owner && !next.blocked ? next.page : null;
      document.querySelectorAll(".nav-btn[data-page]").forEach(button => {
        button.classList.toggle("is-next", button.dataset.page === nextPage);
      });
    }


    // About two and a half real minutes at normal speed.
    const COMMAND_SLA_SECONDS = 420;

    function commanderConfidence() {
      return clamp(52 + state.evidence * .35 + (alertStatus() === "INVESTIGATING" ? 10 : 0), 35, 88);
    }

    function renderCommanderWarRoom() {
      if (!els.commanderDecisionActions) return;
      const confidence = Math.round(commanderConfidence());
      const decisionSla = state.commanderSlaBreached ? "SLA BREACHED" : !commandReady() ? "Starts at escalation" : duration(Math.max(0, COMMAND_SLA_SECONDS - state.commandSeconds));
      const containment = state.containmentTime !== null || state.appliedRecs.contain ? "IN PROGRESS" : "NOT STARTED";
      renderFigures(els.commandMetrics, [
        ["Decision SLA", decisionSla, state.commanderSlaBreached ? "bad" : ""],
        ["Containment", containment],
        ["Business impact", activeCase.businessImpact ? activeCase.businessImpact() : state.loss > 120000 ? "HIGH" : state.loss > 20000 ? "MEDIUM" : "LOW"],
        ["Data access", state.recordsExposed === null ? "SUSPECTED" : "CONFIRMED"],
        ["Severity", "HIGH"],
        ["Customer impact", state.recordsExposed === null ? "Under review" : "ELEVATED"],
        ["Availability", `${state.serviceHealth}%`],
        ["Comms", Object.keys(state.commandComms).length >= 2 ? "ACTIVE" : "PENDING"]
      ]);
      const ready = commandReady();
      const recovering = state.patchDeployed && state.monitoringStableSince !== null && !state.recoveryAuthorized;
      const exposure = state.recordsExposed === null ? "suspected" : `confirmed for ${state.recordsExposed.toLocaleString()} ${activeCase.objectives ? "people" : "records"}`;
      els.commanderDecisionTitle.textContent = !ready ? "Monitor the incident" : recovering ? "Authorize recovery" : "Decide containment";
      els.commanderSituation.textContent = ready && activeCase.situation ? activeCase.situation(confidence) : ready
        ? `SOC confidence is ${confidence}%. Customer data access is ${exposure}, and external exfiltration is not established. Service health is ${state.serviceHealth}%.`
        : `SOC has not escalated yet, so no decision is needed. Confidence is ${confidence}% and business impact is still unknown.`;
      // Each option carries its own trade-off, so the choice and its cost are read together.
      const status = ["status", "Request SOC status update", "Refreshes your view of the latest handoff."];
      const business = ["business", "Ask business impact", "Adds portal availability and support load to the record."];
      const commanderActions = !ready
        ? [status, business, ["support-watch", "Monitor support queue", "Makes customer-impact updates easier to read."]]
        : recovering
          ? [["authorizeRecovery", "Authorize recovery", "The patch is live and monitoring is stable."], status, business]
          : [
              ["accept", state.commanderAccepted ? "Command accepted" : "Accept command", state.commanderAccepted ? "You own cross-team coordination." : "Take ownership first; the containment options open after this."],
              ["targeted", "Restrict vulnerable endpoint", "Security +35%, availability -10%, customer impact -5%"],
              ["blockip", "Block source IP only", "Security +12%, availability unchanged, bypass risk remains"],
              ["isolate", "Shut down portal", "Security +60%, availability -70%, customer impact -35%"],
              ["wait", "Continue monitoring", "Evidence +8%, security -18%, attacker momentum rises"],
              ["more", "Request more evidence", "Evidence +20%, security -15%, about 3 more minutes"]
            ];
      if (activeCase.commanderOptions) commanderActions.forEach(option => {
        const own = activeCase.commanderOptions[option[0]];
        if (own) [option[1], option[2]] = own;
      });
      const chosen = { "targeted containment": "targeted", "full isolation": "isolate", "block source IP only": "blockip", "continue monitoring": "wait" }[state.commandDecision];
      const needsCommand = ["targeted", "blockip", "isolate", "wait"];
      if (setHTML(els.commanderDecisionActions, commanderActions.map(([id, label, note]) => {
        const done = id === "accept" && state.commanderAccepted;
        const waiting = needsCommand.includes(id) && !state.commanderAccepted;
        return `<button class="option ${done || id === chosen ? "selected good" : ""}" type="button" data-command-decision="${id}" ${done || waiting ? "disabled" : ""}><strong>${label}</strong><span>${note}</span></button>`;
      }).join(""))) {
        els.commanderDecisionActions.querySelectorAll("[data-command-decision]").forEach(button => button.addEventListener("click", () => applyCommanderDecision(button.dataset.commandDecision)));
      }
      const board = activeCase.commanderBoard ? activeCase.commanderBoard(confidence) : {};
      setHTML(els.commanderAttackSummary, kvRows(board.attack || [
        ["Attack status", state.attackerProgress > 58 ? "Escalating toward data access" : "Active exploitation suspected"],
        ["Evidence", `${confidence}% command confidence`],
        ["Customer portal", state.serviceHealth > 85 ? "Healthy; targeted containment preferred" : "Degraded; customer impact rising"]
      ]));
      setHTML(els.stakeholderStatus, kvRows(board.teams || [
        ["SOC", alertStatus() === "INVESTIGATING" ? "Investigating" : "Awaiting triage"],
        ["AppSec", state.patchTested ? "Patch validated" : "Patch prepared"],
        ["Engineering", state.containmentTime ? "Executing approved action" : "Awaiting approval"],
        ["Legal", state.commandComms.legal ? "Legal review requested" : state.recordsExposed === null ? "Assessing exposure" : "Reviewing notification"],
        ["Support", state.commandComms.support ? "Holding statement sent" : state.collectedEvidence["E-007"] ? "Customer reports active" : "Monitoring reports"],
        ["CTO", state.commandComms.cto ? "Briefed" : "Awaiting briefing"]
      ]));
      setHTML(els.commanderDecisionLog, state.actionTimeline.filter(item => item.actor.includes("Commander") || item.action.includes("Command") || item.action.includes("containment") || item.action.includes("evidence")).slice(-6).reverse().map(item => entryRow(item.time, escapeHtml(item.action))).join("") || `<p class="empty">No commander decisions yet.</p>`);
      setHTML(els.commanderBriefings, kvRows(board.briefings || [
        ["SOC", `Confidence ${confidence}%; awaiting containment direction.`],
        ["DB Team", state.collectedEvidence["E-005"] ? "Read anomaly confirmed." : "DB scope update pending."],
        ["AppSec", state.patchTested ? "Patch validated for deployment." : "Patch prepared; tests pending."],
        ["Support", state.collectedEvidence["E-007"] ? "Customer reports need holding statement." : "Monitoring support queue."]
      ]));
      setHTML(els.commanderBusinessImpact, kvRows(board.business || [
        ["Portal", state.serviceHealth > 85 ? "Healthy" : "Degraded"],
        ["Customers", state.recordsExposed === null ? "At risk" : "Potential exposure"],
        ["Data", state.recordsExposed === null ? "Unknown" : "Confirmed scope"],
        ["Legal", state.commandComms.legal ? "Legal review requested" : "Waiting"]
      ]));
    }

    // AppSec and Legal keep the evidence page as a chain of named steps; the SOC view is the log hunt.
    function renderEvidenceChain(chain, { intro, links, empty }) {
      setHTML(els.evidenceLogRows, chain.map(([name, done, text]) => `<div class="pick is-static">
          <span class="pick-main"><b>${name}</b><span>${text}</span></span><span class="state ${done ? "is-good" : "is-warn"}">${done ? "Done" : "To do"}</span>
        </div>`).join(""));
      const complete = chain.filter(item => item[1]);
      if (setHTML(els.eventInspector, `<h3>${complete.length} of ${chain.length} links in place</h3><p>${intro}</p>
        <div class="actions">${links.map(([page, label], index) => `<button class="btn ${index ? "" : "primary"}" type="button" data-page-shortcut="${page}">${label}</button>`).join("")}</div>`)) {
        els.eventInspector.querySelectorAll("[data-page-shortcut]").forEach(button => button.addEventListener("click", () => showPage(button.dataset.pageShortcut)));
      }
      setHTML(els.collectedEvidenceList, complete.length
        ? `<dl class="kv is-prose">${kvRows(complete.map(item => [item[0], item[2]]))}</dl>`
        : `<p class="empty">${empty}</p>`);
      window.PageViews.mark("evidence", "case", { count: complete.length });
    }

    // True, with the reason on screen, when a command action is not available yet.
    function commandBlocked(action) {
      if (!commandReady() && ["accept", "targeted", "blockip", "wait", "isolate"].includes(action)) {
        toast("No command action yet", "Commander can monitor context, but SOC has not escalated an evidence-backed handoff.", "bad");
        return true;
      }
      if (!state.commanderAccepted && ["targeted", "blockip", "wait", "isolate"].includes(action)) {
        toast("Accept command first", "A containment decision requires command ownership.", "bad");
        return true;
      }
      return false;
    }

    function applyCommanderDecision(action) {
      if (action === "status") {
        markHandoffViewed("commander");
        state.evidence = clamp(state.evidence + 3, 0, 100);
        logAction("Commander requested latest SOC status update", "Incident Commander");
        toast("Status requested", "Commander view refreshed against latest SOC handoff.");
        renderMetrics();
        renderCommanderWarRoom();
        renderReportBuilder();
        return;
      }
      if (action === "business") {
        state.score += 3;
        logAction("Commander requested business impact estimate", "Incident Commander");
        toast("Business impact requested", "The business side is now part of the decision record.");
        renderCommanderWarRoom();
        renderReportBuilder();
        return;
      }
      if (action === "support-watch") {
        state.supportComplaints += 1;
        logAction(activeCase.watchText ? activeCase.watchText[0] : "Commander asked Support to monitor profile-data complaints", "Incident Commander");
        toast(activeCase.watchText ? activeCase.watchText[1] : "Support monitoring active", "Customer-impact updates will be easier to interpret.");
        renderCommanderWarRoom();
        return;
      }
      if (action === "authorizeRecovery") {
        if (!state.patchDeployed || state.monitoringStableSince === null) {
          toast("Recovery not ready", "Wait until the fix is in place and monitoring is stable.", "bad");
          return;
        }
        state.recoveryAuthorized = true;
        if (state.incidentClock.recoveredAt === null) state.incidentClock.recoveredAt = state.elapsedSeconds;
        logAction("Commander authorized recovery after production validation", "Incident Commander");
        toast("Recovery authorized", "Production validation and monitoring window are accepted.");
        renderCommanderWarRoom();
        renderReportBuilder();
        renderMetrics();
        return;
      }
      if (commandBlocked(action)) return;
      if (action === "accept") {
        markHandoffViewed("commander");
        state.commanderAccepted = true;
        state.score += 8;
        logAction("Incident command accepted", state.user ? state.user.name + " / Commander" : "Incident Commander");
        toast("Command accepted", "Incident Commander owns cross-team coordination.");
      }
      if (activeCase.decide && action !== "accept") {
        activeCase.decide(action);
        renderMetrics();
        renderApprovals();
        renderCommanderWarRoom();
        renderReportBuilder();
        return;
      }
      if (action === "more") {
        state.evidence = clamp(state.evidence + 8, 0, 100);
        state.attackerProgress = clamp(state.attackerProgress + 5, 0, 100);
        state.attackerHold = Math.max(state.attackerHold, 20);
        logAction("Requested additional DB and egress evidence", "Incident Commander");
        toast("More evidence requested", "Evidence improves, but attacker gets more time.", "bad");
      }
      if (action === "targeted") {
        state.commandDecision = "targeted containment";
        if (scenarioRuntime) scenarioRuntime.recordDefenderAction("waf_block").forEach(applyRuntimeEvent);
        state.risk = clamp(state.risk - 18, 0, 100);
        state.serviceHealth = clamp(state.serviceHealth - 8, 0, 100);
        state.containmentTime = state.elapsedSeconds;
        if (state.incidentClock.containedAt === null) state.incidentClock.containedAt = state.elapsedSeconds;
        state.appliedRecs.contain = true;
        updateHandoff("appsec", "Commander assigned AppSec to reproduce, patch, test, and request deployment.");
        updateHandoff("legal", "Commander requested legal assessment based on confirmed DB access and customer impact.");
        logAction(`Approved targeted containment with ${Math.round(commanderConfidence())}% confidence`, "Incident Commander");
        toast("Containment approved", "Security improves with limited customer disruption.");
      }
      if (action === "isolate") {
        state.commandDecision = "full isolation";
        if (scenarioRuntime) scenarioRuntime.recordDefenderAction("isolate_asset", { assetId: "customer-portal-prod" }).forEach(applyRuntimeEvent);
        state.risk = clamp(state.risk - 30, 0, 100);
        state.serviceHealth = clamp(state.serviceHealth - 55, 0, 100);
        state.loss += 90000;
        state.containmentTime = state.elapsedSeconds;
        if (state.incidentClock.containedAt === null) state.incidentClock.containedAt = state.elapsedSeconds;
        updateHandoff("appsec", "Commander isolated the portal and assigned AppSec to reproduce, patch, test, and request deployment.");
        updateHandoff("legal", "Commander isolated the portal; legal assessment needed for confirmed DB access.");
        logAction("Approved full customer portal isolation", "Incident Commander");
        toast("Portal isolated", "Security improves sharply, but business impact rises.", "bad");
      }
      if (action === "blockip") {
        state.commandDecision = "block source IP only";
        noteMistake("command", "You blocked only one source address", "The flaw stayed open, so the attacker could come back from another address.");
        if (scenarioRuntime) scenarioRuntime.recordDefenderAction("block_ip", { ip: "198.51.100.24" }).forEach(applyRuntimeEvent);
        state.risk = clamp(state.risk - 6, 0, 100);
        state.attackerProgress = clamp(state.attackerProgress + 9, 0, 100);
        state.score -= 7;
        logAction("Blocked only source IP 198.51.100.24; bypass risk remains", "Incident Commander");
        toast("Partial containment", "One source is blocked, but the vulnerable endpoint remains exploitable.", "bad");
      }
      if (action === "wait") {
        state.commandDecision = "continue monitoring";
        noteMistake("command", "You kept monitoring without containing the attack", "The evidence already showed data being read, and waiting gave the attacker more time.");
        state.evidence = clamp(state.evidence + 4, 0, 100);
        state.risk = clamp(state.risk + 10, 0, 100);
        state.attackerProgress = clamp(state.attackerProgress + 14, 0, 100);
        state.loss += 22000;
        state.score -= 10;
        logAction("Continued monitoring without containment; attacker momentum increased", "Incident Commander");
        toast("Containment delayed", "Evidence improves slightly, but risk and impact rise.", "bad");
      }
      renderMetrics();
      renderApprovals();
      renderCommanderWarRoom();
      renderReportBuilder();
    }

    function renderTerminal() {
      els.socTerminalOutput.textContent = state.terminalLines.slice(-16).join("\n");
      els.socTerminalOutput.scrollTop = els.socTerminalOutput.scrollHeight;
    }

    function runSocCommand(raw) {
      const command = raw.trim().toLowerCase();
      if (!command) return;
      state.terminalLines.push(`analyst@soc> ${raw}`);
      logAction(`SOC terminal command: ${raw}`);
      if (command === "help") {
        state.terminalLines.push("commands: timeline | search src_ip=\"198.51.100.24\" | WAFLogs | where SourceIP == \"198.51.100.24\" | DatabaseLogs | where records_read > 100 | block sqli | block 198.51.100.24 | isolate web-01 | snapshot db");
      } else if (command === "timeline") {
        const inCase = evidenceGameRows.filter(row => state.collectedEvidence[row.id]).sort((a, b) => a.time.localeCompare(b.time));
        state.terminalLines.push(inCase.length ? `timeline of your case file\n${inCase.map(row => row.text).join("\n")}` : "your case file is empty. add records to it to build the timeline");
        state.attackerHold = Math.max(state.attackerHold, 20);
      } else if (scenarioRuntime && (command.startsWith("search ") || /^[a-z]+logs\b/i.test(raw.trim()) || raw.includes("|"))) {
        const result = scenarioRuntime.queryTelemetry(raw);
        state.siemQuery = raw;
        state.siemResults = result;
        state.terminalLines.push(scenarioRuntime.formatTerminalResult(state.difficulty === "Beginner" ? result : { ...result, discoveries: [] }));
        if (countDiscoveries(result, 3, 8).length) {
          state.attackerHold = Math.max(state.attackerHold, 25);
          logAction("Terminal search returned events linked to the alert");
        }
        syncRuntimeState();
      } else if (command.includes("block")) {
        const ip = command.match(/\d{1,3}(?:\.\d{1,3}){3}/)?.[0];
        if (ip) {
          // An address block stops one source; the rule that catches the payload is separate.
          const repeat = state.terminalLines.some(line => line.startsWith(`${ip} blocked at the edge`));
          const rule = state.appliedRecs.contain
            ? "WAF rule SQLI_GENERIC_17 already blocks the payload from every address"
            : "WAF rule SQLI_GENERIC_17 is still in monitor mode: the same payload gets through from any other address\nto stop the payload, run: block sqli";
          state.terminalLines.push(repeat ? `${ip} is already blocked` : `${ip} blocked at the edge\n${rule}`);
          if (!repeat && scenarioRuntime) scenarioRuntime.recordDefenderAction("block_ip", { ip }).forEach(applyRuntimeEvent);
          if (!repeat && ip === "198.51.100.24") state.risk = clamp(state.risk - 4, 0, 100);
        } else if (/sqli|payload|union/.test(command)) {
          if (state.appliedRecs.contain) {
            state.terminalLines.push("SQLI_GENERIC_17 is already in BLOCK mode");
          } else {
            state.terminalLines.push("SQLI_GENERIC_17 promoted to BLOCK on /customers\nmatching payloads are stopped from every address\nthe code is still vulnerable until AppSec patches it");
            state.appliedRecs.contain = true;
            if (scenarioRuntime) scenarioRuntime.recordDefenderAction("waf_block").forEach(applyRuntimeEvent);
            state.risk = clamp(state.risk - 10, 0, 100);
            state.attackerHold = Math.max(state.attackerHold, 50);
            state.containmentTime = state.elapsedSeconds;
            state.score += 8;
          }
        } else {
          state.terminalLines.push("block what? try: block sqli, or block 198.51.100.24");
        }
      } else if (command.includes("isolate")) {
        const request = requestPortalIsolation();
        state.terminalLines.push(request ? `isolation takes the portal offline, so it needs the Incident Commander\nrequest ${request.id}: ${request.status}` : "isolation request refused: investigate the alert or collect evidence first");
      } else if (command.includes("snapshot")) {
        if (state.snapshotFirst === null) state.snapshotFirst = !state.appliedRecs.contain && state.containmentTime === null;
        state.terminalLines.push("DB audit snapshot acquired\ncalculating SHA-256 with browser crypto... source=db-prod-01 collector=SOC");
        collectEvidence("E-005");
        state.evidence = clamp(state.evidence + 14, 0, 100);
        state.attackerHold = Math.max(state.attackerHold, 30);
        state.score += 6;
      } else {
        state.terminalLines.push("unknown command. type 'help'");
      }
      syncRuntimeState();
      renderTerminal();
      renderMetrics();
      renderImpactMonitor();
      renderReportBuilder();
      renderObjective();
    }

    // The Evidence Center list: the key records mixed with routine events, in time order.
    function logRows() {
      const names = activeCase.sources;
      const decoys = (scenarioRuntime?.getDecoys() || []).map(row => ({ id: row.event_id, source: names[row.source] || row.source, ip: row.src_ip, time: row.timestamp.slice(11, 19), sourceHost: row.hostname, text: window.IRSimulation.describeEvent(row) }));
      // Every row is worded the same way, so the wording does not give the key records away.
      const keys = evidenceGameRows.map(row => {
        const event = scenarioRuntime?.getEvidenceEvent(row.id);
        return event ? { ...row, text: window.IRSimulation.describeEvent(event) } : row;
      });
      return keys.concat(decoys).sort((a, b) => a.time.localeCompare(b.time));
    }

    function renderEvidenceGame() {
      if (!els.evidenceLogRows) return;
      if (state.role === "AppSec Engineer") {
        renderEvidenceChain([
          ["HTTP payload", state.appsecExploitReproduced, "GET /customers?id=12 UNION SELECT email,password_hash FROM users--"],
          ["Application trace", state.appsecTraceInspected, "req.query.id → query string → db.query()"],
          ["Generated SQL", state.appsecRootCauseConfirmed, "SELECT name, email FROM customers WHERE id=12 UNION SELECT email,password_hash FROM users--"],
          ["Code diff", state.appsecPatchApplied, "PATCH-204 replaces concatenation with bound parameter."],
          ["Regression results", state.patchTested, "All four tests passed. The injected request no longer returns data."]
        ], {
          intro: "The chain runs from the HTTP payload through the code and the SQL it built to the fix and its tests. Each link fills in as you work through the remediation steps.",
          links: [["appsec", "Open remediation workflow"], ["reportbuilder", "Open remediation report"]],
          empty: "No AppSec evidence generated yet. Start in the remediation workspace."
        });
        return;
      }
      if (state.role === "Legal/Compliance") {
        renderEvidenceChain(activeCase.legalChain ? activeCase.legalChain() : [
          ["Security incident", true, "Customer portal SQL injection under legal review."],
          ["Personal data involved", Object.keys(state.legalDataClasses).filter(key => state.legalDataClasses[key]).length >= 3, "Data classes selected in assessment."],
          ["Exposure assessment", state.legalExposureSaved, "Access likelihood, subjects affected, risk to individuals."],
          ["Notification threshold", state.legalDecisionRecorded, "Authority/data subject posture documented."],
          ["Communication approval", Object.keys(state.legalComms).length >= 2, "External/internal wording reviewed."],
          ["Legal decision", state.reportReadiness >= 85, "Compliance report ready."]
        ], {
          intro: "Auditors follow this order: the incident, the personal data in it, the exposure, the threshold, the decision, and what was said about it.",
          links: [["legal", "Open assessment"], ["reportbuilder", "Open compliance report"]],
          empty: "No compliance decision evidence preserved yet."
        });
        return;
      }
      els.evidenceLogRows.innerHTML = logRows().map(row => `<button class="pick is-log" type="button" data-evidence-row="${row.id}" aria-pressed="${state.selectedEvidenceRow === row.id}">
        <span class="pick-time">${row.time}</span>
        <span class="pick-main"><b>${row.source}</b><code>${escapeHtml(row.text.replace(/^\d\d:\d\d:\d\d\s*/, ""))}</code></span>
        ${state.collectedEvidence[row.id] ? `<span class="in-case">In case file</span>` : state.ruledOut[row.id] ? `<span class="in-case is-out">Ruled out</span>` : ""}
      </button>`).join("");
      htmlCache.delete(els.evidenceLogRows);
      els.evidenceLogRows.querySelectorAll("[data-evidence-row]").forEach(button => {
        button.addEventListener("click", () => inspectEvidenceRow(button.dataset.evidenceRow));
        button.addEventListener("contextmenu", event => {
          event.preventDefault();
          showContextMenu(event.clientX, event.clientY, button.dataset.evidenceRow);
        });
      });
      const collected = evidenceGameRows.filter(row => state.collectedEvidence[row.id]);
      window.PageViews.mark("evidence", "case", { count: collected.length });
      renderCollectedEvidenceCards(collected);
      renderEventInspector();
    }

    function inspectEvidenceRow(id) {
      state.selectedEvidenceRow = id;
      window.PageViews.show("evidence", "events");
      els.evidenceLogRows.querySelectorAll("[data-evidence-row]").forEach(button => button.setAttribute("aria-pressed", String(button.dataset.evidenceRow === id)));
      renderEventInspector();
    }

    function renderCollectedEvidenceCards(collected) {
      if (!els.collectedEvidenceList) return;
      if (!setHTML(els.collectedEvidenceList, collected.length ? collected.map(row => {
        const record = typeof state.collectedEvidence[row.id] === "object" ? state.collectedEvidence[row.id] : null;
        const hash = record?.sha256 || "calculating";
        const history = (record?.custody || []).slice(-4).map(item => entryRow(escapeHtml(item.time), `<b>${escapeHtml(item.actor)}</b> ${escapeHtml(String(item.action).toLowerCase())}${item.details ? `. ${escapeHtml(item.details)}` : ""}`)).join("");
        return `<article class="case-item">
          <h3>${row.id} ${row.source} evidence</h3>
          <p>${escapeHtml(state.evidenceNotes[row.id] || row.details)}</p>
          <p class="case-item-meta">${row.confidence} confidence, integrity ${escapeHtml(String(record?.integrity || "PENDING").toLowerCase())}, marked ${escapeHtml(String(record?.status || "Relevant").toLowerCase())}</p>
          <label class="field case-technique">ATT&amp;CK technique
            <select data-tag-evidence="${row.id}"><option value="" disabled ${state.attackTags[row.id] ? "" : "selected"}>Choose a technique</option>${lesson.techniques.map(([id]) => `<option value="${id}" ${state.attackTags[row.id] === id ? "selected" : ""}>${escapeHtml(techniqueName(id))}</option>`).join("")}</select>
          </label>
          <div class="actions">
            <button class="btn" type="button" data-view-evidence="${row.id}">View</button>
            <button class="btn" type="button" data-note-evidence="${row.id}">Add note</button>
            <button class="btn ghost" type="button" data-status-evidence="${row.id}" data-status-value="Irrelevant">Mark irrelevant</button>
            <button class="btn ghost" type="button" data-status-evidence="${row.id}" data-status-value="Excluded From Report">Exclude from report</button>
          </div>
          <details class="more" data-key="custody-${row.id}">
            <summary>Chain of custody</summary>
            <dl class="kv">${kvRows([
              ["SHA-256", escapeHtml(hash === "calculating" ? hash : `${hash.slice(0, 24)}...`)],
              ["Collected by", escapeHtml(record?.collector || (state.user ? state.user.name : state.role))],
              ["Collected at", escapeHtml(record?.collectedAt || row.time)],
              ["Source", escapeHtml(record?.source || row.sourceHost)],
              ["Size", `${Number(record?.originalSize || row.text.length).toLocaleString()} bytes`]
            ])}</dl>
            <div class="entry-list">${history || `<p class="empty">Custody history pending.</p>`}</div>
          </details>
        </article>`;
      }).join("") : `<p class="empty">Nothing collected yet. Open Log events, pick one, and add it to the case.</p>`)) return;
      els.collectedEvidenceList.querySelectorAll("[data-tag-evidence]").forEach(select => select.addEventListener("change", () => {
        const id = select.dataset.tagEvidence;
        state.attackTags[id] = select.value;
        logAction(`${id} matched to ${techniqueName(select.value)}`);
        renderEvidenceGame();
        renderObjective();
        els.collectedEvidenceList.querySelector(`[data-tag-evidence="${id}"]`)?.focus();
      }));
      els.collectedEvidenceList.querySelectorAll("[data-view-evidence]").forEach(button => button.addEventListener("click", () => inspectEvidenceRow(button.dataset.viewEvidence)));
      els.collectedEvidenceList.querySelectorAll("[data-note-evidence]").forEach(button => button.addEventListener("click", () => {
        state.evidenceNotes[button.dataset.noteEvidence] = "Analyst note: part of the incident timeline, kept for the final report.";
        const record = state.collectedEvidence[button.dataset.noteEvidence];
        if (record && typeof record === "object") record.custody.push({ time: incidentTime(), actor: state.user ? state.user.name : state.role, action: "NOTE ADDED", details: state.evidenceNotes[button.dataset.noteEvidence] });
        logAction(`Analyst note added to ${button.dataset.noteEvidence}`);
        renderEvidenceGame();
        renderReportBuilder();
      }));
      els.collectedEvidenceList.querySelectorAll("[data-status-evidence]").forEach(button => button.addEventListener("click", () => {
        const id = button.dataset.statusEvidence;
        const status = button.dataset.statusValue;
        let updated = null;
        if (scenarioRuntime) {
          updated = scenarioRuntime.setEvidenceStatus(id, status, state.user ? state.user.name : state.role);
          if (updated) state.collectedEvidence[id] = updated;
        }
        if (!updated && state.collectedEvidence[id] && typeof state.collectedEvidence[id] === "object") {
          state.collectedEvidence[id].status = status;
          state.collectedEvidence[id].custody.push({ time: incidentTime(), actor: state.user ? state.user.name : state.role, action: `STATUS: ${status.toUpperCase()}`, details: "Evidence retained with non-destructive disposition" });
        }
        logAction(`Evidence status updated: ${id} -> ${status}`);
        renderEvidenceGame();
        renderReportBuilder();
      }));
    }

    function renderEventInspector() {
      if (!els.eventInspector || ["AppSec Engineer", "Legal/Compliance"].includes(state.role)) return;
      const row = logRows().find(item => item.id === state.selectedEvidenceRow);
      htmlCache.delete(els.eventInspector);
      if (!row) {
        els.eventInspector.innerHTML = `<p class="empty">Pick an event, then decide if it belongs in the case.</p>`;
        return;
      }
      const inCase = Boolean(state.collectedEvidence[row.id]);
      const ruledOut = Boolean(state.ruledOut[row.id]);
      const why = inCase ? row.details : ruledOut && !evidenceGameRows.some(item => item.id === row.id) ? whyNotEvidence(scenarioRuntime.getEvent(row.id)) : "";
      els.eventInspector.innerHTML = `
        <h3>${row.source} event at ${row.time}</h3>
        <p><code>${escapeHtml(row.text.replace(/^\d\d:\d\d:\d\d\s*/, ""))}</code></p>
        ${why ? `<p>${escapeHtml(why)}</p>` : ""}
        <dl class="kv">${kvRows([
          ["Source IP", escapeHtml(row.ip)],
          ["Host", escapeHtml(row.sourceHost)]
        ])}</dl>
        <div class="actions">
          <button class="btn primary" type="button" data-inspector-action="add" ${inCase ? "disabled" : ""}>${inCase ? "In case file" : "Add to case"}</button>
          ${inCase || ruledOut ? "" : `<button class="btn ghost" type="button" data-inspector-action="dismiss">Rule out</button>`}
        </div>
        <div class="follow-up"><span>Look further in the SIEM</span>
          ${row.ip === "n/a" ? "" : `<button class="text-btn" type="button" data-inspector-action="ip">Same address</button>`}
          <button class="text-btn" type="button" data-inspector-action="host">Same host</button>
        </div>`;
      els.eventInspector.querySelectorAll("[data-inspector-action]").forEach(button => button.addEventListener("click", async () => {
        const action = button.dataset.inspectorAction;
        if (action === "add") await addToCase(row.id);
        if (action === "dismiss") {
          state.ruledOut[row.id] = true;
          if (row.suspicious) state.attackerProgress = clamp(state.attackerProgress + 4, 0, 100);
          logAction(`${row.source} event at ${row.time} ruled out`);
          renderMetrics();
        }
        if (action === "ip" || action === "host") {
          showPage("siem");
          pivotSiem(action === "ip" ? "src_ip" : "hostname", action === "ip" ? row.ip : row.sourceHost);
          return;
        }
        renderEvidenceGame();
      }));
    }

    function inboxRiskMeta(severity) {
      const level = String(severity || "LOW").toUpperCase();
      if (level === "HIGH") return { className: "risk-high", label: "High risk", score: 86 };
      if (level === "MEDIUM") return { className: "risk-medium", label: "Medium risk", score: 58 };
      return { className: "risk-low", label: "Low risk", score: 24 };
    }

    function inboxStatusClass(status) {
      return `status-${String(status || "NEW").toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
    }

    function renderRiskListRow({ id, time, title, asset, status, risk, selected = false, actionLabel = "Review", dataName }) {
      return `<button class="inbox-alert ${risk.className} ${selected ? "active" : ""}" type="button" ${dataName}="${id}" data-risk="${risk.label}">
        <span class="inbox-time">${time}</span>
        <span class="inbox-content">
          <b>${title}</b>
          <span class="inbox-meta">${asset}</span>
        </span>
        <span class="inbox-badges"><span class="risk-badge">${risk.label}</span><span class="status-badge ${inboxStatusClass(status)}">${status}</span></span>
        <span class="inbox-row-action">${actionLabel}</span>
      </button>`;
    }

    function renderSocInbox() {
      if (!els.socInbox) return;
      els.socInbox.className = "inbox-list";
      if (state.role === "Incident Commander") {
        renderCommanderUpdates();
        return;
      }
      const sortedAlerts = [...inboxAlerts].sort((a, b) => inboxRiskMeta(b.sev).score - inboxRiskMeta(a.sev).score);
      els.socInbox.innerHTML = sortedAlerts.map(alert => renderRiskListRow({
        id: alert.id,
        time: alert.timestamp,
        title: alert.title,
        asset: alert.asset,
        status: state.inboxStatuses[alert.id] || "NEW",
        risk: inboxRiskMeta(alert.sev),
        selected: state.selectedInbox === alert.id,
        actionLabel: "Open",
        dataName: "data-alert"
      })).join("");
      els.socInbox.querySelectorAll("button").forEach(button => {
        button.addEventListener("click", () => {
          const alert = inboxAlerts.find(item => item.id === button.dataset.alert);
          const risk = inboxRiskMeta(alert.sev);
          const status = state.inboxStatuses[alert.id] || "NEW";
          state.selectedInbox = alert.id;
          openDrawer(`${alert.title}`, `<div class="inbox-drawer-summary ${risk.className}">
              <span class="risk-badge">${risk.label}</span>
              <span class="status-badge ${inboxStatusClass(status)}">${status}</span>
              <span>${alert.detail}</span>
            </div>
            <dl class="kv">${kvRows([
              ["Asset", alert.asset],
              ["Source IP", alert.sourceIp],
              ["Destination", alert.destination],
              ["Rule", alert.rule],
              ["Time", alert.timestamp],
              ["Request", `<code>${escapeHtml(alert.request)}</code>`],
              ["Related", alert.related.join("<br>")]
            ])}</dl>
            <div class="actions">
              <button class="btn primary" data-inbox-action="investigate" type="button">Investigate</button>
              <button class="btn" data-inbox-action="assign" type="button">Assign to me</button>
              <button class="btn" data-inbox-action="escalate" type="button">Escalate</button>
              <button class="btn ghost" data-inbox-action="dismiss" type="button">Dismiss as false positive</button>
              <button class="btn ghost" data-inbox-action="resolve" type="button">Resolve</button>
            </div>`);
          document.querySelectorAll("[data-inbox-action]").forEach(actionButton => actionButton.addEventListener("click", () => handleInboxAction(alert, actionButton.dataset.inboxAction)));
          renderSocInbox();
        });
      });
    }

    function renderCommanderUpdates() {
      const updates = activeCase.commanderUpdates ? activeCase.commanderUpdates() : [
        { time: "09:12", source: "SOC Analyst", title: "Possible exploitation detected", status: `Confidence: ${Math.round(commanderConfidence())}%`, action: "View handoff", risk: "HIGH", detail: "WAF and DB signals indicate possible customer-portal exploitation." },
        { time: "09:15", source: "Database team", title: "Unusual read volume confirmed", status: "Impact assessment pending", action: "Request update", risk: "HIGH", detail: "Read volume exceeds baseline and may affect customer records." },
        { time: "09:17", source: "AppSec", title: "Vulnerable endpoint identified", status: state.patchTested ? "Patch tested" : "Patch ETA: 12 minutes", action: "Assign owner", risk: "MEDIUM", detail: "Engineering has located the likely vulnerable route." },
        { time: "09:19", source: "Customer support", title: "3 customer reports received", status: "Customer impact not confirmed", action: "Acknowledge", risk: "MEDIUM", detail: "Support reports may indicate customer-visible data exposure." }
      ];
      els.socInbox.className = "inbox-list";
      els.socInbox.innerHTML = updates.map((item, index) => renderRiskListRow({
        id: String(index),
        time: item.time,
        title: item.title,
        asset: `${item.source}. ${item.status}`,
        status: item.action,
        risk: inboxRiskMeta(item.risk),
        actionLabel: "Open",
        dataName: "data-command-update"
      })).join("");
      els.socInbox.querySelectorAll("[data-command-update]").forEach(button => button.addEventListener("click", () => {
        const item = updates[Number(button.dataset.commandUpdate)];
        const risk = inboxRiskMeta(item.risk);
        openDrawer(item.title, `<div class="inbox-drawer-summary ${risk.className}">
            <span class="risk-badge">${risk.label}</span>
            <span>${item.detail}</span>
          </div>
          <dl class="kv">${kvRows([["From", item.source], ["Time", item.time], ["Status", item.status]])}</dl>
          <div class="actions">
            <button class="btn primary" type="button" data-update-action="ack">Acknowledge</button>
            <button class="btn" type="button" data-update-action="more">Request update</button>
            <button class="btn" type="button" data-update-action="owner">Assign owner</button>
          </div>`);
        document.querySelectorAll("[data-update-action]").forEach(actionButton => actionButton.addEventListener("click", () => {
          const action = actionButton.dataset.updateAction;
          logAction(`${action === "ack" ? "Acknowledged" : action === "more" ? "Requested update for" : "Assigned owner for"} ${item.source} handoff`, "Incident Commander");
          if (action === "more") state.evidence = clamp(state.evidence + 4, 0, 100);
          if (action === "owner") state.score += 4;
          closeDrawer();
          renderMetrics();
        }));
      }));
    }

    function handleInboxAction(alert, action) {
      if (action === "assign") {
        state.inboxStatuses[alert.id] = "ASSIGNED";
        logAction(`Assigned SOC alert to self: ${alert.title}`);
        if (alert.real && state.detectedTime === null) state.detectedTime = state.elapsedSeconds;
        if (alert.real && state.incidentClock.detectedAt === null) state.incidentClock.detectedAt = state.elapsedSeconds;
        if (alert.real && state.incidentClock.acknowledgedAt === null) state.incidentClock.acknowledgedAt = state.elapsedSeconds;
        toast("Alert assigned", `${alert.title} is now owned by ${state.user ? state.user.name : state.role}.`);
      }
      if (action === "investigate") {
        state.inboxStatuses[alert.id] = "INVESTIGATING";
        logAction(`Opened SOC alert: ${alert.title}`);
        if (alert.real && state.detectedTime === null) state.detectedTime = state.elapsedSeconds;
        if (alert.real && state.incidentClock.detectedAt === null) state.incidentClock.detectedAt = state.elapsedSeconds;
        if (alert.real) {
          state.score += 8;
          state.evidence = clamp(state.evidence + 6, 0, 100);
          state.attackerHold = Math.max(state.attackerHold, 25);
          toast(...(activeCase.inboxText?.real || ["Correct alert selected", "WAF alert moved to INVESTIGATING. Evidence +6%"]));
        } else {
          state.attackerProgress = clamp(state.attackerProgress + 6, 0, 100);
          toast("False positive investigated", "Time spent here let attacker progress +6%.", "bad");
        }
      }
      if (action === "dismiss") {
        state.inboxStatuses[alert.id] = "DISMISSED";
        logAction(`Dismissed SOC alert: ${alert.title}`);
        toast(alert.real ? "Risky dismissal" : "False positive dismissed", alert.real ? "Real incident dismissed. Attacker progress +15%." : "Queue cleaned.", alert.real ? "bad" : "good");
        if (alert.real) {
          state.attackerProgress = clamp(state.attackerProgress + 15, 0, 100);
          noteMistake("dismissed", ...(activeCase.inboxText?.dismissed || ["You dismissed the SQL injection alert", "The payload in the request and the unusual response size showed a real attack."]));
        }
      }
      if (action === "escalate") {
        if (alert.real && !socScoped()) {
          const why = activeCase.inboxText?.notReady || ["You escalated before the evidence was ready", "The Incident Commander needs the HTTP, WAF and database records to decide on containment."];
          noteMistake("escalate", ...why);
          toast("Escalation blocked", why[1], "bad");
          showPage("evidence");
          renderEvidenceGame();
          return;
        }
        if (state.inboxStatuses[alert.id] === "ESCALATED" || (alert.real && socEscalated())) {
          toast("Already escalated", "The Incident Commander has this alert.", "warn");
          return;
        }
        state.inboxStatuses[alert.id] = "ESCALATED";
        if (!alert.real) noteMistake("falseAlarm", `You escalated a false alarm: ${alert.title}`, lesson.falseAlarms[alert.id] || "The alert details explain the activity.");
        if (alert.real && state.incidentClock.escalatedAt === null) state.incidentClock.escalatedAt = state.elapsedSeconds;
        if (alert.real) updateHandoff("commander", `SOC escalation: confidence ${Math.round(commanderConfidence())}% | ${activeCase.inboxText?.handoff || "247 records potentially accessed."}`);
        state.approvals.push({ id: `APR-${String(42 + state.approvals.length).padStart(4, "0")}`, type: `${alert.title} escalation`, status: "pending", elapsed: 0, needsInfo: false, requester: state.user ? state.user.name : state.role, owner: "Incident Commander", escalation: alert.id, evidenceAttached: alert.real, evidenceAtRequest: state.evidence, impact: activeCase.commanderOptions && alert.real ? "None yet. Approving means you take command." : undefined, reason: alert.detail });
        logAction(`Escalated SOC alert: ${alert.title}`);
        toast("Escalation created", "Incident Commander approval queue updated.");
      }
      if (action === "resolve") {
        state.inboxStatuses[alert.id] = "RESOLVED";
        logAction(`Resolved SOC alert: ${alert.title}`);
        toast("Alert resolved", "SOC inbox status updated.");
      }
      renderSocInbox();
      renderMetrics();
      renderObjective();
      renderApprovals();
    }

    function renderKillGame() {
      if (!els.killGameEvents) return;
      els.killGameEvents.innerHTML = killGameItems.map(item => `<button class="event-token ${state.selectedKillEvent === item.id ? "selected" : ""}" type="button" data-kill-event="${item.id}">${item.text}</button>`).join("");
      const phases = ["Recon", "Exploit", "Enumerate", "Contain", "Recover"];
      els.killGameBuckets.innerHTML = phases.map(phase => {
        const assigned = killGameItems.filter(item => state.killAssignments[item.id] === phase);
        const correct = assigned.length && assigned.every(item => item.phase === phase);
        return `<button class="phase-bucket ${correct ? "correct" : ""}" type="button" data-bucket="${phase}"><b>${phase}</b><br>${assigned.map(item => item.text).join("<br>") || "Drop selected event here"}</button>`;
      }).join("");
      els.killGameEvents.querySelectorAll("button").forEach(button => button.addEventListener("click", () => {
        state.selectedKillEvent = button.dataset.killEvent;
        renderKillGame();
      }));
      els.killGameBuckets.querySelectorAll("button").forEach(button => button.addEventListener("click", () => {
        if (!state.selectedKillEvent) return;
        state.killAssignments[state.selectedKillEvent] = button.dataset.bucket;
        state.selectedKillEvent = null;
        const correctCount = killGameItems.filter(item => state.killAssignments[item.id] === item.phase).length;
        els.killGameStatus.textContent = `Attack path confidence: ${correctCount * 20}%`;
        if (correctCount === killGameItems.length) {
          state.evidence = clamp(state.evidence + 15, 0, 100);
          state.score += 20;
        }
        renderKillGame();
        renderMetrics();
      }));
    }

    function renderAppSecMetrics() {
      const residualRisk = state.patchDeployed ? "VERY LOW" : state.patchTested && state.appsecPatchApplied ? "LOW" : state.appsecPatchApplied ? "MEDIUM" : "HIGH";
      renderFigures(els.appsecMetrics, [
        ["Exploitability", state.appsecExploitReproduced ? "CONFIRMED" : "HIGH"],
        ["Patch", state.appsecPatchApplied ? "READY" : "NOT STARTED"],
        ["Tests", state.patchTested ? "4 / 4 PASSED" : "0 / 4"],
        ["Residual risk", residualRisk],
        ["Vulnerability", "SQL Injection"],
        ["Endpoint", "/customers"],
        ["Root cause", state.appsecRootCauseConfirmed ? "CONFIRMED" : "NOT VALIDATED"],
        ["Deployment", state.patchDeployed ? "APPROVED" : state.appsecDeploymentRequested ? "PENDING COMMANDER APPROVAL" : "NOT REQUESTED"]
      ]);
    }

    function appsecSteps() {
      const accepted = Boolean(state.appsecHandoffAccepted);
      return [
        { view: "handoff", label: "Handoff", done: accepted, open: true },
        { view: "reproduce", label: "Reproduce", done: Boolean(state.appsecExploitReproduced), open: accepted, locked: "This opens once you accept the handoff." },
        { view: "inspect", label: "Inspect code", done: Boolean(state.appsecRootCauseConfirmed), open: accepted, locked: "This opens once you accept the handoff." },
        { view: "patch", label: "Patch", done: Boolean(state.appsecPatchApplied), open: Boolean(state.appsecRootCauseConfirmed), locked: "Confirm the root cause first, so the patch fixes the right thing." },
        { view: "test", label: "Test", done: Boolean(state.patchTested), open: Boolean(state.appsecPatchApplied), locked: "There is nothing to test until a patch is applied." },
        { view: "deploy", label: "Deploy", done: Boolean(state.appsecDeploymentRequested || state.patchDeployed), open: Boolean(state.patchTested), locked: "The patch has to pass its tests before you can ask for deployment." }
      ];
    }

    // Small things a role can do while its handoff has not arrived yet.
    function standbyActions(name, lead, actions) {
      return `<p class="waiting">${lead}</p>
        <div class="follow-up"><span>While you wait</span>${actions.map(([id, label]) => `<button class="text-btn" type="button" data-standby="${name}:${id}">${label}</button>`).join("")}</div>`;
    }

    function renderAppSec() {
      if (!els.appsecCode || !lesson.rootCause) return;
      renderAppSecMetrics();
      const accepted = Boolean(state.appsecHandoffAccepted);
      const assigned = appsecReady() || accepted;
      const residualRisk = state.patchDeployed ? "Very low" : state.patchTested && state.appsecPatchApplied ? "Low" : state.appsecPatchApplied ? "Medium" : "High";
      const approval = state.patchDeployed ? "Approved by the Commander" : state.appsecDeploymentRequested ? "Waiting for the Incident Commander" : "Not requested";
      setHTML(els.appsecWarRoomSummary, kvRows([
        ["SOC finding", "Suspected SQL injection on <code>/customers?id=</code>"],
        ["Root cause", state.appsecRootCauseConfirmed ? "Confirmed in customerController.js:43" : "Needs a code trace"],
        ["Patch", state.appsecPatchApplied ? "PATCH-204 ready" : "Not built"],
        ["Tests", state.patchTested ? "4 of 4 passed" : "Not run"],
        ["Deployment", approval]
      ]));

      if (setHTML(els.appsecHandoff, !assigned
        ? `<dl class="kv">${kvRows([
            ["Incident", "INC-2026-0812"],
            ["Known signal", "Suspicious activity on <code>/customers</code>"],
            ["SOC validation", socScoped() ? "Scoped" : socValidated() ? "In progress" : "Pending"],
            ["Assigned to you", "Nothing yet"]
          ])}</dl>${standbyActions("appsec", "The Incident Commander has not assigned the fix yet. You can read the context, but reproduction needs an assignment.", [
            ["context", "Review public incident context"],
            ["asset", "Check app ownership and build"],
            ["soc", "Ask SOC for technical evidence"]
          ])}`
        : `<dl class="kv">${kvRows([
            ["Finding", "Suspected SQL injection"],
            ["Endpoint", "<code>GET /customers?id=</code>"],
            ["Source", "198.51.100.24"],
            ["Observed payload", "<code>12 UNION SELECT email,password_hash FROM users--</code>"],
            ["SOC confidence", `${Math.round(commanderConfidence())}%`],
            ["Evidence attached", "WAF-1192, HTTP-8841, DB-8841"],
            ["Requested of you", "Reproduce the exploit, find the root cause, prepare the fix"],
            ["Handoff version", handoffLine("appsec")]
          ])}</dl>`)) {
        els.appsecHandoff.querySelectorAll("[data-standby]").forEach(button => button.addEventListener("click", () => {
          const action = button.dataset.standby.split(":")[1];
          if (action === "context") logAction("AppSec reviewed public incident context", "AppSec Engineer");
          if (action === "asset") logAction("AppSec checked customer-portal-prod ownership and current build", "AppSec Engineer");
          if (action === "soc") {
            updateHandoff("appsec", "AppSec requested WAF/HTTP/DB artifacts before remediation assignment.");
            logAction("AppSec requested technical evidence from SOC", "AppSec Engineer");
          }
          toast("Logged", "Added to the incident timeline.");
          renderRecentActions();
        }));
      }
      els.acceptAppsecHandoffBtn.hidden = !assigned;
      els.acceptAppsecHandoffBtn.disabled = accepted;
      setText(els.acceptAppsecHandoffBtn, accepted ? "Handoff accepted" : "Accept handoff");
      els.runBaselineBtn.disabled = !accepted || state.appsecBaselineRun;
      setText(els.runBaselineBtn, state.appsecBaselineRun ? "Baseline captured" : "Run baseline");
      els.runExploitBtn.disabled = !accepted || state.appsecExploitReproduced;
      setText(els.runExploitBtn, state.appsecExploitReproduced ? "Exploit reproduced" : "Run safely");
      els.inspectCodeBtn.disabled = !accepted;
      els.confirmRootCauseBtn.disabled = !accepted || !state.appsecTraceInspected || !state.rootCauseLine || state.appsecRootCauseConfirmed;
      setText(els.confirmRootCauseBtn, state.appsecRootCauseConfirmed ? "Root cause confirmed" : "Confirm root cause");
      els.applyPatchBtn.disabled = !state.appsecRootCauseConfirmed || !state.appsecSelectedPatch || state.appsecPatchApplied;
      setText(els.applyPatchBtn, state.appsecPatchApplied ? "PATCH-204 applied" : "Apply selected patch");
      els.testPatchBtn.disabled = !state.appsecPatchApplied || state.patchTested;
      setText(els.testPatchBtn, state.patchTested ? "Tests passed" : "Run test suite");
      els.deployPatchBtn.disabled = !state.patchTested || state.appsecDeploymentRequested || state.patchDeployed;
      setText(els.deployPatchBtn, state.patchDeployed ? "Deployment approved" : state.appsecDeploymentRequested ? "Waiting for the Commander" : "Request deployment");

      const base = state.appsecBaselineRun;
      const hit = state.appsecExploitReproduced;
      const pending = `<span class="is-muted">Not run</span>`;
      setHTML(els.appsecRepro, `<thead><tr><th scope="col">Compare</th><th scope="col">Normal request</th><th scope="col">Injected request</th></tr></thead>
        <tbody>
          <tr><th scope="row">Value of <code>id</code></th><td><code>12</code></td><td><code>12 UNION SELECT ...</code></td></tr>
          <tr><th scope="row">Response</th><td>${base ? "200 OK" : pending}</td><td>${hit ? "200 OK" : pending}</td></tr>
          <tr><th scope="row">Size</th><td>${base ? "11.2 KB" : pending}</td><td>${hit ? "48.2 KB (+37.0 KB)" : pending}</td></tr>
          <tr><th scope="row">Rows returned</th><td>${base ? "1 customer" : pending}</td><td>${hit ? "Rows from another table" : pending}</td></tr>
          <tr><th scope="row">Database audit</th><td>${base ? "Normal" : pending}</td><td>${hit ? "web_portal_ro query pattern changed" : pending}</td></tr>
        </tbody>`);

      setText(els.appsecCode, state.appsecPatchApplied ?
        `controllers/customerController.js

40 | async function getCustomer(req, res) {
41 |   const id = req.query.id;
42 |   const query =
43 |     "SELECT name, email FROM customers WHERE id = ?";
44 |
45 |   const rows = await db.execute(query, [id]);
46 |   return res.json(rows);
47 | }

Patch: parameterized query with bound id parameter.` :
        `controllers/customerController.js

40 | async function getCustomer(req, res) {
41 |   const id = req.query.id;
42 |   const query =
43 |     "SELECT name, email FROM customers WHERE id=" + id;
44 |
45 |   const rows = await db.query(query);
46 |   return res.json(rows);
47 | }

${state.appsecTraceInspected ? "Trace: req.query.id -> id -> query -> db.query()\nThe value from the request ends up inside the SQL that runs." : "Select Inspect code to trace user input to SQL execution."}${state.appsecRootCauseConfirmed ? "\nRoot cause confirmed: dynamic SQL construction without parameterization." : ""}`);

      const confirmed = state.appsecRootCauseConfirmed;
      const pickedLine = confirmed ? lesson.rootCause.right : state.rootCauseLine;
      if (setHTML($("rootCauseOptions"), state.appsecTraceInspected ? lesson.rootCause.options.map(([id, label, code]) => `<button class="option ${pickedLine === id ? "selected" : ""}" type="button" data-root-line="${id}" aria-pressed="${pickedLine === id}" ${confirmed ? "disabled" : ""}><strong>${label}</strong><span><code>${escapeHtml(code)}</code></span></button>`).join("") : "")) {
        $("rootCauseOptions").querySelectorAll("[data-root-line]").forEach(button => button.addEventListener("click", () => {
          state.rootCauseLine = button.dataset.rootLine;
          setHTML($("rootCauseFeedback"), "");
          renderAppSec();
          renderObjective();
          $("rootCauseOptions").querySelector(`[data-root-line="${state.rootCauseLine}"]`).focus();
        }));
      }
      $("rootCauseQuestion").hidden = !state.appsecTraceInspected;

      if (setHTML(els.patchBuilder, lesson.patches.options.map(([id, label, note]) => `<button class="option ${state.appsecSelectedPatch === id ? "selected" : ""}" type="button" data-appsec-patch="${id}" aria-pressed="${state.appsecSelectedPatch === id}" ${state.appsecPatchApplied ? "disabled" : ""}><strong>${label}</strong><span>${note}</span></button>`).join(""))) {
        els.patchBuilder.querySelectorAll("[data-appsec-patch]").forEach(button => button.addEventListener("click", () => {
          state.appsecSelectedPatch = button.dataset.appsecPatch;
          setHTML($("patchFeedback"), "");
          renderAppSec();
          renderObjective();
          const selected = els.patchBuilder.querySelector(`[data-appsec-patch="${state.appsecSelectedPatch}"]`);
          if (selected) selected.focus();
        }));
      }

      setHTML(els.appsecTests, ["Normal customer lookup still works", "Invalid ID is rejected", "SQL injection payload is blocked", "Authorization behavior is preserved"]
        .map(label => `<div class="ready-row ${state.patchTested ? "done" : ""}"><span class="row-mark" aria-hidden="true"></span><span>${label}</span>${rowValue(state.patchTested ? "Passed" : "Not run")}</div>`).join(""));
      setHTML(els.deploymentPackage, `${state.patchDeployed ? `<div class="success-banner"><strong>Remediation complete</strong><span>The exploit no longer works, normal traffic is preserved, and residual risk is very low.</span></div>` : ""}
        <dl class="kv">${kvRows([
          ["Patch", state.appsecPatchApplied ? "PATCH-204, parameterized query" : "Not built"],
          ["Endpoint", "<code>/customers</code>"],
          ["Tests", state.patchTested ? "Passed" : "Not run"],
          ["Residual risk", residualRisk],
          ["Approval", approval],
          ["Verified in production", state.patchDeployed ? "Yes, exploit no longer reproducible" : "After deployment"]
        ])}</dl>`);
      renderStepFlow("appsec", appsecSteps());
    }

    function legalClassCount() {
      return Object.keys(state.legalDataClasses).filter(key => state.legalDataClasses[key]).length;
    }

    function legalSteps() {
      const accepted = Boolean(state.legalHandoffAccepted);
      const locked = "This opens once you accept the handoff.";
      return [
        { view: "handoff", label: "Handoff", done: accepted, open: true },
        { view: "data", label: "Data types", done: legalClassCount() >= 2, open: accepted, locked },
        { view: "exposure", label: "Exposure", done: Boolean(state.legalExposureSaved), open: accepted, locked },
        { view: "decision", label: "Decision", done: Boolean(state.legalDecisionRecorded), open: Boolean(state.legalExposureSaved), locked: "Save the exposure assessment first. The decision rests on it." },
        { view: "record", label: "Notices and record", done: Boolean(state.legalDecisionRecorded) && Object.keys(state.legalComms).length >= 2, open: accepted, locked }
      ];
    }

    function renderLegal() {
      if (!els.legalFacts) return;
      const accepted = Boolean(state.legalHandoffAccepted);
      const assigned = legalReady() || accepted;
      const classCount = legalClassCount();
      const breachConfirmed = state.legalBreachStatus === "CONFIRMED";
      if (breachConfirmed && state.legalClockStartedAt === null) state.legalClockStartedAt = state.elapsedSeconds;
      const reviewComplete = state.legalDecisionRecorded && Object.keys(state.legalComms).length >= 2;
      const remaining = state.legalClockStartedAt === null ? null : Math.max(0, 72 * 3600 - (state.elapsedSeconds - state.legalClockStartedAt));
      const pad = value => String(value).padStart(2, "0");
      const clock = remaining === null ? "Not started" : reviewComplete ? "Completed" : `${pad(Math.floor(remaining / 3600))}:${pad(Math.floor((remaining % 3600) / 60))}:${pad(remaining % 60)} left`;
      const personalData = state.legalExposureSaved ? "CONFIRMED" : classCount > 0 ? "UNDER REVIEW" : "UNKNOWN";
      const subjects = state.legalExposureSaved ? activeCase.people : "Unknown";
      const threshold = state.legalDecisionRecorded ? "Met" : "Your decision";
      setText(els.regClock, clock);
      els.regClock.classList.toggle("active-clock", remaining !== null && !reviewComplete);
      renderFigures(els.complianceMetrics, [
        ["Breach status", breachConfirmed ? "CONFIRMED" : "UNDER ASSESSMENT"],
        ["Personal data", personalData],
        ["Data subjects", subjects],
        ["Regulatory clock", clock.replace(" left", "")],
        [activeCase.recordsLabel || "Records accessed", state.recordsExposed === null ? "UNCONFIRMED" : state.recordsExposed.toLocaleString()],
        ["Authority notification", state.legalAuthorityNotification],
        ["Evidence", state.legalDecisionRecorded ? "SUFFICIENT" : state.legalExposureSaved ? "PARTIAL" : "LOW"],
        ["Communications", Object.keys(state.legalComms).length >= 2 ? "REVIEWED" : state.legalComms.support ? "APPROVED" : "NOT APPROVED"]
      ]);

      if (setHTML(els.legalHandoff, !assigned
        ? `<dl class="kv">${kvRows([
            ["Personal data involved", "Unknown"],
            ["Affected people", "Unknown"],
            ["Data left the company", "Not established"],
            ["Notification assessment", "Not ready"]
          ])}</dl>${standbyActions("legal", "SOC has not confirmed the facts yet. A legal assessment needs confirmed facts, so there is nothing to accept for now.", [
            ["pii", "Monitor PII indicators"],
            ["facts", "Request confirmed facts"],
            ["wording", "Review safe holding language"]
          ])}`
        : `<dl class="kv">${kvRows([
            ["Incident", activeCase.incidentId],
            ["System", activeCase.system],
            ["Possibly exposed", activeCase.exposedData],
            ["Technical confidence", `${Math.round(commanderConfidence())}%`],
            ["Legal status", breachConfirmed ? "Confirmed breach" : "Under assessment"],
            ["Handoff version", handoffLine("legal")]
          ])}</dl>`)) {
        els.legalHandoff.querySelectorAll("[data-standby]").forEach(button => button.addEventListener("click", () => {
          const action = button.dataset.standby.split(":")[1];
          if (action === "pii") logAction("Legal monitored for personal-data indicators", "Legal/Compliance");
          if (action === "facts") {
            updateHandoff("legal", "Legal requested confirmed data classes, affected subjects, and exfiltration status.");
            logAction("Legal requested confirmed incident facts", "Legal/Compliance");
          }
          if (action === "wording") logAction("Legal reviewed preliminary holding-language constraints", "Legal/Compliance");
          toast("Logged", "Added to the incident timeline. No breach conclusion has been made.");
          renderRecentActions();
        }));
      }
      els.acceptLegalHandoffBtn.hidden = !assigned;
      els.acceptLegalHandoffBtn.disabled = accepted;
      setText(els.acceptLegalHandoffBtn, accepted ? "Legal handoff accepted" : "Accept legal handoff");

      const classes = lesson.dataLabels;
      if (setHTML(els.dataClassificationGrid, classes.map(([id, label]) => {
        const selected = Boolean(state.legalDataClasses[id]);
        return `<button class="check" type="button" data-data-class="${id}" aria-pressed="${selected}" ${state.legalExposureSaved ? "disabled" : ""}><span class="check-mark" aria-hidden="true"></span><b>${label}</b>${selected && state.legalExposureSaved ? `<span class="state is-good">Supported</span>` : ""}</button>`;
      }).join(""))) {
        els.dataClassificationGrid.querySelectorAll("[data-data-class]").forEach(button => button.addEventListener("click", () => {
          const id = button.dataset.dataClass;
          state.legalDataClasses[id] = !state.legalDataClasses[id];
          setHTML($("exposureFeedback"), "");
          renderLegal();
          renderPhases();
          renderObjective();
          renderReportBuilder();
          els.dataClassificationGrid.querySelector(`[data-data-class="${id}"]`).focus();
        }));
      }

      setHTML(els.exposureAssessment, `<dl class="kv">${kvRows([
        ["Was personal data accessed?", state.legalExposureSaved ? "Yes" : calm(personalData)],
        ["Did data leave the company?", "Not established"],
        ["Approximate people affected", subjects],
        ["Notification threshold", threshold],
        ["Risk to individuals", state.legalRiskLevel === "PENDING" ? "Pending review" : calm(state.legalRiskLevel)]
      ])}</dl>`);
      els.saveExposureBtn.disabled = !accepted || state.legalExposureSaved;
      setText(els.saveExposureBtn, state.legalExposureSaved ? "Assessment saved" : "Save assessment");

      setHTML(els.notificationDecision, `<dl class="kv">${kvRows([
        ["Personal data breach", calm(state.legalBreachStatus)],
        ["Risk to rights and freedoms", calm(state.legalRiskLevel)],
        ["Notify the authority", calm(state.legalAuthorityNotification)],
        ["Notify affected people", calm(state.legalSubjectNotification)]
      ])}</dl>`);
      const decided = state.legalDecisionRecorded;
      const questions = Object.entries(lesson.breachQuestions).map(([id, question]) => `<h4 id="legalQ-${id}">${question.title}</h4>
        <div class="option-list is-stacked" role="group" aria-labelledby="legalQ-${id}">${question.options.map(([value, label]) => `<button class="option ${state.legalAnswers[id] === value ? "selected" : ""}" type="button" data-legal-question="${id}" data-value="${value}" aria-pressed="${state.legalAnswers[id] === value}" ${decided ? "disabled" : ""}><strong>${label}</strong></button>`).join("")}</div>`).join("");
      const cites = evidenceGameRows.filter(row => state.collectedEvidence[row.id]).map(row => `<button class="check" type="button" data-legal-cite="${row.id}" aria-pressed="${Boolean(state.legalCites[row.id])}" ${decided ? "disabled" : ""}><span class="check-mark" aria-hidden="true"></span><b>${row.id} ${row.source}</b><span>${escapeHtml(row.text)}</span></button>`).join("");
      if (setHTML($("legalQuestions"), `${questions}<h4 id="legalCiteTitle">Which records prove it?</h4><div class="check-list" role="group" aria-labelledby="legalCiteTitle">${cites || `<p class="empty">The SOC Analyst has not collected any records yet.</p>`}</div>`)) {
        const redraw = selector => {
          setHTML(els.legalDecision, "");
          renderLegal();
          renderObjective();
          $("legalQuestions").querySelector(selector).focus();
        };
        $("legalQuestions").querySelectorAll("[data-legal-question]").forEach(button => button.addEventListener("click", () => {
          const { legalQuestion, value } = button.dataset;
          state.legalAnswers[legalQuestion] = value;
          redraw(`[data-legal-question="${legalQuestion}"][data-value="${value}"]`);
        }));
        $("legalQuestions").querySelectorAll("[data-legal-cite]").forEach(button => button.addEventListener("click", () => {
          const id = button.dataset.legalCite;
          state.legalCites[id] = !state.legalCites[id];
          redraw(`[data-legal-cite="${id}"]`);
        }));
      }
      els.recordLegalDecisionBtn.disabled = !state.legalExposureSaved || state.legalDecisionRecorded;
      setText(els.recordLegalDecisionBtn, state.legalDecisionRecorded ? "Decision recorded" : "Record legal decision");

      const row = (label, done, value = "") => `<div class="ready-row ${done ? "done" : ""}"><span class="row-mark" aria-hidden="true"></span><span class="row-label">${label}</span>${value ? rowValue(value) : ""}</div>`;
      setHTML(els.legalFacts, [
        ["Personal data classified", state.legalExposureSaved],
        ["Exposure assessment saved", state.legalExposureSaved],
        ["Regulatory clock started", state.legalClockStartedAt !== null],
        ["Legal decision recorded", state.legalDecisionRecorded],
        ["Two communications reviewed", Object.keys(state.legalComms).length >= 2]
      ].map(([label, done]) => row(label, done)).join(""));
      setHTML(els.notificationCenter, [
        ["Supervisory authority", state.legalAuthorityNotification === "REQUIRED" ? "Draft required" : "Assessment pending", state.legalAuthorityNotification === "REQUIRED"],
        ["Affected individuals", state.legalSubjectNotification === "REQUIRED" ? "Draft required" : "Assessment pending", state.legalSubjectNotification === "REQUIRED"],
        ["Executive and DPO briefing", state.legalDecisionRecorded ? "Ready" : "Pending", state.legalDecisionRecorded],
        ["Compliance record", state.legalDecisionRecorded ? "Preserved" : "Incomplete", state.legalDecisionRecorded]
      ].map(([label, value, done]) => row(label, done, value)).join(""));
      renderStepFlow("legal", legalSteps());
    }

    function approvalClock(item) {
      return `waiting ${String(Math.floor((item.elapsed || 0) / 60)).padStart(2, "0")}:${String((item.elapsed || 0) % 60).padStart(2, "0")}`;
    }

    // SOC asks; only the Commander can take the portal offline. Returns the open request, or null if refused.
    function requestPortalIsolation() {
      const open = state.approvals.find(item => item.type === "Portal Isolation" && item.status !== "rejected");
      if (open) {
        toast("Already requested", `${open.id} is ${open.status}.`, "warn");
        return open;
      }
      if (!(state.evidence >= 25 || state.collectedEvidence[activeCase.keyRecords[0]] || alertStatus() === "INVESTIGATING")) {
        toast("Approval blocked", "Collect or investigate at least one strong signal before requesting portal isolation.", "bad");
        logAction("Portal isolation request blocked: insufficient evidence");
        return null;
      }
      const item = { id: `APR-${String(42 + state.approvals.length).padStart(4, "0")}`, type: "Portal Isolation", status: "pending", elapsed: 0, requester: state.user ? state.user.name : state.role, owner: "Incident Commander", evidenceAttached: socScoped(), evidenceAtRequest: state.evidence, reason: "Block active exploitation path while preserving evidence and minimizing service impact.", impact: "Takes the customer portal offline until recovery." };
      state.approvals.push(item);
      logAction("Requested portal isolation approval");
      toast("Isolation requested", "The Incident Commander decides on it.");
      renderApprovals();
      return item;
    }

    // The one way a request gets approved, from the list or from the review drawer. Approving does what was asked.
    function approveRequest(item, note = "") {
      if (state.role !== (item.owner || "Incident Commander")) return false;
      if (!item.evidenceAttached) {
        item.needsInfo = true;
        item.status = "more information required";
        logAction(`Approval blocked pending validated evidence for ${item.type}`, "Incident Commander");
        toast("Approval blocked", "No validated evidence is attached yet. Ask SOC to attach it.", "bad");
        return false;
      }
      if (item.restore || item.type.includes("PATCH-204")) {
        deployPatch();
      } else if (/isolation/i.test(item.type)) {
        const action = item.type.startsWith("Targeted") ? "targeted" : "isolate";
        if (commandBlocked(action)) return false;
        applyCommanderDecision(action);
      } else if (item.escalation === activeCase.alertId && !state.commanderAccepted) {
        if (commandBlocked("accept")) return false;
        applyCommanderDecision("accept");
      }
      item.status = "approved";
      item.needsInfo = false;
      item.note = note || "Approved on current evidence.";
      logAction(`Approved ${item.id || "request"}: ${item.type}. ${item.note}`, "Incident Commander");
      return true;
    }

    function rejectRequest(item, note = "") {
      if (state.role !== (item.owner || "Incident Commander")) return;
      item.status = "rejected";
      item.note = note || "Rejected due to insufficient confidence or business impact.";
      // The requester can ask again after a rejection.
      if (item.restore || item.type.includes("PATCH-204")) state.appsecDeploymentRequested = false;
      logAction(`Rejected ${item.id || "request"}: ${item.type}. ${item.note}`, "Incident Commander");
      toast("Request rejected", "The requester can see your decision.", "warn");
    }

    function deployPatch() {
      if (state.patchDeployed) return;
      state.patchDeployed = true;
      if (scenarioRuntime) scenarioRuntime.recordDefenderAction(activeCase.deployed.action).forEach(applyRuntimeEvent);
      if (state.incidentClock.recoveredAt === null) state.incidentClock.recoveredAt = state.elapsedSeconds;
      updateHandoff("commander", activeCase.deployed.commander);
      updateHandoff("legal", activeCase.deployed.legal);
      state.risk = clamp(state.risk - 24, 0, 100);
      state.serviceHealth = activeCase.objectives ? 100 : clamp(state.serviceHealth - 3, 0, 100);
    }

    function refreshAfterDecision() {
      syncRuntimeState();
      renderApprovals();
      renderMetrics();
      renderCommanderWarRoom();
      renderReportBuilder();
    }

    function renderApprovals() {
      if (!els.approvalQueue) return;
      const changed = setHTML(els.approvalQueue, state.approvals.length ? state.approvals.map((item, index) => {
        const closed = ["approved", "rejected"].includes(item.status);
        const owner = item.owner || "Incident Commander";
        const mine = state.role === owner;
        const canAttach = !mine && owner === "Incident Commander" && !item.evidenceAttached;
        const evidence = item.evidenceAttached ? "Attached" : item.needsInfo ? `Needed before approval: ${activeCase.keyRecordNames} records` : "None validated yet";
        return `<li class="approval">
          <div class="approval-head">
            <h3>${item.type.charAt(0).toUpperCase() + item.type.slice(1)}</h3>
            <span class="state ${item.status === "approved" ? "is-good" : item.status === "rejected" ? "is-bad" : "is-warn"}">${item.status === "pending" ? `Pending, <span data-approval-clock="${index}"></span>` : calm(item.status.toUpperCase())}</span>
          </div>
          <p>${item.reason || "High-impact action requested during active incident."}</p>
          <dl class="kv">${kvRows([
            ["Impact on service", item.impact || "Security benefit must be balanced against service availability."],
            ["Evidence", `${evidence}. Quality at request: ${item.evidenceAtRequest ?? state.evidence}%`],
            ["Requested by", String(item.requester || (state.user ? state.user.name : state.role)).replace(" — ", ", ")],
            ["Decided by", item.owner || "Incident Commander"]
          ])}</dl>
          ${closed ? "" : mine ? `<div class="actions">
            <button class="btn primary" data-review-approval="${index}" type="button">Review decision</button>
            <button class="btn" data-approve="${index}" type="button">Approve</button>
            <button class="btn" data-reject="${index}" type="button">Reject</button>
            ${item.needsInfo ? "" : `<button class="btn ghost" data-more-info="${index}" type="button">Ask for more information</button>`}
          </div>` : `<p class="small">Waiting for ${owner === "Legal/Compliance" ? "Legal/Compliance" : "the Incident Commander"} to decide. Use Switch role to play that part.</p>
          ${canAttach ? `<div class="actions"><button class="btn" data-attach-evidence="${index}" type="button">Attach evidence</button></div>` : ""}`}
        </li>`;
      }).join("") : `<li class="empty">No requests yet. ${state.role === "SOC Analyst" ? "Use the buttons above to ask the Incident Commander or Legal for a decision." : "They appear here when another role needs a decision."}</li>`);
      els.approvalQueue.querySelectorAll("[data-approval-clock]").forEach(clock => setText(clock, approvalClock(state.approvals[Number(clock.dataset.approvalClock)])));
      if (!changed) return;
      els.approvalQueue.querySelectorAll("[data-review-approval]").forEach(button => button.addEventListener("click", () => {
        const item = state.approvals[Number(button.dataset.reviewApproval)];
        openDrawer("Review decision", `<p>${item.type}. ${item.reason || ""}</p>
          <dl class="kv">${kvRows([
            ["Request", item.id || "No number"],
            ["Security benefit", "High"],
            ["Business disruption", "Medium"],
            ["Evidence confidence", `${item.evidenceAtRequest || state.evidence}%`],
            ["Can be rolled back", "Yes"]
          ])}</dl>
          <div class="login-field"><label for="commanderDecisionNote">Commander note</label><input id="commanderDecisionNote" placeholder="Reason for decision"></div>
          <div class="actions"><button class="btn primary" id="confirmApproveDecision" type="button">Approve</button><button class="btn" id="confirmMoreEvidence" type="button">Request more evidence</button><button class="btn ghost" id="confirmRejectDecision" type="button">Reject</button></div>`);
        $("confirmApproveDecision").addEventListener("click", () => {
          approveRequest(item, $("commanderDecisionNote").value);
          closeDrawer();
          refreshAfterDecision();
        });
        $("confirmMoreEvidence").addEventListener("click", () => {
          item.status = "more information required";
          item.needsInfo = true;
          item.note = $("commanderDecisionNote").value || "Need stronger DB/egress evidence before high-impact action.";
          applyCommanderDecision("more");
          logAction(`Requested more evidence for ${item.id}: ${item.note}`, "Incident Commander");
          closeDrawer();
          renderApprovals();
        });
        $("confirmRejectDecision").addEventListener("click", () => {
          rejectRequest(item, $("commanderDecisionNote").value);
          closeDrawer();
          refreshAfterDecision();
        });
      }));
      els.approvalQueue.querySelectorAll("[data-attach-evidence]").forEach(button => button.addEventListener("click", () => {
        const item = state.approvals[Number(button.dataset.attachEvidence)];
        if (!Object.keys(state.collectedEvidence).length) {
          toast("No evidence to attach", "Collect a record in the Evidence Center first.", "bad");
          return;
        }
        item.evidenceAttached = true;
        item.needsInfo = false;
        item.status = "pending";
        logAction(`Evidence attached to approval: ${item.type}`);
        toast("Evidence attached", "Commander confidence improved.");
        renderApprovals();
      }));
      els.approvalQueue.querySelectorAll("[data-more-info]").forEach(button => button.addEventListener("click", () => {
        const item = state.approvals[Number(button.dataset.moreInfo)];
        item.needsInfo = true;
        item.status = "more information required";
        logAction(`Commander requested more information for ${item.type}`);
        toast("More info required", `Attach ${activeCase.keyRecordNames} records to the request.`, "bad");
        renderApprovals();
      }));
      els.approvalQueue.querySelectorAll("[data-approve]").forEach(button => button.addEventListener("click", () => {
        approveRequest(state.approvals[Number(button.dataset.approve)]);
        refreshAfterDecision();
      }));
      els.approvalQueue.querySelectorAll("[data-reject]").forEach(button => button.addEventListener("click", () => {
        rejectRequest(state.approvals[Number(button.dataset.reject)]);
        refreshAfterDecision();
      }));
    }

    let drawerOpener = null;

    function closeDrawer() {
      if (!els.eventDrawer) return;
      els.eventDrawer.classList.remove("open");
      els.eventDrawer.setAttribute("aria-hidden", "true");
      if (drawerOpener && drawerOpener.isConnected) drawerOpener.focus({ preventScroll: true });
      drawerOpener = null;
    }

    function openDrawer(title, body) {
      if (!els.eventDrawer.contains(document.activeElement)) drawerOpener = document.activeElement;
      els.eventDrawer.innerHTML = `<div class="drawer-card simulation-card" role="document"><div class="drawer-head"><h2 id="drawerTitle">${title}</h2><button class="btn ghost" id="closeDrawer" type="button">Close</button></div>${body}</div>`;
      els.eventDrawer.setAttribute("role", "dialog");
      els.eventDrawer.setAttribute("aria-modal", "true");
      els.eventDrawer.setAttribute("aria-labelledby", "drawerTitle");
      els.eventDrawer.setAttribute("aria-hidden", "false");
      els.eventDrawer.classList.add("open");
      $("closeDrawer").addEventListener("click", closeDrawer);
      $("closeDrawer").focus({ preventScroll: true });
    }

    function showContextMenu(x, y, evidenceId) {
      state.contextEvidenceId = evidenceId;
      els.contextMenu.style.display = "block";
      els.contextMenu.style.left = `${x}px`;
      els.contextMenu.style.top = `${y}px`;
    }

    // "Add to case" on any log event. Key records go into the case file; an unrelated one comes back with the reason.
    async function addToCase(id) {
      const event = scenarioRuntime?.getEvent(id);
      const key = evidenceGameRows.find(row => row.id === id || row.id === event?.evidenceId);
      if (key) {
        delete state.ruledOut[id];
        delete state.ruledOut[key.id];
        await collectEvidence(key.id);
        return;
      }
      if (!event || state.ruledOut[id]) return;
      const why = whyNotEvidence(event);
      if (!why) return toast("Part of the attack", "Good find. It leads up to the attack, but it is not one of the key records.", "good");
      state.ruledOut[id] = true;
      noteMistake("noise", `You added ${id} to the case`, why);
      logAction(`${id} checked and ruled out`);
      toast(`${id} does not belong in the case`, why, "bad");
      renderEvidenceGame();
    }

    async function collectEvidence(id) {
      const row = evidenceGameRows.find(item => item.id === id);
      if (!row || state.collectedEvidence[id]) return;
      const collector = state.user ? state.user.name : state.role;
      state.collectedEvidence[id] = {
        id,
        name: `${row.source} evidence`,
        type: row.source,
        source: row.sourceHost,
        collector,
        collectedAt: incidentTime(),
        originalSize: row.text.length,
        sha256: "calculating",
        integrity: "PENDING",
        status: "Relevant",
        custody: [
          { time: incidentTime(), actor: collector, action: "COLLECTED", details: "Artifact added to case record" }
        ],
        notes: row.details
      };
      const evidenceGain = row.id === "E-003" ? 16 : row.id === "E-005" ? 18 : row.id === "E-008" ? 22 : row.suspicious ? 10 : 3;
      if (row.suspicious) {
        state.evidence = clamp(state.evidence + evidenceGain, 0, 100);
        state.attackerHold = Math.max(state.attackerHold, 30);
        state.score += row.confidence === "High" ? 10 : 7;
        toast("Evidence preserved", `${row.id} added to case. Evidence quality +${evidenceGain}%`);
        logAction(`Collected evidence ${row.id}: ${row.source}`);
        activeCase.onCollect?.(id);
        if (id === "E-003") updateHandoff("commander", "HTTP exploit response attached; incident confidence improving.");
        if (id === "E-004") updateHandoff("commander", "WAF SQLI_GENERIC_17 correlated with customer endpoint.");
        if (id === "E-005") {
          updateHandoff("commander", "DB audit confirms 247 records potentially accessed.");
          updateHandoff("appsec", "Confirmed SQL injection evidence available for /customers?id=.");
          updateHandoff("legal", "DB access evidence available; personal-data assessment may be needed.");
        }
        if (id === "E-008") updateHandoff("legal", "Customer-impact signal added; external exfiltration still not established.");
        // The number is confirmed once the record that shows the access has a second one behind it, where the scenario has one.
        const others = activeCase.impactRecords.filter(item => item !== activeCase.dataRecord);
        if (activeCase.impactRecords.includes(id) && state.collectedEvidence[activeCase.dataRecord] && (!others.length || others.some(item => state.collectedEvidence[item]))) state.recordsExposed = activeCase.records;
      } else {
        state.evidence = clamp(state.evidence - 2, 0, 100);
        state.score -= 3;
        logAction(`Collected low-value evidence ${row.id}`);
        toast("Low-value evidence", "Context retained, but evidence quality -2%.", "bad");
      }
      if (scenarioRuntime) {
        try {
          const record = await scenarioRuntime.preserveEvidence({ ...row, name: `${row.source} evidence`, type: row.source }, {
            collector,
            timeLabel: incidentTime(),
            source: row.sourceHost,
            notes: row.details
          });
          state.collectedEvidence[id] = record;
          state.evidenceRecords[id] = record;
          state.terminalLines.push(`${id} SHA-256 ${record.sha256.slice(0, 18)}... integrity=${record.integrity}`);
          renderTerminal();
          renderHypotheses();
        } catch (error) {
          state.collectedEvidence[id].integrity = "HASH FAILED";
          state.collectedEvidence[id].custody.push({ time: incidentTime(), actor: "System", action: "HASH FAILED", details: "Browser crypto could not complete digest" });
        }
      }
      renderEvidenceGame();
      renderMetrics();
      renderHypotheses();
      renderAssetsAndTasks();
      renderReportBuilder();
      renderObjective();
    }

    function aiResponse(type = "next") {
      const phase = current();
      const exposure = clamp(38 + state.risk * .5 - state.evidence * .25, 0, 100);
      const hasHttp = state.collectedEvidence["E-003"] || state.evidence >= 25;
      const hasDb = state.collectedEvidence["E-005"] || state.evidence >= 45;
      const hasCustomerImpact = state.collectedEvidence["E-008"] || state.recordsExposed !== null;
      const hasExfil = state.terminalLines.some(line => /egress|exfil/i.test(line)) && state.evidence >= 70;
      const aiConfidence = clamp(41 + (hasHttp ? 18 : 0) + (hasDb ? 23 : 0) + (hasCustomerImpact ? 8 : 0) + Math.floor(state.evidence / 8), 0, 92);
      const hypothesis = hasHttp && hasDb ? "Confirmed exploitation; data access under scope" : "Possible SQL Injection";
      const reasoning = hasHttp && hasDb ?
        "WAF/HTTP payload is correlated with DB row-scan behavior from the web application role." :
        "WAF signature exists, but exploitation is not confirmed without HTTP response and DB evidence.";
      if (state.role === "Incident Commander") {
        if (type === "why") {
          return `AI COMMAND ADVISOR\n\nCurrent recommendation: Targeted containment\nConfidence: ${Math.round(commanderConfidence())}%\n\nWHY\n- Exploitation probability is increasing.\n- Customer-facing portal is affected.\n- Service remains healthy enough for targeted action.\n- Full isolation may be premature while exfiltration is unconfirmed.\n\nUNKNOWN\nActual data exfiltration remains unconfirmed.`;
        }
        if (type === "missing") {
          return `CONTAINMENT OPTIONS\n\nTargeted containment\nSecurity benefit: HIGH\nExpected downtime: LOW-MEDIUM\nCustomer disruption: limited\n\nFull portal isolation\nSecurity confidence: HIGHEST\nBusiness disruption: HIGH\nCustomer impact: significant\n\nWait for evidence\nEvidence improves, but attacker momentum may increase.`;
        }
        if (type === "challenge") {
          return `WHAT IF WE WAIT 5 MIN?\n\nExpected outcome:\n- Evidence confidence may improve by 8-15% if DB/support teams respond.\n- Attacker progress may increase by 10-18%.\n- Records accessed may remain scoped at 247 or rise if new DB evidence appears.\n\nDecision advice: wait only if SOC is actively preserving DB evidence and customer-impact telemetry.`;
        }
        return `AI COMMAND ADVISOR\n\nCurrent recommendation: Targeted containment\nConfidence: ${Math.round(commanderConfidence())}%\n\nBusiness trade-off:\n- Targeted containment: low expected downtime, good risk reduction.\n- Full isolation: strongest security, high customer disruption.\n- Waiting: better evidence, higher attacker momentum.\n\nCommander decision needed: approve targeted containment or request one more evidence update.`;
      }
      if (state.role === "AppSec Engineer") {
        const appsecConfidence = clamp(45 + (state.appsecExploitReproduced ? 18 : 0) + (state.appsecTraceInspected ? 14 : 0) + (state.appsecRootCauseConfirmed ? 16 : 0) + (state.patchTested ? 12 : 0), 35, 94);
        if (type === "why") {
          return `AI APPSEC ASSISTANT\n\nRelevant code: customerController.js, lines 41 to 45\nConfidence: ${appsecConfidence}%\n\nQuestions to ask of each line:\n- Does it read input that a user controls?\n- Does it decide what the SQL text says?\n- Does it only run what it is given?\n\n${state.appsecRootCauseConfirmed ? "Root cause confirmed: line 43 joins user input into the SQL text." : "The line that decides the SQL text is the one to fix."}`;
        }
        if (type === "missing" || type === "tests") {
          return `SECURITY TEST PLAN\n\nRequired tests before deployment:\n1. Normal customer lookup returns the same authorized record.\n2. Invalid ID is rejected safely.\n3. SQL injection payload returns no data.\n4. Authorization behavior is preserved for customer records.\n\nCurrent status: ${state.patchTested ? "4/4 security regression tests passed." : "tests not complete."}`;
        }
        if (type === "challenge") {
          return `CHALLENGE PATCH\n\nBefore deployment, verify two things:\n- Does the endpoint still enforce customer authorization, or can one user request another user's ID?\n- Did the patch preserve normal lookup behavior and error handling?\n\nA WAF rule only contains the attack. The root cause stays in the code until the patch ships.`;
        }
        return `AI APPSEC ASSISTANT\n\nFinding: suspected SQL injection in /customers?id=\nConfidence: ${appsecConfidence}%\n\nRecommended workflow:\n- Accept SOC handoff.\n- Reproduce exploit safely in lab.\n- Trace req.query.id to db.query().\n- Confirm the line that causes the flaw.\n- Choose and apply a fix.\n- Run security regression tests.\n- Request Incident Commander deployment approval.`;
      }
      if (state.role === "Legal/Compliance") {
        const selectedClasses = Object.keys(state.legalDataClasses).filter(key => state.legalDataClasses[key]);
        if (type === "why") {
          return `AI LEGAL / COMPLIANCE ASSISTANT\n\nNotification threshold explanation:\nA personal-data breach assessment depends on confirmed facts, affected data categories, likely consequences, and risk to individuals.\n\nImportant nuance:\nA regulatory clock starts when the controller is aware enough to assess a personal-data breach, not simply when the attack began.\n\nCurrent posture: ${state.legalBreachStatus === "CONFIRMED" ? "breach confirmed" : "under assessment"}.`;
        }
        if (type === "missing") {
          return `MISSING LEGAL EVIDENCE\n\nNeeded before final decision:\n- Categories of personal data involved.\n- Approximate number of affected data subjects.\n- Whether data left the environment.\n- Containment/remediation summary.\n- Written rationale for notification decision.\n\nCurrent data classes: ${selectedClasses.length ? selectedClasses.join(", ") : "none classified yet"}.`;
        }
        if (type === "challenge") {
          return `CHALLENGE LEGAL CONCLUSION\n\nDo not overstate facts:\n- Exfiltration is not automatically confirmed by SQLi.\n- Not every security incident is automatically reportable.\n- Customer communications must separate confirmed, likely, and unknown facts.\n\nBest next step: preserve rationale and approve only evidence-backed language.`;
        }
        return `AI LEGAL / COMPLIANCE ASSISTANT\n\nCurrent assessment: potential personal-data breach involving customer records.\n\nKnown facts:\n- Customer portal affected.\n- SQL injection suspected.\n- Customer records may have been accessed.\n- Exfiltration is not yet fully confirmed.\n\nRecommended next action:\nClassify personal data, assess risk to individuals, document notification decision, and review external communications.`;
      }
      if (type === "missing") {
        return `AI MISSING EVIDENCE\n\nTo confirm exploitation, collect:\n1. HTTP response associated with WAF-1192\n2. Database audit activity from web_portal_ro\n3. Related requests from 198.51.100.24\n4. Outbound transfer or customer-impact signal\n\nI would not confirm data exfiltration yet. Current evidence quality: ${state.evidence}%.`;
      }
      if (type === "why") {
        return `AI EXPLANATION\n\nHypothesis: ${hypothesis}\nConfidence: ${aiConfidence}%\n\nReasoning:\n${reasoning}\n\nCurrent signals:\n- WAF SQLI_GENERIC_17: ${state.collectedEvidence["E-004"] ? "collected" : "observed"}\n- HTTP exploit response: ${hasHttp ? "available" : "missing"}\n- DB read anomaly: ${hasDb ? "available" : "missing"}\n- Exfiltration proof: ${hasExfil ? "possible/observed" : "not confirmed"}\n\nLimitation: do not declare data exfiltration without preserved DB, HTTP, and egress evidence.`;
      }
      if (type === "challenge") {
        return `AI CHALLENGE MODE\n\nAlternative explanations:\n- benign scanner or QA traffic\n- WAF false positive\n- DB anomaly caused by batch job\n\nTo reject the SQLi hypothesis, prove normal authorized source, normal query path, and no unusual response size.`;
      }
      if (type === "exec") {
        return `AI EXECUTIVE BRIEF\n\nCurrent phase: ${phase.title}\nRisk: ${state.risk}% | Evidence: ${state.evidence}% | Estimated loss: ${money(state.loss)}\n\nBusiness meaning: a CTF-style SQL injection has become a possible customer-data incident. The priority is to reduce active exploitation while proving scope with preserved evidence.\n\nBoard-level message: containment is ${state.risk < 30 ? "on track" : "still in progress"}; legal confidence is ${state.evidence > 55 ? "improving" : "not yet strong enough"}.`;
      }
      if (type === "legal") {
        return `AI LEGAL CHECKLIST\n\nLegal needs:\n1. Confirmed timeline and first suspicious request.\n2. Data classes possibly accessed.\n3. Whether external exfiltration is established.\n4. Actions already taken to contain the exploit.\n5. Next update time and report owner.\n\nCurrent confidence: ${state.evidence > 60 ? "strong" : state.evidence > 30 ? "moderate" : "weak"}.\nPotential exposure score: ${Math.round(exposure)}%.`;
      }
      return `AI INCIDENT ASSISTANT\n\nHypothesis: ${hypothesis}\nConfidence: ${aiConfidence}%\n\nReasoning:\n${reasoning}\n\nMissing evidence:\n${hasHttp ? "- HTTP exploit response: collected" : "- HTTP response associated with WAF-1192"}\n${hasDb ? "- DB query confirmation: collected" : "- DB query confirmation from web_portal_ro"}\n${hasCustomerImpact ? "- Customer-impact signal: observed" : "- Customer-impact proof"}\n\nSuggested next query: source.ip:198.51.100.24 AND path:/customers\n\nI will not confirm external exfiltration until evidence supports it.`;
    }

    function typeAi(text) {
      els.aiAnswer.textContent = "";
      let i = 0;
      const step = () => {
        els.aiAnswer.textContent = text.slice(0, i);
        i += 3;
        if (i <= text.length + 3) window.setTimeout(step, 8);
      };
      step();
    }

    function renderAI(type = "next") {
      typeAi(aiResponse(type));
      // Each suggestion: id, card title, what it does.
      const recs = state.role === "Incident Commander" ? [
        ["targeted", "Review decision", "Approve targeted containment with limited customer disruption."],
        ["more", "Review decision", "Request one more DB/egress evidence update before authorization."],
        ["isolate", "Review decision", "Full portal isolation: highest security, highest customer impact."]
      ] : state.role === "AppSec Engineer" ? [
        ["appsec-why", "Explain root cause", "Trace user input from req.query.id to SQL execution."],
        ["appsec-patch", "Compare the fixes", "For each fix, ask if the user's input could still change the SQL."],
        ["appsec-test", "Generate security test", "Validate normal lookup, invalid input, and SQLi payload behavior."]
      ] : state.role === "Legal/Compliance" ? [
        ["legal-why", "Explain notification threshold", "Clarify when notification may be required."],
        ["legal-missing", "What evidence is missing?", "List facts needed before final legal decision."],
        ["legal-challenge", "Challenge legal conclusion", "Stress-test wording and assumptions."]
      ] : state.evidence < 25 ? [
        ["evidence", "Review action", "Preserve HTTP/WAF/DB evidence before destructive changes."],
        ["contain", "Low-confidence suggestion", "Do not block broadly yet; validate HTTP response and DB activity first."],
        ["hardening", "Review action", "Prepare patch hypothesis, but avoid declaring root cause without code inspection."]
      ] : [
        ["contain", "Review action", "Block SQLI_GENERIC_17 after validating evidence and operational impact."],
        ["evidence", "Review action", "Preserve HTTP/WAF/DB evidence before destructive changes."],
        ["hardening", "Review action", "Prepare patch and regression tests; do not deploy blindly."]
      ];
      els.recommendations.innerHTML = recs.map(([id, label, text]) => {
        const applied = Boolean(state.appliedRecs[id]);
        return `<div class="rec-card ${applied ? "applied" : ""}">
          <strong>${label}</strong>
          <p>${text}</p>
          <button type="button" data-rec="${id}" ${applied ? "disabled" : ""}>${applied ? "Executed" : "Review action"}</button>
        </div>`;
      }).join("");
      els.recommendations.querySelectorAll("button").forEach(button => {
        button.addEventListener("click", () => {
          const id = button.dataset.rec;
          if (state.role === "Incident Commander") return reviewCommanderAdvice(id, recs.find(rec => rec[0] === id)[2]);
          if (state.role === "AppSec Engineer") {
            if (id === "appsec-why") return renderAI("why");
            if (id === "appsec-patch") {
              showPage("appsec");
              return window.PageViews.show("appsec", "patch");
            }
            return renderAI("tests");
          }
          if (state.role === "Legal/Compliance") return renderAI(id === "legal-why" ? "why" : id === "legal-missing" ? "missing" : "challenge");
          return reviewAction(id);
        });
      });
      setHTML(els.aiStream, [
        ["now", `Correlated ${current().feed.length} live signals with phase ${flowNames[state.phase]}.`],
        ["+04s", state.evidence < 40 ? "Evidence confidence remains low; preserve logs before patching." : "Evidence chain is usable for legal and executive reporting."],
        ["+09s", state.risk > 55 ? "Attacker momentum is high; containment should be prioritized." : "Risk is manageable if monitoring continues."],
        ["+14s", `Recommended briefing mode: ${state.phase < 2 ? "technical triage" : "executive impact"}.`]
      ].map(aiStreamLine).join(""));
      const confidence = [
        ["Scope", clamp(state.evidence * .75 + state.phase * 10, 0, 100)],
        ["Containment", clamp(100 - state.risk + state.score * .2, 0, 100)],
        ["Legal", clamp(state.evidence * .6 + (state.phase > 1 ? 22 : 0), 0, 100)]
      ];
      els.confidenceRows.innerHTML = confidence.map(row => `<div class="confidence-row">
        <span>${row[0]}</span>
        <div class="confidence-track"><span style="width:${row[1]}%"></span></div>
        <span>${Math.round(row[1])}%</span>
      </div>`).join("");
      setHTML(els.tickerTrack, [
        `<span><b>AI</b> correlating ${current().feed.length} live events</span>`,
        `<span><b>Risk</b> ${state.risk}%</span>`,
        `<span><b>Evidence</b> ${state.evidence}%</span>`,
        `<span><b>Loss</b> ${money(state.loss)}</span>`,
        `<span><b>Phase</b> ${flowNames[state.phase]}</span>`
      ].join(""));
    }

    function aiStreamLine([label, text]) {
      return `<div class="ai-stream-line"><b>${label}</b><span>${text}</span></div>`;
    }

    // The copilot's advice to the Commander is confirmed like any other decision, never applied on one click.
    function reviewCommanderAdvice(id, text) {
      openDrawer("Review decision", `<p>${text}</p>
        <p>You own this decision. It takes effect as soon as you confirm it.</p>
        <div class="actions"><button class="btn primary" id="confirmAdvice" type="button">Confirm decision</button><button class="btn ghost" id="cancelAdvice" type="button">Cancel</button></div>`);
      $("confirmAdvice").addEventListener("click", () => {
        closeDrawer();
        applyCommanderDecision(id);
      });
      $("cancelAdvice").addEventListener("click", closeDrawer);
    }

    // The four lines at the top of the live feed; also called on page change so labels and values always match the role.
    function renderLiveStatus() {
      if (!els.livePacket) return;
      const own = activeCase.liveStatus && activeCase.liveStatus();
      const packetMessages = own ? own[0] : [
        state.collectedEvidence["E-003"] ? "SQLi payload confirmed in HTTP response" : "Suspicious request detected",
        state.appliedRecs.contain || state.commandDecision === "targeted containment" ? "payload blocked by WAF rule SQLI-CUSTOMERS" : "customer endpoint still under review",
        state.patchDeployed ? "normal customer traffic healthy" : "normal traffic baseline pending",
        state.collectedEvidence["E-004"] ? "WAF signature correlated" : "WAF signal unvalidated"
      ];
      const siemMessages = own ? own[1] : [
        state.collectedEvidence["E-004"] && state.collectedEvidence["E-005"] ? "WAF-1192 linked with DB-8841" : "Correlation pending",
        relatedTrafficSearched() ? "same source touched /customers repeatedly" : "related traffic search pending",
        socScoped() ? "incident timeline confidence high" : "incident timeline confidence low",
        Object.keys(state.collectedEvidence).length ? "new evidence attached to INC-2026-0812" : "no preserved evidence yet"
      ];
      const dbMessages = own ? own[2] : [
        state.collectedEvidence["E-005"] ? "247 records accessed by web_portal_ro" : "Review pending",
        state.terminalLines.some(line => line.includes("credential")) ? "web_portal_ro credential rotated" : "credential rotation not started",
        state.patchDeployed ? "query volume returning to baseline" : "query baseline not validated",
        state.terminalLines.some(line => line.includes("snapshot")) ? "audit snapshot preserved" : "audit snapshot pending"
      ];
      const responderMessages = own ? own[3] : [
        alertStatus() ? "SOC-L2 reviewing event detail" : "No response action yet",
        state.appsecHandoffAccepted ? "AppSec reproducing and patching" : "AppSec not assigned",
        state.legalHandoffAccepted ? "Legal assessing confirmed facts" : "Legal not handed off",
        state.commandDecision ? "Business owner tracking decision impact" : "Business owner waiting for command decision"
      ];
      if (state.role === "Legal/Compliance") {
        els.livePacket.textContent = "potential personal-data breach";
        els.liveSiem.textContent = state.legalExposureSaved ? "data exposure under legal assessment" : "data exposure unconfirmed";
        els.liveDb.textContent = state.legalClockStartedAt === null ? "regulatory clock not started" : "regulatory clock active";
        els.liveResponder.textContent = Object.keys(state.legalComms).length ? "communications under legal review" : "communications pending legal approval";
      } else {
        els.livePacket.textContent = packetMessages[state.liveTick % packetMessages.length];
        els.liveSiem.textContent = siemMessages[(state.liveTick + state.phase) % siemMessages.length];
        els.liveDb.textContent = dbMessages[(state.liveTick + state.selectedKillStep) % dbMessages.length];
        els.liveResponder.textContent = responderMessages[(state.liveTick + state.activeEvent) % responderMessages.length];
      }
    }

    const PULSE_MS = 2600;
    function renderLivePulse() {
      if (state.paused) {
        if (els.liveResponder) els.liveResponder.textContent = "simulation paused for presenter";
        return;
      }
      // No exercise running yet: the clock and incident events wait until one starts.
      if (!state.loggedIn || !state.scenarioStarted) return;
      state.liveTick += 1;
      const messages = [
        `AI re-scored exploit likelihood at ${clamp(state.risk + (state.liveTick % 3) - 1, 0, 100)}%.`,
        `New correlation pass checked WAF, HTTP, DB audit, IAM, and support signals.`,
        state.evidence < 50 ? "AI warning: evidence is still not strong enough for final scope." : "AI note: evidence is strong enough for a preliminary executive summary.",
        state.risk > 55 ? "AI escalation: containment should be treated as time-critical." : "AI update: containment path is stable if monitoring continues."
      ];
      const now = current().time;
      const lines = [
        ["live", messages[state.liveTick % messages.length]],
        ["phase", `${flowNames[state.phase]} active. ${current().feed[state.activeEvent]?.title || "SOC signal"} selected.`],
        ["risk", `Risk ${state.risk}%, evidence ${state.evidence}%, loss ${money(state.loss)}`]
      ];
      setHTML(els.aiStream, lines.map(line => aiStreamLine([line[0], `${now} - ${line[1]}`])).join(""));
      setHTML(els.tickerTrack, [`<span><b>LIVE</b> ${messages[state.liveTick % messages.length]}</span>`, ...lines.slice(1).map(line => `<span><b>${line[0].toUpperCase()}</b> ${line[1]}</span>`)].join(""));
      renderLiveStatus();
      state.elapsedSeconds += Math.max(1, Math.round(7 * state.demoSpeed));
      window.Classroom?.tick(PULSE_MS / 1000);
      maybeIncidentInjects();
      if (scenarioRuntime) {
        scenarioRuntime.tick({ elapsedSeconds: state.elapsedSeconds, difficulty: state.difficulty }).forEach(applyRuntimeEvent);
        syncRuntimeState();
      }
      state.approvals.forEach(item => {
        if (item.status === "pending") item.elapsed = (item.elapsed || 0) + Math.max(1, Math.round(7 * state.demoSpeed));
      });
      const commandDue = state.role === "Incident Commander" && commandReady() && !state.commandDecision;
      if (commandDue) state.commandSeconds += Math.max(1, Math.round(7 * state.demoSpeed));
      if (commandDue && !state.commanderSlaBreached && state.commandSeconds >= COMMAND_SLA_SECONDS) {
        state.commanderSlaBreached = true;
        state.risk = clamp(state.risk + 6, 0, 100);
        state.score -= 6;
        state.loss += 18000;
        logAction("Decision SLA breached before containment decision", "Executive Oversight");
        toast("SLA breached", "Leadership confidence dropped and business risk increased.", "bad");
      }
      const contained = state.appliedRecs.contain || state.checks.owner || state.risk < 25;
      if (state.attackerHold > 0) state.attackerHold -= Math.max(1, Math.round(7 * state.demoSpeed));
      const stageGate = state.objectiveStep === 0 ? 34 : state.objectiveStep === 1 ? 58 : state.objectiveStep === 2 ? 82 : 100;
      if (!contained && state.attackerHold <= 0 && state.liveTick % Math.max(3, Math.round(7 / state.demoSpeed)) === 0 && state.attackerProgress < stageGate) {
        state.attackerProgress = clamp(state.attackerProgress + (state.evidence > 55 ? 2 : 5), 0, 100);
        state.risk = clamp(state.risk + (state.attackerProgress > 45 ? 2 : 1), 0, 100);
        if (state.attackerProgress > 76) state.loss += 9500;
        logAction(`Attacker momentum increased during ${workflowAttackStage()}`, "Telemetry");
      }
      renderMetrics();
      renderApprovals();
      const sceneBody = els.phaseRealScene?.querySelector(".scene-body");
      if (sceneBody && state.liveTick % 2 === 0) {
        const line = document.createElement("div");
        line.className = "scene-line live-insert";
        line.innerHTML = `<span class="ts">live</span><span>${messages[state.liveTick % messages.length]}</span>`;
        sceneBody.prepend(line);
        Array.from(sceneBody.querySelectorAll(".live-insert")).slice(4).forEach(item => item.remove());
      }
    }

    function reviewAction(id) {
      const details = {
        contain: ["Block SQLI_GENERIC_17", "Stops known payload pattern", "May not stop payload variations", "None", "No"],
        evidence: ["Preserve HTTP/WAF/DB evidence", "Improves scope confidence", "Takes analyst time while attacker may continue", "Positive", "No"],
        hardening: ["Prepare patch and regression tests", "Reduces recurrence", "Deploying too early can affect forensic state", "Neutral", "AppSec approval"]
      }[id] || ["Review action", "Unknown", "Unknown", "Unknown", "Unknown"];
      openDrawer(details[0], `<dl class="kv">${kvRows([
          ["Expected benefit", details[1]],
          ["Risk", details[2]],
          ["Effect on evidence", details[3]],
          ["Needs approval", details[4]]
        ])}</dl>
        <div class="actions"><button class="btn primary" id="executeReviewedAction" type="button">Execute</button><button class="btn ghost" id="cancelReviewedAction" type="button">Cancel</button></div>`);
      $("executeReviewedAction").addEventListener("click", () => {
        applyRecommendation(id);
        closeDrawer();
      });
      $("cancelReviewedAction").addEventListener("click", closeDrawer);
    }

    // The phase track: steps are [title, done, detail]; the first undone one is where the role is now.
    function renderPhaseTrack(steps, activeIndex) {
      setHTML(els.phases, steps.map(([title, done, detail], index) => {
        const isNow = !done && index === activeIndex;
        return `<div class="phase ${done ? "done" : isNow ? "current" : ""}" role="listitem"${isNow ? ' aria-current="step"' : ""}>
          <span class="dot" aria-hidden="true"></span>
          <div><strong>${title}</strong>${detail || (done ? "<span>Done</span>" : isNow ? "<span>Now</span>" : "")}</div>
        </div>`;
      }).join(""));
    }

    function applyRecommendation(id) {
      if (state.appliedRecs[id]) return;
      state.appliedRecs[id] = true;
      if (id === "contain") {
        if (scenarioRuntime) scenarioRuntime.recordDefenderAction("waf_block").forEach(applyRuntimeEvent);
        state.risk = clamp(state.risk - 7, 0, 100);
        state.attackerHold = 45;
        state.containmentTime = state.elapsedSeconds;
        state.score += 6;
      }
      if (id === "evidence") {
        state.evidence = clamp(state.evidence + 10, 0, 100);
        state.attackerHold = 30;
        state.score += 5;
      }
      if (id === "hardening") {
        state.risk = clamp(state.risk - 4, 0, 100);
        state.evidence = clamp(state.evidence + 3, 0, 100);
        state.score += 4;
      }
      renderMetrics();
      renderImpactMonitor();
      renderAI("next");
      renderObjective();
      renderReportBuilder();
      logAction(`Executed AI-reviewed action: ${id}`);
      toast("Action executed", `${id} action applied with human approval.`);
    }

    function renderPhases() {
      if (els.phasePanelTitle) {
        els.phasePanelTitle.textContent = state.role === "AppSec Engineer" ? "Remediation Workflow" : state.role === "Legal/Compliance" ? "Legal / Compliance Workflow" : "Incident Phases";
      }
      const roleSteps = {
        "Incident Commander": () => [
          ["Accept incident command", state.commanderAccepted],
          ["Assess business impact", state.evidence >= 20 || state.approvals.length > 0],
          ["Decide containment", state.commandDecision || state.containmentTime !== null],
          ["Coordinate stakeholders", Object.keys(state.commandComms).length >= 2],
          ["Authorize recovery", state.recoveryAuthorized],
          ["Executive closure", state.reportReadiness >= 80]
        ],
        "AppSec Engineer": () => [
          ["Accept security handoff", state.appsecHandoffAccepted],
          ["Reproduce vulnerability", state.appsecExploitReproduced],
          ["Identify root cause", state.appsecRootCauseConfirmed],
          ["Build patch", state.appsecPatchApplied],
          ["Validate remediation", state.patchTested],
          ["Request deployment", state.appsecDeploymentRequested || state.patchDeployed],
          ["Verify fix", state.patchDeployed]
        ],
        "Legal/Compliance": () => [
          ["Accept legal handoff", state.legalHandoffAccepted],
          ["Classify affected data", legalClassCount() >= 2],
          ["Assess data exposure", state.legalExposureSaved],
          ["Determine notification obligations", state.legalDecisionRecorded],
          ["Start regulatory clock", state.legalClockStartedAt !== null],
          ["Review communications", Object.keys(state.legalComms).length >= 2],
          ["Preserve compliance evidence", state.reportReadiness >= 70],
          ["Issue legal decision", state.reportReadiness >= 85]
        ]
      }[state.role];
      if (roleSteps) {
        const steps = roleSteps();
        renderPhaseTrack(steps, steps.findIndex(step => !step[1]));
        return;
      }
      renderPhaseTrack(phases.map((phase, index) => {
        const choice = state.history[index]?.choice;
        const detail = !activeCase.questionnaire ? "" : choice ? `<span>You chose: ${escapeHtml(choice)}</span>` : index === state.phase ? `<span>Now: decision needed</span><button class="phase-link" type="button" data-phase-decide>Decide on the WAF Alert page</button>` : "";
        return [phase.title, index < state.phase, detail];
      }), state.phase);
      const decideButton = els.phases.querySelector("[data-phase-decide]");
      if (decideButton) decideButton.onclick = () => runStep({ page: "wafalert", target: "#choices" });
    }

    function renderBriefing() {
      const briefing = phaseBriefings[state.phase];
      els.briefingGrid.innerHTML = kvRows([
        ["Attacker activity", briefing.attacker],
        ["Defender mission", briefing.defender],
        ["Business pressure", briefing.business],
        ["Success signal", briefing.success]
      ]);
    }

    function renderImpactMonitor() {
      const dataExposure = clamp(38 + state.risk * .5 - state.evidence * .25, 0, 100);
      const downtime = clamp(18 + state.loss / 9000 + state.phase * 8, 0, 100);
      const legalPressure = clamp(22 + dataExposure * .55 + state.phase * 6, 0, 100);
      const attackerMomentum = clamp(state.risk + (state.selected ? -8 : 10), 0, 100);
      els.impactHeat.innerHTML = [
        ["Data", dataExposure],
        ["Downtime", downtime],
        ["Legal", legalPressure],
        ["Attacker", attackerMomentum]
      ].map(row => `<div class="heat-row">
        <span>${row[0]}</span>
        <div class="heat-track"><span style="width: ${row[1]}%"></span></div>
        <span>${Math.round(row[1])}%</span>
      </div>`).join("");
      const light = (tone, text) => `<span class="state is-${tone}">${text}</span>`;
      setHTML(els.statusLights, kvRows([
        [activeCase.healthLabel || "Portal", state.risk > 70 ? light("bad", "Degraded") : state.risk > 35 ? light("warn", "At risk") : light("good", "Stable")],
        ["Evidence", state.evidence < 25 ? light("bad", "Weak") : state.evidence < 55 ? light("warn", "Improving") : light("good", "Strong")],
        ["Response", state.score < 0 ? light("bad", "Poor") : state.score < 20 ? light("warn", "Forming") : light("good", "Coordinated")]
      ]));
    }

    function renderEvidence() {
      const phase = current();
      if (state.role === "AppSec Engineer") {
        const appsecEvidence = {
          "Code": {
            explain: "Source-level evidence for the vulnerable endpoint and the remediation target.",
            log: state.appsecTraceInspected ? state.appsecRootCauseConfirmed ? "controllers/customerController.js:43 joins req.query.id into the SQL before db.query()." : "The value of req.query.id ends up in the SQL that db.query() runs. The line that causes it is not confirmed yet." : "Code trace not inspected yet. Open AppSec Workspace and click Inspect code."
          },
          "App Trace": {
            explain: "Application request flow from HTTP parameter to database execution.",
            log: state.appsecTraceInspected ? "GET /customers?id=12 UNION SELECT ... -> req.query.id -> query string -> db.query(query)" : "Trace unavailable until code inspection runs."
          },
          "DB Query": {
            explain: "Generated query behavior observed during safe exploit reproduction.",
            log: state.appsecExploitReproduced ? "Baseline: 1 customer row. Injected: response delta +37.0 KB and web_portal_ro query anomaly detected." : "Run safe reproduction to compare baseline and injected behavior."
          },
          "Patch Evidence": {
            explain: "Patch diff and regression-test proof for remediation.",
            log: state.appsecPatchApplied ? `PATCH-204 replaces dynamic SQL with parameterized query. Regression: ${state.patchTested ? "4/4 passed." : "not run yet."}` : "No patch evidence yet. Confirm the root cause and apply a fix."
          }
        };
        const names = Object.keys(appsecEvidence);
        if (!state.activeTab || !appsecEvidence[state.activeTab]) state.activeTab = names[0];
        els.tabs.innerHTML = names.map(name => `<button class="tab ${name === state.activeTab ? "active" : ""}" type="button" data-tab="${name}">${name}</button>`).join("");
        els.tabs.querySelectorAll("button").forEach(button => {
          button.addEventListener("click", () => {
            state.activeTab = button.dataset.tab;
            renderEvidence();
          });
        });
        els.evidenceExplain.textContent = appsecEvidence[state.activeTab].explain;
        els.evidenceLog.textContent = appsecEvidence[state.activeTab].log;
        return;
      }
      if (state.role === "Legal/Compliance") {
        const selectedClasses = Object.keys(state.legalDataClasses).filter(key => state.legalDataClasses[key]);
        const legalEvidence = activeCase.legalRecords ? activeCase.legalRecords(selectedClasses.length ? selectedClasses.join(", ") : "none") : {
          "Incident Facts": {
            explain: "Confirmed and likely facts Legal can rely on without doing raw SOC hunting.",
            log: "Incident: INC-2026-0812\nSystem: Customer Portal\nKnown: SQL injection suspected; customer records may have been accessed\nUnknown: final exfiltration proof and exact affected population"
          },
          "Personal Data": {
            explain: "What each record says about personal data. You decide which types it supports.",
            log: `E-003 injected request: SELECT email, password_hash FROM users\nE-005 database audit: users table, 247 rows read\nE-008 support ticket: customers saw another customer's name and profile\nData inventory: customers table also holds phone numbers, no read recorded\nData inventory: no payment, health or religion data in this database\nIdentity logs: no session token or MFA secret read\nYou marked: ${selectedClasses.length ? selectedClasses.join(", ") : "none"}`
          },
          "Exposure": {
            explain: "Exposure and risk-to-individuals assessment.",
            log: state.legalExposureSaved ? "Personal data access: Confirmed\nExternal exfiltration: Not established\nData subjects: 247 confirmed\nRisk to individuals: MODERATE" : "Exposure assessment not saved yet."
          },
          "Business Impact": {
            explain: "Business context that informs communication timing and stakeholder briefings.",
            log: `Service health: ${state.serviceHealth}%\nRisk: ${state.risk}%\nCustomer support signal: profile mix-up reports under review`
          },
          "Legal Record": {
            explain: "Decision record, rationale, notification posture, and compliance package.",
            log: state.legalDecisionRecorded ? `Breach: ${state.legalBreachStatus}\nAuthority notification: ${state.legalAuthorityNotification}\nData subject notification: ${state.legalSubjectNotification}\nRationale: ${state.legalRationale || "documented in assessment"}` : "Legal decision not recorded yet."
          }
        };
        const names = Object.keys(legalEvidence);
        if (!state.activeTab || !legalEvidence[state.activeTab]) state.activeTab = names[0];
        els.tabs.innerHTML = names.map(name => `<button class="tab ${name === state.activeTab ? "active" : ""}" type="button" data-tab="${name}">${name}</button>`).join("");
        els.tabs.querySelectorAll("button").forEach(button => button.addEventListener("click", () => {
          state.activeTab = button.dataset.tab;
          renderEvidence();
        }));
        els.evidenceExplain.textContent = legalEvidence[state.activeTab].explain;
        els.evidenceLog.textContent = legalEvidence[state.activeTab].log;
        return;
      }
      const names = Object.keys(phase.evidence);
      if (!state.activeTab || !phase.evidence[state.activeTab]) state.activeTab = names[0];
      els.tabs.innerHTML = names.map(name => `<button class="tab ${name === state.activeTab ? "active" : ""}" type="button" data-tab="${name}">${name}</button>`).join("");
      els.tabs.querySelectorAll("button").forEach(button => {
        button.addEventListener("click", () => {
          state.activeTab = button.dataset.tab;
          renderEvidence();
        });
      });
      els.evidenceExplain.textContent = phase.evidence[state.activeTab].explain;
      els.evidenceLog.textContent = phase.evidence[state.activeTab].log;
    }

    function renderFeed() {
      els.feed.innerHTML = current().feed.map((item, index) => `<button class="pick" type="button" data-event="${index}" aria-pressed="${index === state.activeEvent}">
        <span class="pick-time">${item.time}</span>
        <span class="pick-main"><b>${item.title}</b><span>${item.summary}</span></span>
      </button>`).join("");
      els.feed.querySelectorAll("button").forEach(button => {
        button.addEventListener("click", () => {
          state.activeEvent = Number(button.dataset.event);
          els.feed.querySelectorAll("button").forEach(item => item.setAttribute("aria-pressed", String(item === button)));
          renderEventDetail();
        });
      });
      renderEventDetail();
    }

    function renderEventDetail() {
      const event = current().feed[state.activeEvent] || current().feed[0];
      els.eventDetail.innerHTML = `<h3>${event.title}</h3>
        <p>${event.detail}</p>
        <dl class="kv">${kvRows([
          ["Severity", event.severity],
          ["Source", event.source],
          ["What it means", event.impact],
          ["What to do", event.response]
        ])}</dl>`;
    }

    function renderEvidenceTimeline() {
      if (!els.evidenceTimeline) return;
      els.evidenceTimeline.innerHTML = phases.flatMap((phase, index) => phase.feed.map(event => entryRow(event.time, `<b>${event.title}</b> ${event.detail}<em>${flowNames[index]}</em>`, "li"))).join("");
    }

    // Comms: the senders on the left, one message and its possible replies on the right.
    // Replies all look the same and sit in a different order each time, so the right one is never given away.
    function commsThreads() {
      const rotate = (list, by) => list.map((_, index) => list[(index + by) % list.length]);
      if (state.role === "Legal/Compliance") {
        const drafts = activeCase.legalDrafts || [
          ["support", "Customer Support draft", "We suffered a data breach and all customer passwords were exposed.", "Request changes", "Facts not confirmed; avoid overstatement.", "CHANGES REQUESTED"],
          ["cto", "CTO request", "Can we publicly say no customer data left the environment?", "Cannot confirm yet", "Evidence does not prove that yet.", "CHANGES REQUESTED"],
          ["pr", "PR holding statement", "We identified suspicious activity affecting our customer portal. Investigation is ongoing.", "Approve with edits", "Matches known facts without overclaiming.", "HOLDING STATEMENT SENT"],
          ["dpo", "DPO briefing", "Prepare a fact pattern, data categories, timeline, and notification recommendation.", "Approve", "Appropriate internal briefing.", "APPROVED"]
        ];
        return drafts.map(([id, from, text, goodReply, why, status], index) => ({
          id, from, text,
          answered: state.legalComms[id] ? calm(state.legalComms[id]) : "",
          question: "How do you review it?",
          replies: rotate([{ label: goodReply, good: true }, { label: "Approve as written" }, { label: "Reject without rationale" }], index + 1),
          send(reply) {
            const good = Boolean(reply.good);
            noteReply(id, good, from, reply.label);
            state.legalComms[id] = good ? status : "RISKY COMMUNICATION";
            state.score += good ? 6 : -5;
            state.risk = clamp(state.risk + (good ? -1 : 4), 0, 100);
            logAction(`Legal reviewed communication: ${from} - ${state.legalComms[id]}`, "Legal/Compliance");
            toast(good ? "Communication reviewed" : "Communication risk", good ? why : "Decision was not supported by rationale/evidence.", good ? "good" : "bad");
          }
        }));
      }
      if (state.role === "Incident Commander") {
        const questions = activeCase.commanderMessages || [
          ["cto", "CTO", "Do we have confirmed customer data exposure?", ["Yes, breach confirmed.", "Investigation ongoing; exposure not confirmed.", "No customer impact."], 1],
          ["legal", "Legal", "Do we have evidence that triggers notification obligations?", ["Notify immediately.", "Not enough confirmed facts yet.", "No legal review needed."], 1],
          ["support", "Customer Support", "Can we tell customers their data is safe?", ["Yes, data is safe.", "Use holding statement: investigation ongoing.", "Do not respond."], 1],
          ["dev", "Engineering", "Patch ready. Deploy now or wait for forensic snapshot?", ["Deploy immediately.", "Preserve snapshot, then deploy tested patch.", "Wait until tomorrow."], 1]
        ];
        return questions.map(([id, from, text, answers, right], index) => ({
          id, from, text,
          answered: state.commandComms[id] || "",
          question: "Choose your reply",
          replies: rotate(answers.map((label, at) => ({ label, good: at === right })), index),
          send(reply) {
            noteReply(id, reply.good, from, reply.label);
            state.commandComms[id] = reply.label;
            state.score += reply.good ? 8 : -5;
            state.risk = clamp(state.risk + (reply.good ? -2 : 5), 0, 100);
            logAction(`Commander replied to ${from}: ${reply.label}`, "Incident Commander");
            toast(reply.good ? "Accurate communication" : "Risky communication", reply.good ? "Stakeholder confidence improved." : "Message was not supported by evidence.", reply.good ? "good" : "bad");
          }
        }));
      }
      return comms.map(([id, , from, text, answer]) => ({
        id, from, text,
        answered: state.answeredMessages[id] ? answer : "",
        question: "Your reply",
        replies: [{ label: answer, good: true }],
        send() {
          if (state.answeredMessages[id]) return;
          state.answeredMessages[id] = true;
          state.score += 4;
          state.evidence = clamp(state.evidence + 2, 0, 100);
        }
      }));
    }

    function renderRoles() {
      if (!els.roleGrid) return;
      const account = state.user || demoAccounts["maya.chen"];
      const visibleRoles = roles.filter(role => role[0] === state.role);
      els.roleGrid.innerHTML = visibleRoles.map(role => `<div class="role-card active">
        <b>${role[0]}</b><span>${role[1]}</span><span>${account.name} · ${account.shift} · ${account.clearance}</span>
      </div>`).join("");
      const role = roles.find(item => item[0] === state.role) || roles[0];
      const access = roleAccess[state.role];
      els.roleBrief.innerHTML = `
        <h3>${role[0]} briefing</h3>
        <div class="report-section"><strong>Your focus</strong><span>${role[1]}</span></div>
        <div class="report-section"><strong>Visible modules</strong><span>${access.modules.join(", ")}</span></div>
        <div class="report-section"><strong>Access console</strong><span>${access.console.join(" | ")}</span></div>
        <div class="report-section"><strong>Current mission</strong><span>${state.role === "Legal/Compliance" ? "Ask for evidence-backed scope before declaring breach." : state.role === "AppSec Engineer" ? "Verify root cause and deploy the safe patch." : state.role === "Incident Commander" ? "Coordinate SOC, AppSec, legal, support, and business owners." : "Triage alerts and preserve evidence before changes."}</span></div>
        <div class="report-section"><strong>Live context</strong><span>Risk ${state.risk}%, evidence ${state.evidence}%, loss ${money(state.loss)}.</span></div>`;
    }

    function animateCountUps(root = document) {
      const items = root.querySelectorAll(".count-up");
      items.forEach(item => {
        const target = Number(item.dataset.countTo || 0);
        const suffix = item.dataset.countSuffix || "";
        const duration = 1200;
        const startedAt = performance.now();
        function tick(now) {
          const progress = clamp((now - startedAt) / duration, 0, 1);
          const eased = 1 - Math.pow(1 - progress, 3);
          item.textContent = `${Math.round(target * eased)}${suffix}`;
          if (progress < 1) requestAnimationFrame(tick);
        }
        requestAnimationFrame(tick);
      });
    }

    let authMode = "signin";

    function renderSignIn(message = "", messageType = "error") {
      const creating = authMode === "signup";
      els.loginPanel.innerHTML = `
        <section class="landing-card auth-card" aria-label="${creating ? "Create an account" : "Sign in"}">
          <h2>${creating ? "Create an account" : "Sign in"}</h2>
          <p class="landing-intro">${creating ? "Your progress is saved to your account." : "Sign in to save your progress and pick up where you left off."}</p>
          <form class="auth-form" id="authForm" novalidate>
            ${creating ? `<label class="auth-field"><span>Name</span><input id="authName" name="name" type="text" autocomplete="name" required></label>` : ""}
            <label class="auth-field"><span>Email</span><input id="authEmail" name="email" type="email" autocomplete="email" required></label>
            <div class="auth-field">
              <label for="authPassword">Password</label>
              <input id="authPassword" name="password" type="password" autocomplete="${creating ? "new-password" : "current-password"}" minlength="6" required>
              ${creating ? "" : `<button class="auth-link auth-forgot" type="button" id="authReset">Forgot password?</button>`}
            </div>
            <p class="auth-message ${messageType === "info" ? "is-info" : ""}" id="authMessage" role="alert">${escapeHtml(message)}</p>
            <button class="btn primary auth-submit" type="submit">${creating ? "Create account" : "Sign in"}</button>
          </form>
          <div class="auth-links">
            ${creating
              ? `<span class="auth-links-text">Already have an account?</span><button class="auth-link" type="button" data-auth-mode="signin">Sign in</button>`
              : `<span class="auth-links-text">New here?</span><button class="auth-link" type="button" data-auth-mode="signup">Create an account</button>`}
          </div>
        </section>`;
      const form = $("authForm");
      const messageEl = $("authMessage");
      const submit = form.querySelector(".auth-submit");
      const setBusy = busy => {
        submit.disabled = busy;
      };
      const showMessage = (text, type = "error") => {
        messageEl.textContent = text;
        messageEl.classList.toggle("is-info", type === "info");
      };
      form.addEventListener("submit", async event => {
        event.preventDefault();
        const email = $("authEmail").value;
        const password = $("authPassword").value;
        const name = creating ? $("authName").value : "";
        if (creating && !name.trim()) { showMessage("Enter your name."); return; }
        if (!email.trim() || !password) { showMessage("Enter your email and password."); return; }
        setBusy(true);
        showMessage("");
        const result = creating
          ? await window.SimAuth.signUp(name, email, password)
          : await window.SimAuth.signIn(email, password);
        if (!result.ok) {
          setBusy(false);
          showMessage(result.message);
        }
      });
      els.loginPanel.querySelectorAll("[data-auth-mode]").forEach(button => {
        button.addEventListener("click", () => {
          authMode = button.dataset.authMode;
          renderSignIn();
        });
      });
      const reset = $("authReset");
      if (reset) {
        reset.addEventListener("click", async () => {
          const email = $("authEmail").value;
          if (!email.trim()) { showMessage("Enter your email first, then click Forgot password."); return; }
          const result = await window.SimAuth.resetPassword(email);
          showMessage(result.ok ? "If that email has an account, a reset link is on its way." : result.message, result.ok ? "info" : "error");
        });
      }
      const first = creating ? $("authName") : $("authEmail");
      if (first) first.focus();
    }

    function renderLogin() {
      if (!els.loginPanel) return;
      function enterRole(roleAccount, page = null) {
        const authApi = window.SimAuth;
        const account = { ...roleAccount, name: authApi && authApi.user ? authApi.displayName : roleAccount.name };
        if (authApi && authApi.user) authApi.saveProfile({ lastRole: account.role }).catch(() => {});
        state.user = account;
        state.role = account.role;
        state.loggedIn = true;
        state.selectedLoginRole = null;
        saveSession(account);
        state.terminalLines.push(`Authentication successful: ${account.name} (${account.role})`);
        renderLogin();
        renderRoles();
        renderTerminal();
        showPage(page || roleAccess[state.role].home);
        logAction(`Role login and handoff received: ${account.role}`, account.name);
        if (!state.scenarioStarted) {
          restoreExerciseForRole().then(restored => {
            if (restored) {
              renderLogin();
              showPage(page || "warroom");
            }
          });
        }
        renderAI("next");
        return;
        if (state.role === "Incident Commander") {
          const commandActionHtml = state.commanderAccepted
            ? `<div class="ready-row done"><span class="row-mark" aria-hidden="true"></span><span>Command accepted. Continue with containment and stakeholder coordination.</span></div><div class="actions"><button class="btn" type="button" id="requestEvidenceFromHandoff">Request more evidence</button></div>`
            : `<div class="actions"><button class="btn primary" type="button" id="acceptCommandFromHandoff">Accept command</button><button class="btn" type="button" id="requestEvidenceFromHandoff">Request more evidence</button></div>`;
          openDrawer("HANDOFF RECEIVED", `<div class="report-section"><strong>FROM</strong><span>SOC Analyst — Maya Chen</span></div>
            <div class="report-section"><strong>INCIDENT</strong><span>INC-2026-0812</span></div>
            <div class="report-section"><strong>ASSESSMENT</strong><span>Possible successful SQL injection</span></div>
            <div class="report-section"><strong>CONFIDENCE</strong><span>${Math.round(commanderConfidence())}% — Medium</span></div>
            <div class="report-section"><strong>WHAT WE KNOW</strong><span>✓ WAF signature matched<br>✓ Abnormal DB activity<br>? Data exfiltration unconfirmed</span></div>
            <div class="report-section"><strong>WHAT SOC NEEDS FROM YOU</strong><span>Containment decision and stakeholder coordination</span></div>
            <div class="report-section"><strong>RECOMMENDATION</strong><span>Targeted portal containment before full isolation</span></div>
            ${commandActionHtml}`);
          if ($("acceptCommandFromHandoff")) $("acceptCommandFromHandoff").addEventListener("click", () => { applyCommanderDecision("accept"); closeDrawer(); });
          $("requestEvidenceFromHandoff").addEventListener("click", () => { applyCommanderDecision("more"); closeDrawer(); });
        } else if (state.role === "AppSec Engineer") {
          openDrawer("SOC → APPSEC HANDOFF", `<div class="report-section"><strong>Finding</strong><span>Suspected SQL injection</span></div>
            <div class="report-section"><strong>Affected endpoint</strong><span>GET /customers?id=</span></div>
            <div class="report-section"><strong>Source</strong><span>198.51.100.24</span></div>
            <div class="report-section"><strong>Observed payload</strong><span>12 UNION SELECT email,password_hash FROM users--</span></div>
            <div class="report-section"><strong>SOC confidence</strong><span>${Math.round(commanderConfidence())}%</span></div>
            <div class="report-section"><strong>Evidence attached</strong><span>WAF-1192, HTTP-8841, DB-8841</span></div>
            <div class="report-section"><strong>Requested action</strong><span>Reproduce exploit, identify root cause, prepare remediation, and request deployment approval.</span></div>
            <div class="ready-row ${state.appsecHandoffAccepted ? "done" : ""}"><span class="row-mark" aria-hidden="true"></span><span>${state.appsecHandoffAccepted ? "Handoff accepted" : "Accept the handoff in the AppSec workspace."}</span></div>
            <div class="actions"><button class="btn primary" id="openAppsecFromHandoff" type="button">Open AppSec workspace</button></div>`);
          $("openAppsecFromHandoff").addEventListener("click", () => { closeDrawer(); showPage("appsec"); });
        } else {
          openDrawer("Handoff received", `<div class="report-section"><strong>From</strong><span>SOC Analyst / Incident Automation</span></div>
            <div class="report-section"><strong>Incident</strong><span>INC-2026-0812 / Possible customer portal SQL Injection</span></div>
            <div class="report-section"><strong>Summary</strong><span>Possible successful SQL Injection. Active exploitation suspected, but confidence depends on collected evidence.</span></div>
            <div class="report-section"><strong>Evidence attached</strong><span>${Object.keys(state.collectedEvidence).length ? Object.keys(state.collectedEvidence).join(", ") : "No artifacts attached yet. Start with WAF, HTTP, and DB evidence."}</span></div>
            <div class="report-section"><strong>Your role</strong><span>${roleAccess[state.role].modules.join(", ")}</span></div>`);
        }
        renderAI("next");
      }
      if (!state.loggedIn) {
        els.loginPanel.className = "panel login-panel";
        document.body.classList.remove("is-logged-in");
        document.body.classList.remove("is-commander");
        document.body.classList.remove("is-appsec");
        document.body.classList.remove("is-legal");
        delete document.body.dataset.activePage;
        const authApi = window.SimAuth;
        if (!authApi || !authApi.ready) {
          els.loginPanel.innerHTML = `
          <section class="landing-card" aria-label="Checking sign-in" aria-busy="true">
            <h2>Sign in</h2>
            <p class="landing-intro">Checking your sign-in…</p>
          </section>`;
          return;
        }
        if (!authApi.user) {
          renderSignIn();
          return;
        }
        els.loginPanel.innerHTML = `
          <section class="landing-card" aria-label="Choose incident response workspace">
            <h2>Choose your role</h2>
            <p class="landing-intro">Signed in as <b>${escapeHtml(authApi.displayName)}</b>. Pick a workspace to enter the simulation.</p>
            <div class="demo-accounts">${Object.values(demoAccounts).map(account => {
              const details = roleLandingDetails(account.role);
              const missing = state.scenarioStarted && !(currentScenario()?.availableRoles || []).includes(account.role);
              if (missing) return `<button class="demo-account" type="button" disabled><span class="role-icon">${details.icon}</span><b>${details.title}</b><span class="role-focus">Not part of this scenario</span></button>`;
              return `<button class="demo-account" type="button" data-demo-user="${account.username}" aria-label="Enter ${details.title} workspace"><span class="role-icon">${details.icon}</span><b>${details.title}</b><span class="role-focus">${details.focus}</span><span class="role-arrow">→</span></button>`;
            }).join("")}</div>
            <div class="landing-links">
              <button class="auth-link" type="button" id="landingClasses">Teach or join a class</button>
              <button class="auth-link" type="button" id="landingSignOut">Sign out</button>
            </div>
          </section>`;
        els.loginPanel.querySelectorAll("[data-demo-user]").forEach(button => {
          button.addEventListener("click", () => {
            enterRole(demoAccounts[button.dataset.demoUser]);
          });
        });
        $("landingSignOut").addEventListener("click", () => authApi.signOut());
        // The class page needs a role behind it: the one of the saved exercise, or the first that is available.
        $("landingClasses").addEventListener("click", () => {
          let saved = state.scenarioStarted ? state.role : "";
          try { saved = saved || JSON.parse(window.localStorage.getItem(exerciseKey()) || "null")?.state?.role; } catch (error) { saved = ""; }
          const accounts = Object.values(demoAccounts);
          enterRole(accounts.find(item => item.role === saved) || accounts[0], "classes");
        });
        return;
      }
      els.loginPanel.className = "panel login-panel signed-in";
      if (els.restart) els.restart.textContent = "Restart current scenario";
      document.body.classList.add("is-logged-in");
      document.body.classList.toggle("is-commander", state.role === "Incident Commander");
      document.body.classList.toggle("is-appsec", state.role === "AppSec Engineer");
      document.body.classList.toggle("is-legal", state.role === "Legal/Compliance");
      const account = state.user || { name: state.role, accessLevel: "Incident Response", shift: "Active", clearance: "IR" };
      els.loginPanel.innerHTML = `
        <div class="session-summary"><b>${escapeHtml(account.name)}</b><span>${state.role}</span><span>${state.scenarioStarted ? escapeHtml(state.scenarioTitle) : "No scenario running"} · ${state.difficulty}</span></div>
        <button class="btn ghost" id="switchRoleBtn" type="button">Switch role</button>
        <button class="btn ghost" id="signOutBtn" type="button">Sign out</button>`;
      $("signOutBtn").addEventListener("click", () => {
        if (state.scenarioStarted) saveExerciseState(false, true);
        if (window.SimAuth) window.SimAuth.signOut();
      });
      $("switchRoleBtn").addEventListener("click", () => {
        clearSavedSession();
        state.loggedIn = false;
        state.user = null;
        state.selectedLoginRole = null;
        renderLogin();
        showPage("roles");
      });
    }
    function renderComms() {
      if (!els.commsGrid) return;
      const threads = commsThreads();
      const thread = threads.find(item => item.id === openThread) || threads.find(item => !item.answered) || threads[0];
      openThread = thread.id;
      const following = threads.find(item => !item.answered && item !== thread);
      const changed = setHTML(els.commsGrid, `<div class="pick-list">${threads.map(item => `<button class="pick" type="button" data-thread="${item.id}" aria-pressed="${item === thread}">
          <span class="pick-main"><b>${item.from}</b><span>${item.text}</span></span><span class="state ${item.answered ? "is-good" : "is-warn"}">${item.answered ? "Answered" : "Waiting"}</span>
        </button>`).join("")}</div>
        <div class="detail-pane" aria-live="polite">
          <h3>${thread.from}</h3>
          <blockquote class="message">${thread.text}</blockquote>
          <h4 id="replyTitle">${thread.question}</h4>
          <div class="option-list is-stacked" role="group" aria-labelledby="replyTitle">${thread.replies.map((reply, index) => `<button class="option ${thread.answered === reply.label ? "selected" : ""}" type="button" data-reply="${index}"><strong>${reply.label}</strong></button>`).join("")}</div>
          ${thread.answered ? `<div class="sent-line"><p><b>Sent:</b> ${thread.answered}</p>${following ? `<button class="btn primary" type="button" data-next-thread="${following.id}">Next message</button>` : ""}</div>` : ""}
        </div>`);
      if (!changed) return;
      els.commsGrid.querySelectorAll("[data-thread], [data-next-thread]").forEach(button => button.addEventListener("click", () => {
        openThread = button.dataset.thread || button.dataset.nextThread;
        renderComms();
        const selected = els.commsGrid.querySelector(`[data-thread="${openThread}"]`);
        if (selected) selected.focus({ preventScroll: true });
      }));
      els.commsGrid.querySelectorAll("[data-reply]").forEach(button => button.addEventListener("click", () => {
        thread.send(thread.replies[Number(button.dataset.reply)]);
        renderComms();
        renderMetrics();
        renderImpactMonitor();
        renderReportBuilder();
      }));
    }

    // What each role's report is made of: the parts to include, the readiness checklist, and the live draft.
    function reportPlan() {
      const included = sections => sections.filter(item => state.selectedEvidence[item[0]]).map(item => item[1]).join(", ");
      const collected = evidenceGameRows.filter(row => state.collectedEvidence[row.id]);
      if (state.role === "AppSec Engineer") {
        const residualRisk = state.patchDeployed ? "Very low" : state.patchTested && state.appsecPatchApplied ? "Low" : state.appsecPatchApplied ? "Medium" : "High";
        const sections = [
          ["vuln", "Vulnerability", "SQL Injection in customer portal endpoint."],
          ["component", "Affected component", "Customer Portal / GET /customers."],
          ["root", "Root cause", "The line of code that lets the attack in."],
          ["repro", "Exploit reproduced", "Safe lab reproduction and response delta."],
          ["fix", "Fix", "What PATCH-204 changes."],
          ["tests", "Security tests", "Regression result and authorization behavior."],
          ["deploy", "Deployment", "Commander approval status."],
          ["risk", "Residual risk", "Remaining risk after remediation."]
        ];
        return {
          title: "AppSec Remediation Report", needed: 80, action: "Submit remediation package", sections,
          items: [
            { label: "SOC handoff accepted", done: state.appsecHandoffAccepted, page: "appsec", view: "handoff", missing: "accept SOC handoff" },
            { label: "Exploit reproduced safely", done: state.appsecExploitReproduced, page: "appsec", view: "reproduce", missing: "run safe reproduction lab" },
            { label: "Root cause confirmed", done: state.appsecRootCauseConfirmed, page: "appsec", view: "inspect", missing: "confirm vulnerable code path" },
            { label: "Patch created", done: state.appsecPatchApplied, page: "appsec", view: "patch", missing: "choose a fix and apply it" },
            { label: "Regression tests passed", done: state.patchTested, page: "appsec", view: "test", missing: "run security regression tests" },
            { label: "Deployment requested", done: state.appsecDeploymentRequested || state.patchDeployed, page: "appsec", view: "deploy", missing: "send deployment request" },
            { label: "Deployment approved", done: state.patchDeployed, owner: "Incident Commander", missing: "wait for Commander approval" }
          ],
          draft: () => [
            ["Vulnerability", "SQL injection"],
            ["Affected component", "Customer portal, <code>GET /customers?id=</code>"],
            ["Root cause", state.appsecRootCauseConfirmed ? "Unsanitized input concatenated into SQL query." : "Not confirmed yet."],
            ["Exploit reproduced", state.appsecExploitReproduced ? "Yes, safely reproduced in lab with DB anomaly." : "Not yet."],
            ["Fix", state.appsecPatchApplied ? "PATCH-204: parameterized query." : "No patch applied yet."],
            ["Security tests", state.patchTested ? "4 of 4 passed." : "Not complete."],
            ["Deployment", state.patchDeployed ? "Approved" : state.appsecDeploymentRequested ? "Pending Incident Commander approval" : "Not requested"],
            ["Residual risk", residualRisk],
            ["Sections included", included(sections) || "None selected yet."]
          ]
        };
      }
      if (state.role === "Legal/Compliance") {
        const classNames = Object.keys(state.legalDataClasses).filter(key => state.legalDataClasses[key]);
        return {
          title: "Breach Assessment Report", needed: 85, action: "Issue legal decision",
          sections: [
            ["classification", "Incident classification", "Personal data breach status and awareness time."],
            ["data", "Data categories", "Personal-data classes involved or excluded."],
            ["subjects", "Data subjects", "Estimated affected population."],
            ["risk", "Risk to individuals", "Likely consequences and severity."],
            ["notification", "Notification decision", "Authority and data-subject posture."],
            ["rationale", "Decision rationale", "Evidence-backed legal reasoning."],
            ["comms", "Communication approval", "Approved wording and rejected overclaims."],
            ["record", "Evidence preserved", "Compliance record and audit trail."],
            ["technical", "Technical evidence supplied by SOC", "SOC records stay in a supporting appendix."]
          ],
          items: [
            { label: "Legal handoff accepted", done: state.legalHandoffAccepted, page: "legal", view: "handoff", missing: "accept legal handoff" },
            { label: "Data categories classified", done: state.legalExposureSaved, page: "legal", view: "data", missing: "classify personal data" },
            { label: "Exposure assessment saved", done: state.legalExposureSaved, page: "legal", view: "exposure", missing: "save exposure assessment" },
            { label: "Notification decision recorded", done: state.legalDecisionRecorded, page: "legal", view: "decision", missing: "record regulatory decision" },
            { label: "Communication reviewed", done: Object.keys(state.legalComms).length >= 2, page: "comms", missing: "review communication drafts" },
            { label: "Compliance evidence preserved", done: state.legalDecisionRecorded, page: "evidence", missing: "preserve compliance decision chain" }
          ],
          draft: () => [
            ["Incident classification", `Personal data breach, ${state.legalBreachStatus === "CONFIRMED" ? "confirmed" : "suspected and under assessment"}`],
            ["Awareness time", state.legalClockStartedAt === null ? "Not started" : incidentTime(state.legalClockStartedAt)],
            ["Affected system", activeCase.system],
            ["Data categories", classNames.join(", ") || "Unknown"],
            ["People affected", state.legalExposureSaved ? activeCase.people : "Unknown"],
            ["Notification threshold", state.legalDecisionRecorded ? "Met" : "Not decided"],
            ["Notification decision", `Authority: ${calm(state.legalAuthorityNotification).toLowerCase()}. Affected people: ${calm(state.legalSubjectNotification).toLowerCase()}.`],
            ["Decision rationale", state.legalRationale ? escapeHtml(state.legalRationale) : "No rationale recorded yet."],
            ["Technical appendix", activeCase.technicalAppendix]
          ]
        };
      }
      if (state.role === "Incident Commander") {
        const sections = [
          ["summary", "Incident summary", "Executive framing of what happened and current confidence."],
          ["business", "Business impact", "Service health, customer impact, downtime, and estimated loss."],
          ["customer", "Customer impact", "What is confirmed, suspected, and unknown."],
          ["timeline", "Decision timeline", "Commander decisions and rationale."],
          ["containment", "Containment decisions", "Actions approved, rejected, or delayed."],
          ["comms", "Stakeholder communications", "CTO, Legal, Support, Engineering coordination."],
          ["legal", "Legal status", "Notification readiness and evidence confidence."],
          ["recovery", "Recovery authorization", "The fix, monitoring and closure."],
          ["appendix", "Technical appendix supplied by SOC", "SOC records attached as supporting material."]
        ];
        return {
          title: "Executive Incident Report", needed: 80, action: "Close incident", sections,
          items: activeCase.reportItems ? activeCase.reportItems() : [
            { label: "Incident summary", done: state.commanderAccepted || state.loggedIn, page: "warroom", missing: "accept incident command" },
            { label: "Business impact", done: true, page: "warroom", missing: "review business impact" },
            { label: "Customer impact", done: state.recordsExposed !== null || state.collectedEvidence["E-007"] || Object.keys(state.commandComms).length > 0, page: "comms", missing: "coordinate customer/support update" },
            { label: "Decision timeline", done: state.actionTimeline.some(item => item.actor.includes("Commander")), page: "warroom", missing: "record commander decision" },
            { label: "Containment decisions", done: state.commandDecision || state.containmentTime !== null, page: "approvals", missing: "approve or request containment decision" },
            { label: "Communications", done: Object.keys(state.commandComms).length >= 2, page: "comms", missing: "brief stakeholders" },
            { label: "Legal assessment", done: state.commandComms.legal || state.legalAnswer, page: "comms", missing: "coordinate legal assessment with Legal" },
            { label: "Recovery status", done: state.patchDeployed || state.phase >= 3, page: "inbox", missing: "request recovery update from AppSec/Engineering" },
            { label: "Lessons learned", done: state.reportReadiness >= 80, missing: "complete the rest of the checklist" }
          ],
          draft: () => [
            ["Incident summary", `${activeCase.reportSummary || "Customer portal SQL injection incident."} SOC confidence ${Math.round(commanderConfidence())}%. Data exposure ${state.recordsExposed === null ? "unconfirmed" : `${state.recordsExposed.toLocaleString()} ${activeCase.objectives ? "people" : "records"}`}.`],
            ["Business impact", `Service health ${state.serviceHealth}%, risk ${state.risk}%, estimated loss ${money(state.loss)}.`],
            ["Decision timeline", state.actionTimeline.filter(item => item.actor.includes("Commander") || item.action.includes("Approved") || item.action.includes("Requested")).slice(-6).map(item => `${item.time} ${escapeHtml(item.actor)}: ${escapeHtml(item.action)}`).join("<br>") || "No commander decision recorded yet."],
            ["Technical appendix", collected.length ? `Supplied by SOC: ${collected.slice(0, 5).map(row => `${row.id} ${row.source}`).join(", ")}` : "SOC has not attached validated artifacts yet."],
            ["Sections included", included(sections) || "None selected yet."]
          ]
        };
      }
      const reportParts = activeCase.reportParts || reportEvidence;
      const selected = reportParts.filter(item => state.selectedEvidence[item[0]]);
      return {
        title: "Incident Report", needed: 80, action: "Close incident", sections: reportParts,
        onToggle: on => { state.evidence = clamp(state.evidence + (on ? 3 : -3), 0, 100); },
        items: activeCase.reportItems ? activeCase.reportItems() : [
          { label: "Incident classification", done: state.loggedIn, page: "inbox", missing: "classify the SOC alert" },
          { label: "Timeline", done: state.terminalLines.some(line => line.includes("WAF alert SQLI_GENERIC_17")) || state.phase > 0 || state.actionTimeline.length > 2, page: "warroom", missing: "run timeline or record actions" },
          { label: "Attack vector", done: state.evidence >= 25 || state.collectedEvidence["E-003"], page: "evidence", evidenceId: "E-003", missing: "collect HTTP exploit evidence" },
          { label: "Affected assets", done: state.attackerProgress >= 20 || state.collectedEvidence["E-005"], page: "evidence", evidenceId: "E-005", missing: "confirm DB/application impact" },
          { label: "Data exposure", done: state.recordsExposed !== null || state.evidence >= 55, page: "evidence", evidenceId: "E-008", missing: "collect DB/egress/customer evidence" },
          { label: "Containment actions", done: state.appliedRecs.contain || state.risk < 35 || state.containmentTime !== null, page: "approvals", missing: "request or execute containment" },
          { label: "Root cause", done: selected.some(item => item[0] === "patch") || state.patchTested || state.phase >= 2, owner: "AppSec Engineer", missing: "inspect code and validate patch" },
          { label: "Recovery verification", done: state.phase >= 3 || state.patchDeployed, owner: "AppSec Engineer", missing: "deploy/verify recovery" }
        ],
        draft: readiness => {
          const quality = Math.min(100, selected.length * 10 + collected.length * 8 + readiness * .45);
          return [
            ["Summary", `${activeCase.reportSummary || "SQL injection in the customer portal created possible customer-data exposure."} Current risk ${state.risk}%.`],
            ["Evidence included", selected.length ? selected.map(item => item[1]).join(", ") : "None selected yet."],
            ["Latest actions", state.actionTimeline.slice(-5).map(item => `${item.time} ${escapeHtml(item.actor)}: ${escapeHtml(item.action)}`).join("<br>")],
            ["Report quality", `${Math.round(quality)}%, ${quality > 75 ? "ready for review" : quality > 40 ? "needs more evidence" : "too weak for leadership or legal"}`]
          ];
        }
      };
    }

    function renderReportBuilder() {
      if (!els.evidencePicker) return;
      const plan = reportPlan();
      const doneCount = plan.items.filter(item => item.done).length;
      const readiness = Math.round(doneCount / plan.items.length * 100);
      const ready = readiness >= plan.needed;
      state.reportReadiness = readiness;
      els.closeIncidentBtn.disabled = !ready;
      setText(els.closeIncidentBtn, plan.action);
      setHTML(els.reportReadiness, `<p><b>${readiness}% ready</b> ${ready ? `You can now ${plan.action.toLowerCase().replace(" ", " the ")}.` : `${doneCount} of ${plan.items.length} done. You need ${plan.needed}% to ${plan.action.toLowerCase().replace(" ", " the ")}.`}</p>
        <div class="bar good" role="progressbar" aria-label="Report readiness" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${readiness}"><span style="width:${readiness}%"></span></div>`);
      window.PageViews.mark("report", "checklist", { count: plan.items.length - doneCount });

      // What is still open comes first; the finished items stay below as a record.
      const rows = plan.items.map((item, index) => ({ item, index })).sort((a, b) => Boolean(a.item.done) - Boolean(b.item.done));
      if (setHTML(els.reportChecklist, rows.map(({ item, index }) => `<div class="ready-row ${item.done ? "done" : ""}"><span class="row-mark" aria-hidden="true"></span>
          <span class="row-label"><b>${item.label}</b>${item.done ? "" : `<span>${item.missing.charAt(0).toUpperCase() + item.missing.slice(1)}</span>`}</span>
          ${item.done ? "" : item.page ? `<button class="btn" type="button" data-missing-target="${index}">Open ${escapeHtml(pageName(item.page))}</button>` : item.owner ? `<span class="row-value">${item.owner}'s step</span>` : ""}
        </div>`).join(""))) {
        els.reportChecklist.querySelectorAll("[data-missing-target]").forEach(button => button.addEventListener("click", () => {
          const target = reportPlan().items[Number(button.dataset.missingTarget)];
          logAction(`Navigated to missing report item: ${target.missing}`);
          if (target.evidenceId) {
            state.selectedEvidenceRow = null;
          }
          showPage(target.page);
          if (target.view) window.PageViews.show(target.page, target.view);
          if (target.evidenceId) window.PageViews.show("evidence", "events");
        }));
      }

      if (setHTML(els.evidencePicker, plan.sections.map(([id, label, note]) => `<button class="check" type="button" data-report-section="${id}" aria-pressed="${Boolean(state.selectedEvidence[id])}"><span class="check-mark" aria-hidden="true"></span><b>${label}</b><span>${note}</span></button>`).join(""))) {
        els.evidencePicker.querySelectorAll("[data-report-section]").forEach(button => button.addEventListener("click", () => {
          const id = button.dataset.reportSection;
          state.selectedEvidence[id] = !state.selectedEvidence[id];
          if (plan.onToggle) plan.onToggle(state.selectedEvidence[id]);
          renderReportBuilder();
          renderMetrics();
          els.evidencePicker.querySelector(`[data-report-section="${id}"]`).focus();
        }));
      }

      setHTML(els.reportPreview, `<h3>${plan.title}</h3><p>This fills in as you work. Generate the draft for the full version.</p><dl class="kv is-prose">${kvRows(plan.draft(readiness))}</dl>`);
      els.reportPreview.hidden = Boolean(els.generatedReport.innerHTML.trim());
    }

    function generateRoleReport() {
      const reportParts = activeCase.reportParts || reportEvidence;
      const selected = reportParts.filter(item => state.selectedEvidence[item[0]]);
      const appsecResidualRisk = state.patchDeployed ? "Very Low" : state.patchTested && state.appsecPatchApplied ? "Low" : state.appsecPatchApplied ? "Medium" : "High";
      const selectedExecutiveSections = [
        ["summary", "Incident summary"],
        ["business", "Business impact"],
        ["customer", "Customer impact"],
        ["timeline", "Decision timeline"],
        ["containment", "Containment decisions"],
        ["comms", "Stakeholder communications"],
        ["legal", "Legal status"],
        ["recovery", "Recovery authorization"],
        ["appendix", "Technical appendix supplied by SOC"]
      ].filter(item => state.selectedEvidence[item[0]]);
      const reportTone = state.role === "Legal/Compliance" ? "Legal/Compliance Incident Assessment" :
        state.role === "AppSec Engineer" ? "Application Security Remediation Report" :
        state.role === "Incident Commander" ? "Incident Command Executive Report" :
        "SOC Technical Incident Report";
      const roleFocus = state.role === "Legal/Compliance" ? "confirmed facts, data classes, unknowns, and notification readiness" :
        state.role === "AppSec Engineer" ? "root cause, patch validation, secure coding controls, and regression prevention" :
        state.role === "Incident Commander" ? "timeline, owners, business impact, containment status, and executive decisions" :
        "alert correlation, indicators, evidence preservation, and containment telemetry";
      const dynamicTimeline = state.actionTimeline.map(item => `${item.time} ${escapeHtml(item.actor)}: ${escapeHtml(item.action)}`).join("<br>");
      const collected = evidenceGameRows.filter(row => state.collectedEvidence[row.id]);
      els.generatedReport.innerHTML = `
        <div class="generated-report">
          <span class="stamp">GENERATED FROM LIVE INCIDENT STATE</span>
          <h3>${reportTone} ${state.reportReadiness < 80 ? "(DRAFT - INCOMPLETE)" : "(READY FOR CLOSURE)"}</h3>
          <p><strong>Incident:</strong> ${activeCase.reportTitle || "SQL Injection in customer portal after CTF flag discovery."}</p>
          <p><strong>Prepared by role:</strong> ${state.role}. This report emphasizes ${roleFocus}.</p>
          <h4>Executive summary</h4>
          <p>${activeCase.reportSummary || "The customer portal was confirmed vulnerable to SQL Injection."} Current measured risk is ${state.risk}%, evidence quality is ${state.evidence}%, and estimated business loss is ${money(state.loss)}.</p>
          ${state.role === "Incident Commander" ? `<h4>Executive report sections</h4>
          <p>${selectedExecutiveSections.length ? selectedExecutiveSections.map(item => item[1]).join(", ") : "No executive sections selected yet."}</p>
          <h4>Command decisions</h4>
          <p>${state.actionTimeline.filter(item => item.actor.includes("Commander") || item.action.includes("Approved") || item.action.includes("Rejected")).slice(-8).map(item => `${item.time} ${escapeHtml(item.actor)}: ${escapeHtml(item.action)}`).join("<br>") || "No command decisions recorded yet."}</p>` : ""}
          ${state.role === "AppSec Engineer" ? `<h4>Remediation package</h4>
          <p><strong>Vulnerability:</strong> SQL Injection<br>
          <strong>Affected endpoint:</strong> GET /customers?id=<br>
          <strong>Root cause:</strong> ${state.appsecRootCauseConfirmed ? "Unsanitized input concatenated into SQL query." : "Not confirmed yet."}<br>
          <strong>Exploit reproduced:</strong> ${state.appsecExploitReproduced ? "Yes" : "No"}<br>
          <strong>Fix:</strong> ${state.appsecPatchApplied ? "PATCH-204 parameterized query" : "Not applied"}<br>
          <strong>Security tests:</strong> ${state.patchTested ? "4/4 passed" : "Not complete"}<br>
          <strong>Deployment:</strong> ${state.patchDeployed ? "Approved" : state.appsecDeploymentRequested ? "Pending Commander approval" : "Not requested"}<br>
          <strong>Residual risk:</strong> ${appsecResidualRisk}</p>` : ""}
          ${state.role === "Legal/Compliance" ? `<h4>Compliance package</h4>
          <p><strong>Classification:</strong> Personal Data Breach — ${state.legalBreachStatus === "CONFIRMED" ? "Confirmed" : "Under assessment"}<br>
          <strong>Data categories:</strong> ${Object.keys(state.legalDataClasses).filter(key => state.legalDataClasses[key]).join(", ") || "Unknown"}<br>
          <strong>Data subjects:</strong> ${state.legalExposureSaved ? activeCase.people : "Unknown"}<br>
          <strong>Risk to individuals:</strong> ${state.legalRiskLevel}<br>
          <strong>Authority notification:</strong> ${state.legalAuthorityNotification}<br>
          <strong>Data-subject communication:</strong> ${state.legalSubjectNotification}<br>
          <strong>Rationale:</strong> ${escapeHtml(state.legalRationale || "Not recorded yet.")}</p>` : ""}
          <h4>Evidence included</h4>
          <p>${state.role === "Incident Commander" ? "Technical appendix supplied by SOC for executive review." : state.role === "AppSec Engineer" ? "HTTP payload, application trace, generated SQL behavior, code diff, and regression results." : state.role === "Legal/Compliance" ? "Incident facts, personal-data classification, exposure assessment, communication approvals, and legal decision rationale." : selected.length ? selected.map(item => `${item[1]}: ${item[2]}`).join(" ") : "No evidence selected. Report is not ready for review."}</p>
          <h4>Collected artifacts</h4>
          <p>${collected.length ? collected.map(row => `${row.id} ${row.source} (${row.confidence}) collected ${row.time}, integrity SHA-256 verified.`).join(" ") : "No chain-of-custody artifacts collected yet."}</p>
          <h4>Timeline</h4>
          <p>${dynamicTimeline || "No live actions recorded yet."}</p>
          <h4>Actions taken</h4>
          <p>${state.history.length ? state.history.map(item => item.choice).join("; ") : activeCase.objectives ? Object.keys(state.accountActions).length ? activeCase.lockoutActions.filter(item => state.accountActions[item[0]]).map(item => item[1]).join("; ") : activeCase.nothingDone : "No major response decisions recorded yet."}</p>
          <h4>Recommended next step</h4>
          <p>${state.evidence < 50 ? "Preserve more evidence before final legal or executive sign-off." : state.risk > 45 ? "Prioritize containment validation and monitoring." : "Proceed to final review, lessons learned, and durable remediation tracking."}</p>
        </div>`;
    }

    function renderKillLab() {
      const detail = killChainDetails[state.selectedKillStep] || killChainDetails[0];
      const sim = killChainSims[state.selectedKillStep] || killChainSims[0];
      if (els.killLabDetail) {
        els.killLabDetail.innerHTML = `<strong>${detail[0]}</strong><p class="small">${detail[1]}</p>`;
      }
      if (els.killSimText) els.killSimText.textContent = sim.text;
      if (els.phaseVisualTitle) els.phaseVisualTitle.textContent = `${detail[0]} visual simulation`;
      if (els.phaseVisualMetric) {
        const metrics = ["routes probed", "payload confirmed", "tables mapped", "controls active", "report ready"];
        els.phaseVisualMetric.textContent = metrics[state.selectedKillStep] || "live signal";
      }
      if (els.toolChain) {
        els.toolChain.innerHTML = sim.tools.map((tool, index) => `<div class="tool-step">
          <span class="tool-icon">${index + 1}</span>
          <div><b>${tool[0]}</b><p>${tool[1]}</p></div>
        </div>`).join("");
      }
      renderRealScene();
    }

    // Page addresses: each page has its own path (…/siem, …/dashboard) instead of index.html.
    const ROUTE_BASE = window.location.pathname.replace(/[^/]*$/, "");
    const PAGE_SLUGS = {
      scenarios: "scenarios",
      warroom: "dashboard",
      wafalert: "waf-alert",
      attackmap: "attack-map",
      terminal: "terminal",
      inbox: "inbox",
      siem: "siem",
      evidence: "evidence",
      hypotheses: "hypotheses",
      killlab: "kill-chain",
      assets: "assets",
      appsec: "appsec",
      legal: "legal",
      approvals: "approvals",
      comms: "comms",
      ai: "copilot",
      reportbuilder: "report",
      realcase: "real-case",
      detection: "detection-lab",
      response: "account-response",
      recovery: "system-recovery",
      classes: "classes"
    };
    const SLUG_PAGES = Object.fromEntries(Object.entries(PAGE_SLUGS).map(([page, slug]) => [slug, page]));
    let restoringFromHistory = false;

    function pageFromLocation() {
      const slug = window.location.pathname.slice(ROUTE_BASE.length).replace(/\/$/, "");
      return SLUG_PAGES[slug] || null;
    }

    function syncAddress(page, replace) {
      const slug = state.loggedIn ? (PAGE_SLUGS[page] || "") : "";
      const target = ROUTE_BASE + slug;
      if (window.location.pathname === target) return;
      if (replace) window.history.replaceState({ page }, "", target);
      else window.history.pushState({ page }, "", target);
    }

    window.addEventListener("popstate", () => {
      restoringFromHistory = true;
      showPage(pageFromLocation() || (state.scenarioStarted ? "warroom" : "scenarios"));
      restoringFromHistory = false;
    });

    // Which panes each role sees (data-view-roles in the markup).
    const roleViewKeys = { "SOC Analyst": "soc", "Incident Commander": "commander", "AppSec Engineer": "appsec", "Legal/Compliance": "legal" };
    let viewRole = null;

    function showPage(page) {
      if (!state.loggedIn) page = "roles";
      if (state.loggedIn && page === "roles") page = roleAccess[state.role].home;
      if (state.loggedIn && !state.scenarioStarted && !opensIdle(page)) page = "scenarios";
      if (state.loggedIn && !allowedPages(state.role).includes(page)) page = allowedPages(state.role).includes(roleAccess[state.role].home) ? roleAccess[state.role].home : "scenarios";
      if (state.loggedIn && state.role === "SOC Analyst" && page === "wafalert" && !state.wafAlertOpened) {
        state.wafAlertOpened = true;
        logAction("Opened WAF alert investigation workspace");
      }
      const previousPage = document.body.dataset.activePage;
      const roleKey = roleViewKeys[state.role];
      if (roleKey !== viewRole) {
        viewRole = roleKey;
        window.PageViews.setRole(roleKey);
      }
      document.body.dataset.activePage = page;
      syncAddress(page, restoringFromHistory || !previousPage || previousPage === page);
      const scenarioIdle = state.loggedIn && !state.scenarioStarted;
      document.body.classList.toggle("scenario-idle", scenarioIdle);
      updateResumeButton();
      document.querySelectorAll(".nav-btn[data-page]").forEach(button => {
        const allowed = state.loggedIn && allowedPages(state.role).includes(button.dataset.page);
        button.classList.toggle("is-hidden-for-role", !allowed);
        button.disabled = scenarioIdle && !opensIdle(button.dataset.page);
        button.classList.toggle("active", button.dataset.page === page);
      });
      if (els.inboxNavBtn) els.inboxNavBtn.textContent = state.role === "Incident Commander" ? "Incident Updates" : "SOC Inbox";
      if (els.warRoomNavBtn) els.warRoomNavBtn.textContent = "Dashboard";
      if (els.reportBuilderNavBtn) els.reportBuilderNavBtn.textContent = state.role === "AppSec Engineer" ? "Remediation Report" : state.role === "Legal/Compliance" ? "Compliance Report" : "Report Builder";
      if (els.aiPanelTitle) els.aiPanelTitle.textContent = state.role === "AppSec Engineer" ? "AI AppSec Assistant" : state.role === "Legal/Compliance" ? "AI Legal / Compliance Assistant" : state.role === "Incident Commander" ? "AI Command Advisor" : "AI Incident Copilot";
      if (els.reportBuilderTitle) els.reportBuilderTitle.textContent = state.role === "AppSec Engineer" ? "Remediation Report" : state.role === "Legal/Compliance" ? "Compliance Report" : state.role === "Incident Commander" ? "Executive Report Builder" : "Incident Report Builder";
      if (els.reportBuilderIntro) els.reportBuilderIntro.textContent = state.role === "AppSec Engineer" ? "Generate the remediation package from reproduction, code trace, patch diff, test results, and deployment approval." : state.role === "Legal/Compliance" ? "Generate the breach assessment, notification decision, rationale, communication approval, and compliance evidence record." : "Generate the report directly from the current role, selected evidence, incident timeline, and decisions.";
      if (els.livePacketLabel) els.livePacketLabel.textContent = state.role === "Legal/Compliance" ? "Incident status" : activeCase.liveLabels?.[0] || "Packet stream";
      if (els.liveSiemLabel) els.liveSiemLabel.textContent = state.role === "Legal/Compliance" ? "Data exposure" : activeCase.liveLabels?.[1] || "SIEM correlation";
      if (els.liveDbLabel) els.liveDbLabel.textContent = state.role === "Legal/Compliance" ? "Regulatory status" : activeCase.liveLabels?.[2] || "DB audit";
      if (els.liveResponderLabel) els.liveResponderLabel.textContent = state.role === "Legal/Compliance" ? "Communications" : "Responder action";
      renderLiveStatus();
      if (els.inboxTitle) els.inboxTitle.textContent = state.role === "Incident Commander" ? "Incident Updates" : "SOC Inbox";
      if (els.inboxIntro) els.inboxIntro.textContent = state.role === "Incident Commander" ? "Risk-coded team briefings from SOC, DB, AppSec, Support, and stakeholders. Open each update to acknowledge, request more detail, or assign owners." : "Risk-coded alert queue. Open high-risk items first, investigate supporting signals, and dismiss false positives only when evidence supports it.";
      if (els.evidenceGameTitle) els.evidenceGameTitle.textContent = state.role === "AppSec Engineer" ? "AppSec Evidence Chain" : "Evidence Collection Game";
      if (els.evidenceGameTitle && state.role === "Legal/Compliance") els.evidenceGameTitle.textContent = "Compliance Decision Chain";
      $("caseLead").hidden = state.role === "AppSec Engineer" || state.role === "Legal/Compliance";
      const evidenceTabs = state.role === "AppSec Engineer" ? ["Technical chain", "Proven so far"] : state.role === "Legal/Compliance" ? ["Decision chain", "Recorded so far"] : ["Log events", "Case file"];
      window.PageViews.mark("evidence", "events", { label: evidenceTabs[0] });
      window.PageViews.mark("evidence", "case", { label: evidenceTabs[1] });
      if (els.evidenceTimelineTitle) els.evidenceTimelineTitle.textContent = state.role === "Legal/Compliance" ? "Compliance Evidence Timeline" : "Evidence Timeline";
      if (els.evidenceGameIntro) els.evidenceGameIntro.textContent = state.role === "AppSec Engineer" ? "Follow the technical chain from exploit payload to application code, SQL behavior, patch diff, and regression results." : state.role === "Legal/Compliance" ? "Preserve the decision chain from security incident to personal data, exposure, notification threshold, legal decision, and communication approval." : "Find the events that belong to the attack and add them to the case. Routine events are mixed in, and adding one costs a few points.";
      document.querySelectorAll(".page-section").forEach(section => {
        section.classList.toggle("active", section.dataset.pageSection === page);
      });
      if (page === "killlab") {
        state.visualView = "killchain";
        renderKillLab();
        renderKillGame();
      }
      // The final report belongs to the page it was opened from.
      if (previousPage !== page) els.report.classList.remove("show");
      if (page === "wafalert") renderQuestionnaire();
      if (page === "warroom") renderRecentActions();
      if (page === "inbox") renderSocInbox();
      if (page === "scenarios") renderScenarioSelection();
      if (page === "siem") renderSiem();
      if (page === "hypotheses") renderHypotheses();
      if (page === "assets") renderAssetsAndTasks();
      if (page === "appsec") renderAppSec();
      if (page === "legal") renderLegal();
      if (page === "approvals") renderApprovals();
      if (page === "roles") renderRoles();
      if (page === "comms") renderComms();
      if (page === "evidence") {
        if (state.role === "AppSec Engineer" && !["Code", "App Trace", "DB Query", "Patch Evidence"].includes(state.activeTab)) state.activeTab = "Code";
        if (state.role === "Legal/Compliance" && !["Incident Facts", "Personal Data", "Exposure", "Business Impact", "Legal Record"].includes(state.activeTab)) state.activeTab = "Incident Facts";
        renderEvidence();
        renderEvidenceTimeline();
        renderEvidenceGame();
      }
      if (page === "reportbuilder") renderReportBuilder();
      if (page === "detection") renderDetection();
      window.Classroom?.showing(page);
      if (activeCase.renderPage) activeCase.renderPage(page);
      if (page === "realcase") setHTML($("realCase"), realCaseHTML());
      if (page === "ai") renderAI("next");
      if (page === "warroom" && state.role === "Incident Commander") renderCommanderWarRoom();
      if (page === "warroom" && state.role === "AppSec Engineer") renderAppSec();
      // Step-by-step pages open on the step that is due, not where they were last left.
      if (previousPage !== page && page === "appsec") window.PageViews.show("appsec", currentStep(appsecSteps()).view);
      if (previousPage !== page && activeCase.steps?.page === page) window.PageViews.show(page, currentStep(activeCase.steps.list()).view);
      if (previousPage !== page && page === "legal") window.PageViews.show("legal", currentStep(legalSteps()).view);
      renderObjective();
      renderPhases();
      if (previousPage !== page && !restoringFromHistory) window.scrollTo({ top: 0, behavior: "instant" });
    }

    window.PageViews.onChange(name => {
      if (name === "appsec") renderAppSec();
      if (name === "legal") renderLegal();
      if (activeCase.renderPage) activeCase.renderPage(name);
    });

    function renderInvestigation() {
      if (setHTML(els.investigationGrid, investigations.map(action => {
        const done = Boolean(state.checks[action.id]);
        return `<button class="option ${done ? "selected good" : ""}" type="button" data-check="${action.id}" ${done ? "disabled" : ""}>
          <strong>${action.label}${done ? ", done" : ""}</strong>
          <span>${action.desc}</span>
        </button>`;
      }).join(""))) {
        els.investigationGrid.querySelectorAll("button").forEach(button => {
          button.addEventListener("click", () => runInvestigation(button.dataset.check));
        });
      }
      window.PageViews.mark("room", "checks", { count: investigations.filter(action => !state.checks[action.id]).length });
    }

    function runInvestigation(id) {
      if (state.checks[id]) return;
      const action = investigations.find(item => item.id === id);
      if (!action) return;
      state.checks[id] = true;
      state.score += action.score;
      state.risk = clamp(state.risk + action.risk, 0, 100);
      state.evidence = clamp(state.evidence + action.evidence, 0, 100);
      els.investigationNote.textContent = action.note;
      renderMetrics();
      renderImpactMonitor();
      renderAI("next");
      renderInvestigation();
    }

    function renderChoices() {
      els.choices.innerHTML = current().choices.map((choice, index) => `<button class="option" type="button" data-index="${index}">
        <strong>${choice.label}</strong>
        <span>${choice.desc}</span>
      </button>`).join("");
      els.choices.querySelectorAll("button").forEach(button => {
        button.addEventListener("click", () => choose(Number(button.dataset.index), button));
      });
    }

    function renderPhase() {
      const phase = current();
      els.clock.textContent = phase.time;
      els.phaseTitle.textContent = phase.title;
      els.phaseTags.innerHTML = phase.tags.map(tag => `<span class="pill">${tag}</span>`).join("");
      els.story.innerHTML = `<p>${phase.story}</p>`;
      els.translation.textContent = phase.translation;
      els.attackBadge.textContent = state.risk > 62 ? "Active breach" : state.risk < 25 ? "Containing" : "Live exploit";
      els.outcome.className = "outcome";
      els.outcome.innerHTML = "";
      els.next.disabled = true;
      els.next.textContent = state.phase === phases.length - 1 ? "See final report" : "Next question";
      $("choicesTitle").textContent = `Question ${state.phase + 1} of ${phases.length}: what do you do?`;
      state.selected = false;
      state.activeTab = "";
      state.activeEvent = 0;
      renderChoices();
      renderQuestionnaire();
      renderEvidence();
      renderFeed();
      renderInvestigation();
      renderPhases();
      renderBriefing();
      renderImpactMonitor();
      renderMetrics();
      renderAI("next");
      renderViewButtons();
      renderNodeInspector();
      typeText(els.flagTerminal, phase.terminal);
      typeText(els.miniTerminal, phase.mini);
    }

    function choose(index, button) {
      if (state.selected) return;
      const choice = current().choices[index];
      state.selected = true;
      state.score += choice.score;
      state.risk = clamp(state.risk + choice.risk, 0, 100);
      state.evidence = clamp(state.evidence + choice.evidence, 0, 100);
      state.loss += choice.loss;
      state.history[state.phase] = {
        phase: current().title,
        choice: choice.label,
        outcome: choice.outcome,
        tone: choice.tone,
        score: choice.score
      };
      els.choices.querySelectorAll("button").forEach(item => item.disabled = true);
      button.classList.add("selected", choice.tone);
      const verdict = choice.tone === "good" ? "Good call" : choice.tone === "warn" ? "Risky call" : "Poor call";
      els.outcome.className = `outcome show ${choice.tone}`;
      els.outcome.innerHTML = `<h3><span class="outcome-verdict">${verdict}:</span> ${choice.label}</h3><p>${choice.outcome}</p>`;
      els.next.disabled = false;
      els.attackBadge.textContent = state.risk > 62 ? "Active breach" : state.risk < 25 ? "Containing" : "Live exploit";
      renderMetrics();
      renderImpactMonitor();
      renderAI("next");
      renderPhases();
      renderObjective();
      if (activeCase.questionnaire && allAnswered()) completeQuestionnaire();
    }

    function next() {
      if (!state.selected) return;
      if (!state.history[state.phase]) {
        toast("Phase locked", "Make a response decision before moving to the next incident phase.", "bad");
        return;
      }
      if (state.phase < phases.length - 1) {
        state.phase += 1;
        renderPhase();
        window.scrollTo({ top: 0, behavior: "smooth" });
      } else {
        renderQuestionnaire();
        showReport();
      }
    }

    // One line about the student's own work; how the incident stands is worked out in buildReport.
    function grade(score) {
      if (state.incidentClock.closedAt === null) return "The incident is still open, so this score changes as you work.";
      if (score >= 80) return "You did your role's work well. The debrief compares your conclusions with what really happened.";
      if (score >= 55) return "You got the main work done. The lowest scores below show what to practise next.";
      return "Much of your role's work is missing or took several tries. Start with the lowest scores below.";
    }

    function incidentJourneyItems() {
      if (activeCase.journey) return activeCase.journey().map(([label, done, note]) => [label, Boolean(done), note]);
      const socValidated = alertStatus() === "INVESTIGATING" || alertStatus() === "ESCALATED" || Boolean(state.collectedEvidence["E-003"]);
      const scoped = socScoped();
      const commanderDecision = state.commanderAccepted || Boolean(state.commandDecision) || state.approvals.some(item => item.status === "approved");
      const appsecRemediated = state.appsecHandoffAccepted && state.appsecExploitReproduced && state.appsecRootCauseConfirmed && state.patchTested;
      const deploymentApproved = state.patchDeployed || state.approvals.some(item => item.type.includes("PATCH-204") && item.status === "approved");
      const legalComplete = state.legalHandoffAccepted && state.legalExposureSaved && state.legalDecisionRecorded && Object.keys(state.legalComms).length >= 2;
      const closureReady = closureBlockers().length === 0 && state.reportReadiness >= (state.role === "Legal/Compliance" ? 85 : 80);
      return [
        ["CTF evidence", true, "flag{union_select_customer_dump} becomes INC-2026-0812."],
        ["SOC validation", socValidated, socValidated ? "WAF/HTTP evidence links the flag to a real customer portal alert." : "Open the WAF alert and preserve the exploit request."],
        ["SOC scoping", scoped, scoped ? "HTTP, WAF, and DB evidence support a defensible timeline." : "Collect HTTP, WAF, and DB evidence before declaring scope."],
        ["Command decision", commanderDecision, commanderDecision ? "Incident command has accepted ownership or approved a response decision." : "Commander still needs an evidence-backed containment decision."],
        ["AppSec remediation", appsecRemediated, appsecRemediated ? "Exploit reproduced, root cause confirmed, patch tested." : "AppSec needs reproduction, code trace, patch, and tests."],
        ["Deployment approval", deploymentApproved, deploymentApproved ? "PATCH-204 is approved/deployed with monitoring." : "Patch deployment still needs commander approval."],
        ["Legal assessment", legalComplete, legalComplete ? "Data classes, threshold, rationale, and communications are documented." : "Legal needs exposure assessment, decision rationale, and comms approval."],
        ["Final closure", closureReady, closureReady ? "Exploit validation, monitoring, recovery authorization, legal disposition, and report readiness are complete." : "Final closure waits for monitoring, recovery authorization, legal disposition, and report readiness."]
      ];
    }

    // Everything the final report shows, as plain data, so a finished report can be saved with the account.
    function buildReport() {
      const journey = incidentJourneyItems();
      const skills = roleSkills();
      const hints = hintsUsed(state.role);
      const score = Math.max(0, Math.round(skills.reduce((sum, item) => sum + item[1], 0) / skills.length) - HINT_COST * hints);
      const clock = state.incidentClock;
      return {
        role: state.role,
        text: grade(score),
        status: clock.closedAt !== null || journey.every(item => item[1]) ? "Closed" : state.risk <= 35 || state.patchDeployed ? "Resolved, follow-up work still open" : state.risk <= 55 ? "Partial containment" : "Major incident",
        score,
        skills,
        hints,
        debrief: clock.closedAt === null ? null : buildDebrief(),
        risk: state.risk,
        evidence: state.evidence,
        records: state.recordsExposed,
        journey,
        decisions: state.history.filter(Boolean),
        missedEvidence: evidenceGameRows.filter(row => row.suspicious && !state.collectedEvidence[row.id]).map(row => `${row.id} ${row.source}`),
        attackerStory: state.actionTimeline.filter(item => item.actor === "Telemetry").map(item => [item.time, item.action]),
        clock: { ...clock, detectedAt: clock.detectedAt ?? state.detectedTime, containedAt: clock.containedAt ?? state.containmentTime },
        downtime: Math.max(0, Math.round((100 - state.serviceHealth) * 14)),
        patchTested: state.patchTested,
        patchDeployed: state.patchDeployed,
        legalDone: state.legalDecisionRecorded
      };
    }

    // The final report: result and key figures on top, then one tab per question a reader has.
    function showReport(saved = null) {
      const report = saved || buildReport();
      if (!saved && activeCase.questionnaire && questionnaire && state.role === "SOC Analyst") {
        questionnaire.report = report;
        saveQuestionnaire();
      }
      const { decisions, journey, records, missedEvidence, attackerStory, clock } = report;
      const { detectedAt, containedAt } = clock;
      const journeyDone = journey.filter(item => item[1]).length;
      const kv = rows => `<dl class="kv is-prose">${rows.map(([label, value]) => `<div><dt>${label}</dt><dd>${value}</dd></div>`).join("")}</dl>`;
      const steps = items => `<ol class="report-steps">${items.map(item => `<li>${item}</li>`).join("")}</ol>`;
      const bar = ([label, value, why]) => {
        const [tone, word] = value >= 75 ? ["good", "Strong"] : value >= 60 ? ["fair", "Fair"] : ["weak", "Needs work"];
        return `<li class="score-row is-${tone}"><span class="score-name">${label}${why ? `<span class="score-why">${why}</span>` : ""}</span><span class="score-bar" aria-hidden="true"><span style="width:${Math.round(value)}%"></span></span><b>${Math.round(value)}</b><span class="score-word">${word}</span></li>`;
      };
      // One clock row: when it happened and, if detection was recorded, how long that was after it.
      const known = value => value !== null && value !== undefined;
      const moment = (label, at) => {
        const note = !known(at) || !known(detectedAt) ? "" : label === "Detected" ? `${duration(at)} after the exercise started` : `${durationBetween(detectedAt, at)} after detection`;
        return `<li><div class="line-text"><b>${label}</b>${note ? `<span>${note}</span>` : ""}</div><span class="report-when ${known(at) ? "" : "is-empty"}">${known(at) ? incidentTime(at) : "Not recorded"}</span></li>`;
      };
      const own = activeCase.finalReport ? activeCase.finalReport(report, known(containedAt) ? `Contained at ${incidentTime(containedAt)}` : "Not recorded") : null;
      const effect = { good: ["is-good", "Reduced risk"], warn: ["is-fair", "Added some risk"], bad: ["is-weak", "Increased risk"] };

      els.report.className = "panel report show";
      els.report.innerHTML = `
        <header class="report-top">
          <div class="report-title">
            <p class="report-id">${activeCase.incidentId}</p>
            <h2 id="reportHeading" tabindex="-1">${report.status}</h2>
            <p>${report.text}</p>
          </div>
          <p class="report-score"><strong>${report.score}</strong><span>out of 100<br>${report.role} score</span></p>
        </header>
        <dl class="signal-row report-facts">
          <div><dt>Final risk</dt><dd>${report.risk}%</dd></div>
          <div><dt>Evidence quality</dt><dd>${report.evidence}%</dd></div>
          <div><dt>${own ? own.recordsLabel : "Records accessed"}</dt><dd>${records ? records.toLocaleString() : "Not confirmed"}</dd></div>
          <div><dt>Team steps finished</dt><dd>${journeyDone} of ${journey.length}</dd></div>
        </dl>
        <div class="view-tabs" data-view-tabs="final" aria-label="Final report sections">
          <button data-view-tab="score">Score</button>
          <button data-view-tab="debrief">Debrief</button>
          ${own ? "" : `<button data-view-tab="decisions">Your decisions</button>`}
          <button data-view-tab="timeline">Timeline</button>
          <button data-view-tab="record">Incident record</button>
          <button data-view-tab="real">${own ? "Team progress" : "CTF vs real world"}</button>
          <button data-view-tab="next">What's next</button>
        </div>
        <div data-pane="final:score">
          <ul class="score-list">${report.skills.map(bar).join("")}</ul>
          ${report.hints ? kv([["Hints used", `${report.hints}, ${report.hints * HINT_COST} points off the total`]]) : ""}
          ${report.role !== "SOC Analyst" ? "" : kv([["Evidence you missed", missedEvidence.length ? missedEvidence.join(", ") : "None. You collected all the critical evidence."]])}
        </div>
        <div data-pane="final:debrief">${debriefHTML(report.debrief)}</div>
        ${own ? "" : `<div data-pane="final:decisions">
          ${decisions.length ? `<ol class="line-list report-decisions">${decisions.map(item => {
            const [tone, word] = effect[item.tone] || ["", ""];
            return `<li><div class="line-text"><b>${escapeHtml(item.choice)}</b><span>${escapeHtml(item.outcome)}</span></div>${word ? `<span class="report-effect ${tone}">${word}</span>` : ""}</li>`;
          }).join("")}</ol>` : `<p>The SOC Analyst answers these questions on the WAF Alert page.</p>`}
          ${kv([["If nobody had acted", "18,420 records exposed and €92k in losses"]])}
        </div>`}
        <div data-pane="final:timeline">
          <div class="split">
            <div>
              <h3>Response times</h3>
              <ul class="line-list">
                ${moment("Detected", detectedAt)}
                ${moment("Acknowledged", clock.acknowledgedAt)}
                ${moment("Escalated", clock.escalatedAt)}
                ${moment("Contained", containedAt)}
                ${moment("Recovered", clock.recoveredAt)}
                ${moment("Closed", clock.closedAt)}
              </ul>
              ${kv([["Service downtime", duration(report.downtime)]])}
            </div>
            <div>
              <h3>What the attacker did</h3>
              ${attackerStory.length ? `<div class="entry-list">${attackerStory.map(([time, action]) => entryRow(time, escapeHtml(action))).join("")}</div>` : `<p>The attacker made no recorded progress during this run.</p>`}
            </div>
          </div>
        </div>
        <div data-pane="final:record">
          <div class="split">
            <div>
              <h3>What happened</h3>
              ${kv(own ? own.whatHappened : [
                ["Company", "Northstar Digital Services"],
                ["System", "customer-portal-prod"],
                ["Severity", "High"],
                ["First alert", "WAF alert for SQL injection on GET /customers?id="],
                ["Root cause", "User input was joined straight into a database query"],
                ["Records", records ? `${records.toLocaleString()} customer records accessed` : "Access not confirmed in this run"],
                ["Data at risk", "Names, email addresses and password hashes"],
                ["Sent outside", "Not established"]
              ])}
            </div>
            <div>
              <h3>Where it stands</h3>
              ${kv(own ? own.standing : [
                ["Containment", known(containedAt) ? `Contained at ${incidentTime(containedAt)}` : "Not recorded"],
                ["Fix", report.patchDeployed ? "PATCH-204 deployed: parameterized query" : report.patchTested ? "PATCH-204 tested, not deployed yet" : "PATCH-204 not tested yet"],
                ["Security tests", report.patchTested ? "4 of 4 passed; the exploit no longer works" : "Waiting for AppSec"],
                ["Legal assessment", report.legalDone ? "Completed" : "Pending"],
                ["Remaining risk", report.patchDeployed && report.legalDone ? "Very low" : report.patchTested ? "Low" : "Medium"]
              ])}
            </div>
          </div>
        </div>
        <div data-pane="final:real">
          ${own ? "" : `<div class="split">
            <div><h3>In the CTF</h3>${steps(["Find the SQL injection", "Exploit it", "Get the flag"])}</div>
            <div><h3>In a real company</h3>${steps(["Validate the alert", "Find the scope", "Preserve evidence", "Contain", "Recover", "Report"])}</div>
          </div>`}
          <h3>${own ? "Team progress, from report to closure" : "Team progress, from flag to closure"}</h3>
          <ul class="report-journey">${journey.map(([label, done, note]) => `<li class="${done ? "is-done" : ""}"><span class="journey-mark" aria-hidden="true"></span><div class="line-text"><b>${label}</b><span>${note}</span></div><span class="report-when ${done ? "" : "is-empty"}">${done ? "Done" : "Open"}</span></li>`).join("")}</ul>
        </div>
        <div data-pane="final:next">
          <div class="split">
            <div>
              <h3>Follow-up for each team</h3>
              ${kv(own ? own.followUp : [
                ["AppSec", "Add a SQL injection regression rule within 7 days and a secure coding check within 14"],
                ["SOC", "Update the SQL injection escalation runbook"],
                ["Commander", "Review the decision log and replay the exercise within 30 days"],
                ["Legal", "Archive the reasons for the notification decision"]
              ])}
            </div>
            <div>
              <h3>A stronger run next time</h3>
              ${steps(own ? own.nextRun : ["Assign the WAF alert and search for 198.51.100.24", "Save the HTTP, WAF and database evidence before changing anything", "Confirm which tables were read", "Request containment with the evidence attached", "Test the parameterized query patch", "Close with a timeline and a confirmed scope"])}
            </div>
          </div>
        </div>
      `;
      window.PageViews.init(els.report);
      els.report.querySelector("[data-open-real-case]")?.addEventListener("click", () => showPage("realcase"));
      $("reportHeading").focus({ preventScroll: true });
      els.report.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    }

    function restart() {
      const keepLoggedIn = state.loggedIn;
      const currentUser = state.user;
      const currentRole = state.role;
      state.phase = 0;
      state.selected = false;
      state.activeTab = "";
      state.activeEvent = 0;
      state.visualView = "attack";
      state.selectedNode = null;
      state.selectedKillStep = 0;
      state.checks = {};
      state.appliedRecs = {};
      state.loggedIn = keepLoggedIn;
      state.selectedLoginRole = null;
      state.user = keepLoggedIn ? currentUser : null;
      state.role = keepLoggedIn ? currentRole : "SOC Analyst";
      state.playerKnowledge = { initialFacts: [], unknowns: [] };
      state.runtimeHypotheses = [];
      state.runtimeIocs = [];
      state.runtimeAssets = [];
      state.runtimeServices = [];
      state.runtimeTasks = [];
      state.hypothesisOverrides = {};
      state.siemQuery = activeCase.firstQuery;
      state.siemResults = null;
      state.selectedSiemEventId = null;
      state.evidenceRecords = {};
      state.customHypotheses = [];
      state.notificationHistory = [];
      state.answeredMessages = {};
      state.selectedEvidence = {};
      state.collectedEvidence = {};
      state.selectedKillEvent = null;
      state.killAssignments = {};
      state.approvals = [];
      state.inboxStatuses = {};
      state.selectedEvidenceRow = null;
      state.objectiveStep = 0;
      state.objectiveSeen = {};
      state.reportReadiness = 0;
      state.attackerProgress = 0;
      state.stageIndex = 0;
      state.attackerHold = 0;
      state.paused = false;
      state.demoSpeed = 1;
      state.serviceHealth = 100;
      state.detectedTime = null;
      state.containmentTime = null;
      state.elapsedSeconds = 0;
      state.recordsExposed = null;
      state.incidentClock = {
        detectedAt: null,
        acknowledgedAt: null,
        escalatedAt: null,
        containedAt: null,
        recoveredAt: null,
        closedAt: null
      };
      state.handoffs = {
        commander: { version: 0, updatedAt: null, summary: "No SOC handoff yet." },
        appsec: { version: 0, updatedAt: null, summary: "No remediation handoff yet." },
        legal: { version: 0, updatedAt: null, summary: "No legal handoff yet." }
      };
      state.handoffViews = { commander: 0, appsec: 0, legal: 0 };
      state.injectsSeen = {};
      state.supportComplaints = 0;
      state.monitoringStableSince = null;
      state.recoveryAuthorized = false;
      state.terminalLines = ["SOC TERMINAL READY", "type 'help' to list commands"];
      state.liveTick = 0;
      state.patchTested = false;
      state.patchDeployed = false;
      state.legalAnswer = "";
      state.selectedInbox = "";
      state.wafAlertOpened = false;
      state.score = 0;
      state.risk = 44;
      state.evidence = 0;
      state.loss = 0;
      state.history = [];
      state.answersCarried = false;
      if (activeCase.questionnaire && questionnaire && state.role === "SOC Analyst") carryAnswers();
      state.actionTimeline = [
        { time: "09:12", actor: "System", action: `${state.scenarioTitle || "Scenario"} initialized` }
      ];
      state.evidenceNotes = {};
      state.commanderAccepted = false;
      state.commandDecision = null;
      state.commandComms = {};
      state.commanderSlaBreached = false;
      state.commandSeconds = 0;
      state.appsecHandoffAccepted = false;
      state.appsecBaselineRun = false;
      state.appsecExploitReproduced = false;
      state.appsecTraceInspected = false;
      state.appsecRootCauseConfirmed = false;
      state.appsecSelectedPatch = "";
      state.appsecPatchApplied = false;
      state.appsecDeploymentRequested = false;
      state.legalHandoffAccepted = false;
      state.legalDataClasses = {};
      state.legalExposureSaved = false;
      state.legalBreachStatus = "PENDING";
      state.legalRiskLevel = "PENDING";
      state.legalAuthorityNotification = "PENDING";
      state.legalSubjectNotification = "PENDING";
      state.legalRationale = "";
      state.legalDraft = "";
      if (els.legalRationale) els.legalRationale.value = "";
      setHTML(els.legalDecision, "");
      state.legalDecisionRecorded = false;
      state.legalClockStartedAt = null;
      state.legalComms = {};
      Object.assign(state, freshAssessment());
      ["exposureFeedback", "rootCauseFeedback", "patchFeedback", "lockoutFeedback", "victimFeedback", "systemFeedback", "evictFeedback", "backupFeedback", "restoreFeedback"].forEach(id => setHTML($(id), ""));
      initializeScenarioRuntime();
      if (els.pauseSimulationBtn) els.pauseSimulationBtn.textContent = "Pause simulation";
      if (els.demoSpeedSelect) els.demoSpeedSelect.value = "1";
      els.report.className = "panel report";
      els.report.innerHTML = "";
      els.generatedReport.innerHTML = "";
      setText(els.generateReportBtn, "Generate draft");
      siemOnlyNotable = null;
      openThread = null;
      window.PageViews.reset();
      renderPhase();
      renderLogin();
      renderRoles();
      renderComms();
      renderScenarioSelection();
      renderSiem();
      renderHypotheses();
      renderAssetsAndTasks();
      renderReportBuilder();
      showPage(keepLoggedIn ? "warroom" : "roles");
    }

    const canvas = $("attackMap");
    const ctx = canvas.getContext("2d");
    const killLabCanvas = $("killLabCanvas");
    const killLabCtx = killLabCanvas.getContext("2d");
    const radarCanvas = $("riskRadar");
    const radarCtx = radarCanvas.getContext("2d");
    // Positions are fractions of the map: "wide" runs left to right, "tall" runs top to bottom on narrow screens.
    const nodes = [
      { id: "attacker", label: "Attacker", wide: [.1, .27], tall: [.27, .12], color: "#ff6673", icon: "M12 3v4M12 17v4M3 12h4M17 12h4M12 6a6 6 0 100 12 6 6 0 000-12z" },
      { id: "waf", label: "WAF", wide: [.37, .27], tall: [.27, .37], color: "#ffd166", icon: "M12 3l7 3v5c0 4.6-2.9 8-7 10-4.1-2-7-5.4-7-10V6z" },
      { id: "app", label: "Web App", wide: [.63, .27], tall: [.27, .62], color: "#53a7ff", icon: "M4 5h16v14H4zM4 9.5h16M7 7.2v.1M9.5 7.2v.1" },
      { id: "db", label: "Database", wide: [.9, .27], tall: [.27, .87], color: "#a78bfa", icon: "M5 6c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3zM5 6v12c0 1.700 3.1 3 7 3s7-1.300 7-3V6M5 12c0 1.700 3.1 3 7 3s7-1.300 7-3" },
      { id: "soc", label: "SOC", wide: [.37, .74], tall: [.75, .37], color: "#54e0ff", icon: "M3 5h18v11H3zM9 20h6M12 16v4M6.500 11h3l1.500-3 2.500 5 1.500-2h2.500" },
      { id: "legal", label: "Legal", wide: [.63, .74], tall: [.75, .12], color: "#62df91", icon: "M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6" }
    ];

    // What a student has to do before an unknown system shows up on the map.
    const nodeHints = {
      waf: "Collect the WAF alert that matched the attack to place this system on the map.",
      db: "Collect the database event that belongs to the attack to place this system on the map.",
      soc: "Collect the sign-in event that belongs to the attack to place this team on the map.",
      legal: "Gather more evidence to bring this team into the picture."
    };

    const links = [
      ["attacker", "waf"], ["waf", "app"], ["app", "db"], ["waf", "soc"], ["db", "soc"], ["soc", "legal"]
    ];

    function discoveredNodeIds() {
      const ids = new Set(["attacker", "app"]);
      if (state.collectedEvidence["E-004"] || state.evidence >= 18) ids.add("waf");
      if (state.collectedEvidence["E-005"] || state.evidence >= 35) ids.add("db");
      if (state.collectedEvidence["E-006"] || state.attackerProgress >= 62) ids.add("soc");
      if (state.evidence >= 55 || state.role === "Legal/Compliance") ids.add("legal");
      return ids;
    }

    function drawKillChainOn(context, targetCanvas, time, trackPositions) {
      const rect = targetCanvas.getBoundingClientRect();
      const stages = ["Recon", "Exploit", "Enumerate", "Contain", "Recover"];
      const active = Math.min(stages.length - 1, state.phase + (state.risk > 60 ? 1 : 0));
      const startX = 38;
      const step = (rect.width - 76) / (stages.length - 1);
      const y = rect.height * .48;
      trackPositions.length = 0;
      stages.forEach((stage, index) => {
        const x = startX + step * index;
        trackPositions.push({ index, x, y, label: stage });
        if (index > 0) {
          context.beginPath();
          context.moveTo(startX + step * (index - 1), y);
          context.lineTo(x, y);
          context.strokeStyle = index <= active ? "rgba(84,224,255,.75)" : "rgba(148,163,184,.28)";
          context.lineWidth = 2;
          context.stroke();
        }
        const selected = state.selectedKillStep === index;
        context.beginPath();
        context.arc(x, y, selected ? 23 : index <= active ? 18 : 14, 0, Math.PI * 2);
        context.fillStyle = selected ? "rgba(98,223,145,.18)" : index <= active ? "rgba(84,224,255,.16)" : "rgba(5,9,16,.95)";
        context.strokeStyle = selected ? "#62df91" : index <= active ? "#54e0ff" : "rgba(148,163,184,.38)";
        context.lineWidth = 2;
        context.fill();
        context.stroke();
        if (index === active || selected) {
          context.beginPath();
          context.arc(x, y, 25 + Math.sin(time / 260) * 4, 0, Math.PI * 2);
          context.strokeStyle = selected ? "rgba(98,223,145,.24)" : "rgba(84,224,255,.18)";
          context.stroke();
        }
        context.fillStyle = "rgba(237,245,255,.92)";
        context.font = "12px system-ui, sans-serif";
        context.textAlign = "center";
        context.fillText(stage, x, y + 42);
      });
    }

    let lastKillLabPositions = [];

    function isCanvasVisible(targetCanvas) {
      if (!targetCanvas || document.visibilityState === "hidden") return false;
      const rect = targetCanvas.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    }

    function scheduleCanvasFrame(drawer, isVisible) {
      if (isVisible) {
        requestAnimationFrame(drawer);
        return;
      }
      window.setTimeout(() => requestAnimationFrame(drawer), 300);
    }

    function drawKillLab(time) {
      if (!isCanvasVisible(killLabCanvas)) {
        scheduleCanvasFrame(drawKillLab, false);
        return;
      }
      const rect = killLabCanvas.getBoundingClientRect();
      const scale = window.devicePixelRatio || 1;
      const width = Math.max(1, Math.floor(rect.width * scale));
      const height = Math.max(1, Math.floor(rect.height * scale));
      if (killLabCanvas.width !== width || killLabCanvas.height !== height) {
        killLabCanvas.width = width;
        killLabCanvas.height = height;
      }
      killLabCtx.setTransform(scale, 0, 0, scale, 0, 0);
      killLabCtx.clearRect(0, 0, rect.width, rect.height);
      drawKillChainOn(killLabCtx, killLabCanvas, time, lastKillLabPositions);
      scheduleCanvasFrame(drawKillLab, true);
    }

    function prepareCanvas(targetCanvas, context) {
      const rect = targetCanvas.getBoundingClientRect();
      const scale = window.devicePixelRatio || 1;
      const width = Math.max(1, Math.floor(rect.width * scale));
      const height = Math.max(1, Math.floor(rect.height * scale));
      if (targetCanvas.width !== width || targetCanvas.height !== height) {
        targetCanvas.width = width;
        targetCanvas.height = height;
      }
      context.setTransform(scale, 0, 0, scale, 0, 0);
      context.clearRect(0, 0, rect.width, rect.height);
      return rect;
    }

    function renderRealScene() {
      const phase = state.selectedKillStep;
      const scenes = [
        `<div class="split-scene">
          <div class="scene-window"><div class="window-bar"><span class="window-dots"><span></span><span></span><span></span></span><span>Burp / Proxy history</span></div><div class="scene-body">
            <div class="scene-line"><span class="ts">09:04</span><span>GET /customers?id=12 <span class="good">200</span></span></div>
            <div class="scene-line"><span class="ts">09:05</span><span>GET /admin/export <span class="warn">403</span></span></div>
            <div class="scene-line"><span class="ts">09:06</span><span>GET /customers?id=12' <span class="bad">500 SQL error</span></span></div>
            <div class="scene-line"><span class="ts">09:07</span><span>parameter id appears injectable</span></div>
          </div></div>
          <div class="scene-window"><div class="window-bar"><span class="live-badge">LIVE RECON</span><span>route discovery</span></div><div class="scene-body">
            <div class="request-card"><b>Observed pattern</b><span>same source probes id, export, profile, and admin paths</span></div>
            <div class="request-card"><b>Defender view</b><span>low-noise recon can look like normal browsing unless correlated</span></div>
          </div></div>
        </div>`,
        `<div class="scene-window"><div class="window-bar"><span class="window-dots"><span></span><span></span><span></span></span><span>Live exploit trace</span></div><div class="scene-body">
          <div class="scene-line"><span class="ts">REQ</span><span>GET /customers?id=12 UNION SELECT email,password_hash FROM users--</span></div>
          <div class="scene-line"><span class="ts">WAF</span><span class="bad">SQLi signature matched: UNION SELECT</span></div>
          <div class="scene-line"><span class="ts">APP</span><span class="warn">query built from user input</span></div>
          <div class="scene-line"><span class="ts">DB</span><span class="bad">247 customer records accessed; external exfiltration not established</span></div>
          <div class="scene-line"><span class="ts">CTF</span><span class="good">flag found</span></div>
          <div class="scene-line"><span class="ts">REAL</span><span class="warn">possible customer data exposure; legal review needed</span></div>
        </div></div>`,
        `<div class="scene-window"><div class="window-bar"><span class="live-badge">DB AUDIT STREAM</span><span>table enumeration</span></div><div class="scene-body fake-table">
          <div class="fake-row hot"><span>users</span><span>email,password_hash</span><span>48k</span></div>
          <div class="fake-row hot"><span>customers</span><span>phone,plan,address</span><span>31k</span></div>
          <div class="fake-row"><span>orders</span><span>order_id,total</span><span>12k</span></div>
          <div class="fake-row"><span>tokens</span><span>reset_token,expires</span><span>840</span></div>
          <div class="scene-line"><span class="ts">SIEM</span><span class="warn">same IP touched admin export before SQLi</span></div>
        </div></div>`,
        `<div class="split-scene">
          <div class="scene-window"><div class="window-bar"><span class="live-badge">CONTAINMENT CONSOLE</span><span>controls</span></div><div class="scene-body control-stack">
            <div class="control-item"><span>WAF SQLi rule /customers</span><span class="toggle-on">BLOCK</span></div>
            <div class="control-item"><span>web_portal_ro credential</span><span class="toggle-on">ROTATED</span></div>
            <div class="control-item"><span>Parameterized query patch</span><span class="toggle-on">DEPLOYING</span></div>
            <div class="control-item"><span>Error-rate monitor</span><span class="toggle-on">WATCHING</span></div>
          </div></div>
          <div class="scene-window"><div class="window-bar"><span class="window-dots"><span></span><span></span><span></span></span><span>traffic after block</span></div><div class="scene-body">
            <div class="scene-line"><span class="ts">09:47</span><span class="bad">payload blocked at edge</span></div>
            <div class="scene-line"><span class="ts">09:49</span><span class="good">normal portal traffic healthy</span></div>
            <div class="scene-line"><span class="ts">09:52</span><span class="good">no SQLi passed to app</span></div>
          </div></div>
        </div>`,
        `<div class="doc-stack">
          <div class="doc-card"><b>Clean state</b><span>No new SQLi reached the app after WAF block and patch deployment.</span></div>
          <div class="doc-card"><b>Scope report</b><span>Confirmed table scans; payment data not stored in affected DB.</span></div>
          <div class="doc-card"><b>Legal review</b><span>Facts, likely exposure, unknowns, and notification timeline prepared.</span></div>
          <div class="doc-card"><b>Runbook</b><span>Web exploit response playbook created for SOC, AppSec, Legal, Engineering.</span></div>
          <div class="doc-card"><b>Prevention</b><span>SAST rule, parameterized query standard, and credential rotation added.</span></div>
          <div class="doc-card"><b>Executive brief</b><span>Business impact, containment status, and lessons learned summarized.</span></div>
        </div>`
      ];
      if (els.phaseRealScene) els.phaseRealScene.innerHTML = scenes[phase] || scenes[0];
    }

    function renderKillchainDetail() {
      const detail = killChainDetails[state.selectedKillStep] || killChainDetails[0];
      els.killchainDetail.innerHTML = `<strong>${detail[0]}</strong><p>${detail[1]}</p>`;
    }

    function drawRiskRadar(time) {
      if (!isCanvasVisible(radarCanvas)) {
        scheduleCanvasFrame(drawRiskRadar, false);
        return;
      }
      const rect = radarCanvas.getBoundingClientRect();
      const scale = window.devicePixelRatio || 1;
      const width = Math.max(1, Math.floor(rect.width * scale));
      const height = Math.max(1, Math.floor(rect.height * scale));
      if (radarCanvas.width !== width || radarCanvas.height !== height) {
        radarCanvas.width = width;
        radarCanvas.height = height;
      }
      radarCtx.setTransform(scale, 0, 0, scale, 0, 0);
      radarCtx.clearRect(0, 0, rect.width, rect.height);
      const cx = rect.width / 2;
      const cy = rect.height / 2 + 8;
      const radius = Math.min(rect.width, rect.height) * .32;
      const values = state.role === "Legal/Compliance" ? [
        ["Exposure", state.legalExposureSaved ? 72 : 38],
        ["Evidence", state.legalDecisionRecorded ? 86 : state.legalExposureSaved ? 65 : 28],
        ["Notification", state.legalAuthorityNotification === "REQUIRED" ? 82 : 35],
        ["Customer Risk", state.legalRiskLevel === "HIGH" ? 78 : 42],
        ["Legal Risk", state.legalDecisionRecorded ? 34 : 68]
      ] : [
        ["Exploit", state.risk],
        ["Data", clamp(40 + state.risk * .4 - state.evidence * .2, 0, 100)],
        ["Evidence", state.evidence],
        ["Business", clamp(state.loss / 7000, 0, 100)],
        ["Recovery", clamp(80 - state.risk + state.score * .25, 0, 100)]
      ];
      for (let ring = 1; ring <= 4; ring += 1) {
        radarCtx.beginPath();
        values.forEach((_, index) => {
          const angle = -Math.PI / 2 + index * Math.PI * 2 / values.length;
          const x = cx + Math.cos(angle) * radius * ring / 4;
          const y = cy + Math.sin(angle) * radius * ring / 4;
          if (index === 0) radarCtx.moveTo(x, y);
          else radarCtx.lineTo(x, y);
        });
        radarCtx.closePath();
        radarCtx.strokeStyle = "rgba(148,163,184,.2)";
        radarCtx.stroke();
      }
      const pulse = 1 + Math.sin(time / 500) * .025;
      radarCtx.beginPath();
      values.forEach((item, index) => {
        const angle = -Math.PI / 2 + index * Math.PI * 2 / values.length;
        const r = radius * item[1] / 100 * pulse;
        const x = cx + Math.cos(angle) * r;
        const y = cy + Math.sin(angle) * r;
        if (index === 0) radarCtx.moveTo(x, y);
        else radarCtx.lineTo(x, y);
      });
      radarCtx.closePath();
      radarCtx.fillStyle = "rgba(84,224,255,.18)";
      radarCtx.strokeStyle = "rgba(84,224,255,.85)";
      radarCtx.lineWidth = 2;
      radarCtx.fill();
      radarCtx.stroke();
      values.forEach((item, index) => {
        const angle = -Math.PI / 2 + index * Math.PI * 2 / values.length;
        const x = cx + Math.cos(angle) * (radius + 26);
        const y = cy + Math.sin(angle) * (radius + 26);
        radarCtx.fillStyle = "rgba(237,245,255,.92)";
        radarCtx.font = "12px system-ui, sans-serif";
        radarCtx.textAlign = "center";
        radarCtx.fillText(item[0], x, y);
        const px = cx + Math.cos(angle) * radius * item[1] / 100;
        const py = cy + Math.sin(angle) * radius * item[1] / 100;
        radarCtx.beginPath();
        radarCtx.arc(px, py, 3.5, 0, Math.PI * 2);
        radarCtx.fillStyle = item[0] === "Evidence" ? "rgba(98,223,145,.95)" : "rgba(255,209,102,.95)";
        radarCtx.fill();
      });
      scheduleCanvasFrame(drawRiskRadar, true);
    }

    // ----- Attack map -----
    // The nodes are real buttons laid over a canvas that only draws the connections, so they
    // scale with the screen, can be reached by keyboard and never lose their labels.
    const mapPanel = $("mapPanel");
    const mapStage = $("mapStage");
    const mapNodes = $("mapNodes");
    const killStageNames = ["Recon", "Exploit", "Enumerate", "Contain", "Recover"];
    const stillMap = window.matchMedia("(prefers-reduced-motion: reduce)");
    let mapDrawn = "";
    let mapPoints = {};

    // Gives the map all the height left under the page's top bars, so it is visible without scrolling.
    function fitMap() {
      if (!mapStage.offsetParent) return;
      const narrow = mapStage.clientWidth < 600;
      const top = mapPanel.getBoundingClientRect().top + window.scrollY;
      const around = mapPanel.offsetHeight - mapStage.offsetHeight;
      const least = Math.min(narrow ? 420 : 230, window.innerHeight - 90);
      const height = `${Math.round(Math.max(least, window.innerHeight - top - around - 24))}px`;
      if (mapStage.style.height !== height) mapStage.style.height = height;
    }

    function activeKillStage() {
      return Math.min(killStageNames.length - 1, state.phase + (state.risk > 60 ? 1 : 0));
    }

    function layoutMap(width, height) {
      const tall = width < 600;
      const size = Math.round(clamp(Math.min(width / (tall ? 5.5 : 11), height / (tall ? 7.5 : 4.5)), 44, 112));
      const discovered = discoveredNodeIds();
      const view = state.visualView;
      const key = [view, width, height, [...discovered], state.selectedNode, state.selectedKillStep, activeKillStage(), view === "data" ? state.risk : ""].join("|");
      if (key === mapDrawn) return;
      mapDrawn = key;
      mapStage.style.setProperty("--node", `${size}px`);
      mapPoints = {};
      const place = (id, x, y) => { mapPoints[id] = { x: x * width, y: y * height, r: size / 2 }; return `left:${x * 100}%;top:${y * 100}%`; };
      let html;
      if (view === "data") {
        const rows = [["Emails", 78], ["Phones", 64], ["Password hashes", 52], ["Payment data", 8], ["Sessions", Math.max(12, state.risk - 25)]];
        html = `<dl class="map-data">${rows.map(([label, value]) => `<div><dt>${label}</dt><dd>${value}%</dd><span class="map-bar is-${value > 65 ? "bad" : value > 35 ? "warn" : "good"}" aria-hidden="true"><i style="width:${value}%"></i></span></div>`).join("")}</dl>`;
      } else if (view === "killchain") {
        const now = activeKillStage();
        html = killStageNames.map((label, index) => {
          const along = .1 + index * .2;
          return `<button class="map-node ${index <= now ? "is-reached" : "is-ahead"}" type="button" data-kill="${index}" aria-pressed="${state.selectedKillStep === index}" style="${tall ? place(index, .27, along) : place(index, along, .46)};--node-color:#54e0ff"><span class="map-dot">${index + 1}</span><span class="map-name">${label}${index === now ? "<small>Now</small>" : ""}</span></button>`;
        }).join("");
      } else {
        html = nodes.map(node => {
          const known = discovered.has(node.id);
          return `<button class="map-node ${known ? "" : "is-unknown"}" type="button" data-node="${node.id}" aria-pressed="${state.selectedNode === node.id}" style="${place(node.id, ...(tall ? node.tall : node.wide))};--node-color:${node.color}"><span class="map-dot">${known ? `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${node.icon}"/></svg>` : "?"}</span><span class="map-name">${known ? node.label : "Not found yet"}</span></button>`;
        }).join("");
      }
      const focused = mapNodes.contains(document.activeElement) ? document.activeElement.dataset : null;
      mapStage.classList.toggle("is-tall", tall);
      mapNodes.innerHTML = html;
      if (focused) mapNodes.querySelector(focused.node ? `[data-node="${focused.node}"]` : `[data-kill="${focused.kill}"]`)?.focus({ preventScroll: true });
    }

    function drawMap(time) {
      if (!isCanvasVisible(canvas)) {
        scheduleCanvasFrame(drawMap, false);
        return;
      }
      fitMap();
      const rect = canvas.getBoundingClientRect();
      const scale = window.devicePixelRatio || 1;
      const width = Math.max(1, Math.floor(rect.width * scale));
      const height = Math.max(1, Math.floor(rect.height * scale));
      if (canvas.width !== width || canvas.height !== height) {
        canvas.width = width;
        canvas.height = height;
      }
      ctx.setTransform(scale, 0, 0, scale, 0, 0);
      ctx.clearRect(0, 0, rect.width, rect.height);
      layoutMap(rect.width, rect.height);

      if (state.visualView === "killchain") {
        const now = activeKillStage();
        for (let index = 1; index < killStageNames.length; index += 1) drawMapLink(mapPoints[index - 1], mapPoints[index], index <= now ? "rgba(84,224,255,.75)" : "rgba(148,163,184,.3)");
      } else if (state.visualView === "attack") {
        const discovered = discoveredNodeIds();
        const shown = link => discovered.has(link[0]) && discovered.has(link[1]);
        // Until the WAF is found, the attacker is drawn as reaching the app directly.
        const route = discovered.has("waf") ? links : [["attacker", "app"], ...links];
        route.filter(shown).forEach(link => drawMapLink(mapPoints[link[0]], mapPoints[link[1]], link[0] === "attacker" ? "rgba(255,102,115,.6)" : "rgba(148,163,184,.45)"));
        const speed = state.risk > 60 ? 1300 : 2000;
        (state.phase < 2 ? route.slice(0, 3) : state.phase === 2 ? route.slice(0, 5) : route).filter(shown).forEach((link, index) => {
          const a = mapPoints[link[0]];
          const b = mapPoints[link[1]];
          const t = stillMap.matches ? .5 : ((time + index * 240) % speed) / speed;
          ctx.beginPath();
          ctx.arc(a.x + (b.x - a.x) * t, a.y + (b.y - a.y) * t, 5, 0, Math.PI * 2);
          ctx.fillStyle = link[0] === "attacker" ? "#ff6673" : "#54e0ff";
          ctx.fill();
        });
      }
      scheduleCanvasFrame(drawMap, true);
    }

    function drawMapLink(a, b, color) {
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    function renderViewButtons() {
      els.viewButtons.querySelectorAll("button").forEach(button => {
        button.setAttribute("aria-pressed", String(button.dataset.view === state.visualView));
      });
      mapPanel.dataset.view = state.visualView;
      const labels = {
        attack: current().map,
        killchain: "See where the incident is in the attacker lifecycle.",
        data: "Estimate which data classes are exposed or protected."
      };
      els.mapCaption.textContent = labels[state.visualView];
    }

    function renderNodeInspector() {
      const id = state.selectedNode;
      if (!id || !nodeInfo[id]) {
        els.nodeInspector.innerHTML = "<strong>Select a system</strong><p>See what it does in this incident.</p>";
        return;
      }
      const known = discoveredNodeIds().has(id);
      els.nodeInspector.innerHTML = known
        ? `<strong>${nodeInfo[id][0]}</strong><p>${nodeInfo[id][1]}</p>`
        : `<strong>Not found yet</strong><p>${nodeHints[id] || "Collect more evidence to reveal it."}</p>`;
    }

    els.viewButtons.querySelectorAll("button").forEach(button => {
      button.addEventListener("click", () => {
        state.visualView = button.dataset.view;
        renderViewButtons();
        renderNodeInspector();
        renderKillchainDetail();
      });
    });

    mapNodes.addEventListener("click", event => {
      const button = event.target.closest("button");
      if (!button) return;
      if (button.dataset.node) {
        state.selectedNode = button.dataset.node;
        renderNodeInspector();
        return;
      }
      state.selectedKillStep = Number(button.dataset.kill);
      renderKillchainDetail();
      renderKillLab();
    });

    killLabCanvas.addEventListener("click", event => {
      const rect = killLabCanvas.getBoundingClientRect();
      const x = event.clientX - rect.left;
      const y = event.clientY - rect.top;
      const hit = lastKillLabPositions.find(item => Math.hypot(item.x - x, item.y - y) < 34);
      if (hit) {
        state.selectedKillStep = hit.index;
        renderKillchainDetail();
        renderKillLab();
      }
    });

    document.querySelectorAll(".nav-btn[data-page]").forEach(button => {
      button.addEventListener("click", () => showPage(button.dataset.page));
    });
    document.querySelectorAll("[data-page-shortcut]").forEach(button => {
      button.addEventListener("click", () => showPage(button.dataset.pageShortcut));
    });

    if (els.eventDrawer) {
      els.eventDrawer.addEventListener("click", event => {
        if (event.target === els.eventDrawer) closeDrawer();
      });
      document.addEventListener("keydown", event => {
        if (event.key === "Escape" && els.eventDrawer.classList.contains("open")) closeDrawer();
      });
    }

    els.next.addEventListener("click", next);
    els.finish.addEventListener("click", openFinalReport);
    els.restart.addEventListener("click", restart);
    els.generateReportBtn.addEventListener("click", () => {
      generateRoleReport();
      els.reportPreview.hidden = true;
      setText(els.generateReportBtn, "Update draft");
      window.PageViews.show("report", "draft");
    });
    els.closeIncidentBtn.addEventListener("click", () => {
      if (activeCase.questionnaire && state.role === "SOC Analyst" && !questionnaire) {
        showPage("wafalert");
        toast("Answer the questions first", `The final report opens after the ${phases.length} questions on this page.`, "warn");
        return;
      }
      const requiredReadiness = state.role === "Legal/Compliance" ? 85 : 80;
      const blocking = closureBlockers();
      if (blocking.length) {
        toast("Final closure locked", `Complete first: ${blocking.join(", ")}.`, "bad");
        return;
      }
      if (state.reportReadiness < requiredReadiness) {
        toast("Close blocked", `Report readiness must reach ${requiredReadiness}% before closure.`, "bad");
        return;
      }
      if (state.incidentClock.closedAt === null) state.incidentClock.closedAt = state.elapsedSeconds;
      showReport();
      saveExerciseState(false, true);
    });
    els.ctfToggle.addEventListener("click", () => {
      els.flagTerminal.classList.toggle("ctf-hidden");
      els.ctfToggle.textContent = els.flagTerminal.classList.contains("ctf-hidden") ? "View original CTF evidence" : "Hide original CTF evidence";
    });
    els.promptRow.querySelectorAll("button").forEach(button => {
      button.addEventListener("click", () => renderAI(button.dataset.prompt));
    });
    if (els.acceptAppsecHandoffBtn) els.acceptAppsecHandoffBtn.addEventListener("click", () => {
      if (!appsecReady()) {
        toast("AppSec handoff locked", "Commander must assign remediation before AppSec can accept.", "bad");
        return;
      }
      markHandoffViewed("appsec");
      state.appsecHandoffAccepted = true;
      state.score += 5;
      logAction("AppSec accepted SOC handoff for /customers SQLi", state.user ? state.user.name : "AppSec Engineer");
      toast("Handoff accepted", "AppSec owns reproduction, root cause, patch, and validation.");
      closeDrawer();
      renderAppSec();
      renderPhases();
      renderObjective();
    });
    if (els.runBaselineBtn) els.runBaselineBtn.addEventListener("click", () => {
      state.appsecBaselineRun = true;
      logAction("AppSec ran baseline request for /customers?id=12");
      toast("Baseline captured", "Normal response size and behavior recorded.");
      renderAppSec();
    });
    if (els.runExploitBtn) els.runExploitBtn.addEventListener("click", () => {
      state.baselineFirst = state.appsecBaselineRun;
      state.appsecBaselineRun = true;
      state.appsecExploitReproduced = true;
      state.evidence = clamp(state.evidence + 12, 0, 100);
      state.score += 8;
      state.attackerHold = Math.max(state.attackerHold, 25);
      logAction("AppSec safely reproduced SQL injection in lab");
      toast("Exploit reproduced", "Response delta and DB anomaly confirm exploitability.");
      renderAppSec();
      renderMetrics();
      renderPhases();
      renderReportBuilder();
    });
    els.inspectCodeBtn.addEventListener("click", () => {
      state.appsecTraceInspected = true;
      openDrawer("Code Trace", `<div class="code-window">req.query.id
  ↓
id
  ↓
query
  ↓
db.query(query)

The value from the request ends up inside the SQL that runs.</div><p>Read the code again and pick the line that lets this happen.</p>`);
      state.score += 4;
      logAction("AppSec inspected vulnerable query construction");
      renderAppSec();
      renderPhases();
    });
    if (els.confirmRootCauseBtn) els.confirmRootCauseBtn.addEventListener("click", () => {
      if (!state.appsecTraceInspected) {
        toast("Trace required", "Inspect data flow before confirming root cause.", "bad");
        return;
      }
      if (state.rootCauseLine !== lesson.rootCause.right) {
        const [, label, , why] = lesson.rootCause.options.find(item => item[0] === state.rootCauseLine) || [];
        if (!label) return toast("Choose a line first", "Pick the line that causes the flaw.", "warn");
        noteMistake("root", `You named ${label.toLowerCase()} as the root cause`, why);
        state.rootCauseLine = "";
        renderAppSec();
        renderObjective();
        setHTML($("rootCauseFeedback"), problemList(`${label} is not the cause.`, [why]));
        return;
      }
      state.appsecRootCauseConfirmed = true;
      state.score += 8;
      state.evidence = clamp(state.evidence + 8, 0, 100);
      logAction("AppSec confirmed root cause: dynamic SQL construction");
      toast("Root cause confirmed", "Dynamic SQL construction is the remediation target.");
      renderAppSec();
      renderMetrics();
      renderPhases();
      renderReportBuilder();
    });
    if (els.applyPatchBtn) els.applyPatchBtn.addEventListener("click", () => {
      if (!state.appsecRootCauseConfirmed) {
        toast("Patch blocked", "Confirm the root cause before applying a fix.", "bad");
        return;
      }
      if (state.appsecSelectedPatch !== lesson.patches.right) {
        const [, label, , why] = lesson.patches.options.find(item => item[0] === state.appsecSelectedPatch) || [];
        if (!label) return toast("Choose a fix first", "Pick the change that removes the cause.", "warn");
        state.risk = clamp(state.risk + 4, 0, 100);
        noteMistake("patch", `You chose "${label}" as the fix`, why);
        logAction(`Code review sent back the proposed fix: ${label}`);
        state.appsecSelectedPatch = "";
        renderAppSec();
        renderMetrics();
        renderObjective();
        setHTML($("patchFeedback"), problemList(`Code review sent "${label}" back.`, [why]));
        return;
      }
      state.appsecPatchApplied = true;
      state.score += 10;
      state.risk = clamp(state.risk - 8, 0, 100);
      logAction("AppSec created PATCH-204 with parameterized query");
      toast("Patch created", "Parameterized query removes the SQL injection root cause.");
      renderAppSec();
      renderMetrics();
      renderPhases();
      renderReportBuilder();
    });
    els.testPatchBtn.addEventListener("click", () => {
      if (!state.appsecPatchApplied) {
        toast("Tests blocked", "Apply a patch first.", "bad");
        return;
      }
      state.patchTested = true;
      state.evidence = clamp(state.evidence + 5, 0, 100);
      state.score += 8;
      logAction("AppSec ran security regression tests: 4/4 passed");
      toast("Regression passed", "All four tests passed. The injected request no longer returns data.");
      renderAppSec();
      renderMetrics();
      renderPhases();
      renderReportBuilder();
    });
    els.deployPatchBtn.addEventListener("click", () => {
      if (!state.patchTested) {
        openDrawer("Deployment blocked", `<p class="small">Patch must pass security regression testing before AppSec can request production deployment.</p>`);
        return;
      }
      state.appsecDeploymentRequested = true;
      updateHandoff("commander", "AppSec requests deployment approval: PATCH-204, 4/4 tests passed, rollback ready.");
      if (!state.approvals.some(item => item.type === "PATCH-204 Production Deployment" && item.status !== "rejected")) {
        state.approvals.push({ id: `APR-${String(42 + state.approvals.length).padStart(4, "0")}`, type: "PATCH-204 Production Deployment", status: "pending", elapsed: 0, needsInfo: false, requester: state.user ? state.user.name : "AppSec Engineer", owner: "Incident Commander", evidenceAttached: true, evidenceAtRequest: state.evidence, reason: "Parameterized query patch passed AppSec regression tests for /customers.", impact: "Low disruption deployment; monitor customer lookup and error rate for 15 minutes." });
      }
      logAction("AppSec requested production deployment approval for PATCH-204");
      toast("Deployment requested", "Incident Commander approval queue received PATCH-204.");
      renderAppSec();
      renderMetrics();
      renderApprovals();
      renderPhases();
      renderReportBuilder();
    });
    document.querySelectorAll("[data-legal-answer]").forEach(button => button.addEventListener("click", () => {
      const answer = button.dataset.legalAnswer;
      state.legalAnswer = answer;
      if (answer === "correct") {
        els.legalDecision.textContent = "Correct: insufficient evidence to declare a reportable breach; investigation ongoing.";
        state.score += 10;
      } else {
        els.legalDecision.textContent = "Risky communication: statement is not supported by current evidence.";
        state.risk = clamp(state.risk + 6, 0, 100);
      }
      renderMetrics();
      renderLegal();
    }));
    if (els.acceptLegalHandoffBtn) els.acceptLegalHandoffBtn.addEventListener("click", () => {
      if (state.legalHandoffAccepted) return;
      if (!legalReady()) {
        toast("Legal handoff locked", "Legal needs confirmed SOC facts and command context first.", "bad");
        return;
      }
      markHandoffViewed("legal");
      state.legalHandoffAccepted = true;
      state.score += 5;
      logAction("Legal accepted incident handoff", "Legal/Compliance");
      toast("Legal handoff accepted", "Compliance workflow opened for data exposure and notification assessment.");
      closeDrawer();
      renderLegal();
      renderObjective();
      renderPhases();
    });
    if (els.saveExposureBtn) els.saveExposureBtn.addEventListener("click", () => {
      const problems = dataClassProblems();
      if (problems.length) {
        noteMistake("data", "Your exposure assessment did not match the evidence", problems.join(" "));
        setHTML($("exposureFeedback"), problemList("Not saved. Change the data types, then save again.", problems));
        return;
      }
      setHTML($("exposureFeedback"), "");
      state.legalExposureSaved = true;
      state.legalRiskLevel = activeCase.riskLevel;
      if (state.recordsExposed === null) state.recordsExposed = activeCase.records;
      state.score += 8;
      state.evidence = clamp(state.evidence + 6, 0, 100);
      logAction("Legal saved exposure assessment", "Legal/Compliance");
      toast("Exposure assessment saved", "Evidence sufficiency improved and notification analysis can proceed.");
      renderLegal();
      renderMetrics();
      renderObjective();
      renderPhases();
      renderReportBuilder();
    });
    if (els.legalRationale) els.legalRationale.addEventListener("input", () => {
      state.legalDraft = els.legalRationale.value;
      renderObjective();
    });
    if (els.recordLegalDecisionBtn) els.recordLegalDecisionBtn.addEventListener("click", () => {
      if (!state.legalExposureSaved) {
        toast("Decision blocked", "Save exposure assessment before recording notification decision.", "bad");
        return;
      }
      const rationale = (els.legalRationale?.value || "").trim();
      const problems = decisionProblems(rationale);
      if (problems.length) {
        noteMistake("decision", "Your notification decision was sent back", problems.join(" "));
        setHTML(els.legalDecision, problemList("Not recorded yet.", problems));
        return;
      }
      state.legalBreachStatus = "CONFIRMED";
      state.legalRiskLevel = activeCase.riskLevel;
      state.legalAuthorityNotification = "REQUIRED";
      state.legalSubjectNotification = lesson.subjectNotification;
      state.legalRationale = rationale;
      state.legalDecisionRecorded = true;
      // Recording the decision also answers SOC's open request for a legal review.
      state.approvals.filter(item => item.owner === "Legal/Compliance" && item.status !== "approved").forEach(item => {
        item.status = "approved";
        item.needsInfo = false;
        item.note = rationale;
      });
      if (state.legalClockStartedAt === null) state.legalClockStartedAt = state.elapsedSeconds;
      state.score += 12;
      logAction("Legal recorded notification decision and rationale", "Legal/Compliance");
      toast("Legal decision recorded", "Regulatory clock and compliance package updated.");
      setHTML(els.legalDecision, `<p>${lesson.decisionText}</p>`);
      renderLegal();
      renderMetrics();
      renderObjective();
      renderPhases();
      renderReportBuilder();
    });
    // Account Response, used by the phishing scenario.
    $("preserveBtn").addEventListener("click", () => phishingCase.preserve());
    $("confirmVictimsBtn").addEventListener("click", () => phishingCase.confirmVictims());
    $("purgeMailBtn").addEventListener("click", () => phishingCase.purgeMail());
    $("requestRestoreBtn").addEventListener("click", () => phishingCase.requestRestore());
    // System Recovery, used by the ransomware scenario.
    $("confirmSystemsBtn").addEventListener("click", () => ransomwareCase.disconnect());
    $("memoryBtn").addEventListener("click", () => ransomwareCase.preserve());
    $("requestReconnectBtn").addEventListener("click", () => ransomwareCase.requestReconnect());
    els.requestIsolationBtn.addEventListener("click", () => {
      if (requestPortalIsolation()) return;
      showPage("evidence");
      renderEvidenceGame();
    });
    els.requestLegalBtn.addEventListener("click", () => {
      state.approvals.push({ id: `APR-${String(42 + state.approvals.length).padStart(4, "0")}`, type: "Legal Notification Review", status: "pending", elapsed: 0, requester: state.user ? state.user.name : state.role, owner: "Legal/Compliance", evidenceAtRequest: state.evidence, reason: "Determine whether available evidence triggers notification workflow." });
      logAction("Requested legal notification review");
      renderApprovals();
    });
    els.pauseSimulationBtn.addEventListener("click", () => {
      state.paused = !state.paused;
      els.pauseSimulationBtn.textContent = state.paused ? "Resume simulation" : "Pause simulation";
      logAction(state.paused ? "Simulation paused for demo" : "Simulation resumed");
      if (state.scenarioStarted) saveExerciseState(false, true);
      toast(state.paused ? "Simulation paused" : "Simulation resumed", state.paused ? "Incident clock and attacker movement are stopped." : `Demo speed ${state.demoSpeed}x active.`);
    });
    if (els.saveExerciseBtn) els.saveExerciseBtn.addEventListener("click", () => saveExerciseState(true));
    if (els.resumeExerciseBtn) els.resumeExerciseBtn.addEventListener("click", resumeExerciseState);
    els.demoSpeedSelect.addEventListener("change", () => {
      state.demoSpeed = Number(els.demoSpeedSelect.value);
      logAction(`Demo speed changed to ${state.demoSpeed}x`);
      toast("Demo speed updated", `Incident pacing is now ${state.demoSpeed}x.`);
    });
    if (els.scenarioDifficulty) els.scenarioDifficulty.addEventListener("change", () => {
      state.difficulty = els.scenarioDifficulty.value;
      state.siemResults = null;
      if (!state.scenarioStarted) initializeScenarioRuntime();
      renderScenarioSelection();
    });
    if (els.siemQueryForm) els.siemQueryForm.addEventListener("submit", event => {
      event.preventDefault();
      runSiemQuery(els.siemQueryInput.value);
    });
    $("ruleQuery").addEventListener("input", event => {
      state.rule.draft = event.target.value;
      $("deployRuleBtn").disabled = !state.rule.last || state.rule.last.query !== state.rule.draft.trim();
    });
    $("testRuleBtn").addEventListener("click", testRuleDraft);
    $("deployRuleBtn").addEventListener("click", deployRuleDraft);
    if (els.hypothesisForm) els.hypothesisForm.addEventListener("submit", event => {
      event.preventDefault();
      addCustomHypothesis();
    });
    // Terminal suggestions put a command in the prompt; the student presses Run.
    document.querySelectorAll("[data-terminal-command]").forEach(button => {
      button.addEventListener("click", () => {
        if (!els.socCommandInput) return;
        els.socCommandInput.value = button.dataset.terminalCommand;
        els.socCommandInput.focus();
      });
    });

    if (els.socCommandRun && els.socCommandInput) {
      els.socCommandRun.addEventListener("click", () => {
        runSocCommand(els.socCommandInput.value);
        els.socCommandInput.value = "";
      });
      els.socCommandInput.addEventListener("keydown", event => {
        if (event.key === "Enter") {
          event.preventDefault();
          runSocCommand(els.socCommandInput.value);
          els.socCommandInput.value = "";
        }
      });
    }
    els.contextMenu.querySelectorAll("button").forEach(button => button.addEventListener("click", () => {
      const action = button.dataset.contextAction;
      if (action === "evidence") addToCase(state.contextEvidenceId);
      if (action === "ip") {
        const row = logRows().find(item => item.id === state.contextEvidenceId);
        showPage("siem");
        pivotSiem("src_ip", row && row.ip !== "n/a" ? row.ip : activeCase.attackerIp);
      }
      if (action === "timeline") {
        showPage("evidence");
        window.PageViews.show("evidence", "timeline");
      }
      if (action === "escalate") state.approvals.push({ type: "evidence escalation", status: "pending" });
      els.contextMenu.style.display = "none";
      renderApprovals();
    }));
    document.addEventListener("click", event => {
      if (!els.contextMenu.contains(event.target)) els.contextMenu.style.display = "none";
    });

    const interactiveCardSelector = [
      ".landing-card",
      ".card",
      ".command-card",
      ".workspace-card",
      ".role-card",
      ".feed-item",
      ".tradeoff-card",
      ".brief-card",
      ".detail-box",
      ".request-card",
      ".message-card",
      ".doc-card",
      ".demo-account",
      ".confidence-panel",
      ".ai-answer",
      ".radar-wrap",
      ".report-preview",
      ".tool-step",
      ".ready-row",
      ".log-row",
      ".scenario-card",
      ".asset-state-card",
      ".hypothesis-card",
      ".service-row",
      ".task-row",
      ".query-chip",
      ".status-light",
      ".heat-row",
      ".inbox-alert",
      ".rec-card",
      ".choice",
      ".outcome",
      ".evidence-pick"
    ].join(", ");

    function bindInteractiveCards(root = document) {
      const cards = [];
      if (root.nodeType === Node.ELEMENT_NODE && root.matches(interactiveCardSelector)) {
        cards.push(root);
      }
      if (root.querySelectorAll) {
        cards.push(...root.querySelectorAll(interactiveCardSelector));
      }
      cards.forEach(card => {
        if (card.dataset.interactiveCardBound === "true") return;
        card.dataset.interactiveCardBound = "true";
        card.classList.add("interactive-card");
        card.style.setProperty("--mouse-x", "50%");
        card.style.setProperty("--mouse-y", "50%");
      });
    }

    let activeInteractiveCard = null;
    let pendingInteractiveMove = null;
    let interactiveMoveFrame = 0;

    function resetActiveInteractiveCard() {
      if (!activeInteractiveCard) return;
      activeInteractiveCard.style.setProperty("--mouse-x", "50%");
      activeInteractiveCard.style.setProperty("--mouse-y", "50%");
      activeInteractiveCard = null;
    }

    function applyInteractiveMove() {
      interactiveMoveFrame = 0;
      if (!pendingInteractiveMove) return;
      const { clientX, clientY, target } = pendingInteractiveMove;
      pendingInteractiveMove = null;
      const card = target instanceof Element ? target.closest(".interactive-card") : null;
      if (!card) {
        resetActiveInteractiveCard();
        return;
      }
      activeInteractiveCard = card;
      const rect = card.getBoundingClientRect();
      card.style.setProperty("--mouse-x", `${clientX - rect.left}px`);
      card.style.setProperty("--mouse-y", `${clientY - rect.top}px`);
    }

    function queueInteractiveMove(event) {
      pendingInteractiveMove = {
        clientX: event.clientX,
        clientY: event.clientY,
        target: event.target
      };
      if (!interactiveMoveFrame) {
        interactiveMoveFrame = requestAnimationFrame(applyInteractiveMove);
      }
    }

    let interactiveCardsInitialized = false;

    function initInteractiveCards() {
      if (interactiveCardsInitialized) return;
      interactiveCardsInitialized = true;
      bindInteractiveCards();
      if (!window.matchMedia("(pointer: coarse)").matches) {
        document.addEventListener("mousemove", queueInteractiveMove, { passive: true });
        document.addEventListener("mouseleave", resetActiveInteractiveCard, { passive: true });
        document.addEventListener("mouseout", event => {
          if (!event.relatedTarget) resetActiveInteractiveCard();
        }, { passive: true });
      }
      const observer = new MutationObserver(mutations => {
        mutations.forEach(mutation => {
          mutation.addedNodes.forEach(node => bindInteractiveCards(node));
        });
      });
      observer.observe(document.body, { childList: true, subtree: true });
    }

    function initLandingMotion() {
      const cards = document.querySelectorAll(".spotlight-card");
      if (!cards.length) return;
      cards.forEach((card, index) => {
        card.classList.add("reveal-ready");
        card.style.setProperty("--reveal-delay", `${index * 110}ms`);
      });
      if (!("IntersectionObserver" in window)) {
        cards.forEach(card => card.classList.add("is-visible"));
        return;
      }
      const observer = new IntersectionObserver(entries => {
        entries.forEach(entry => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        });
      }, { threshold: 0.28 });
      cards.forEach(card => observer.observe(card));
    }

    initializeScenarioRuntime();
    if (simulationTools.loadCatalog) {
      simulationTools.loadCatalog().then(catalog => {
        scenarioCatalog = catalog;
        renderScenarioSelection();
      });
    }
    // The workspace is restored only after Firebase confirms who is signed in (see "simauth:change").
    let initialRoutePage = pageFromLocation();
    renderPhase();
    renderLogin();
    renderObjective();
    renderViewButtons();
    renderNodeInspector();
    renderKillchainDetail();
    renderKillLab();
    renderEvidenceTimeline();
    renderRoles();
    renderComms();
    renderReportBuilder();
    renderSocInbox();
    renderKillGame();
    renderScenarioSelection();
    renderSiem();
    renderHypotheses();
    renderAssetsAndTasks();
    renderAppSec();
    renderLegal();
    renderApprovals();
    renderRecentActions();
    function restoreRoleFromProfile(profile, progress) {
      // The role of a running saved exercise wins; otherwise the last role picked.
      const role = progress?.state?.scenarioStarted && progress.state.role ? progress.state.role : profile && profile.lastRole;
      const account = role ? Object.values(demoAccounts).find(item => item.role === role) : null;
      if (!account) return;
      state.user = account;
      state.role = account.role;
      state.loggedIn = true;
      state.selectedLoginRole = null;
      saveSession(account);
    }

    async function restoreExerciseForRole() {
      let payload = null;
      let source = "this browser";
      try { payload = JSON.parse(window.localStorage.getItem(exerciseKey()) || "null"); } catch (error) { payload = null; }
      if (!payload?.state && window.SimAuth && window.SimAuth.user) {
        try {
          payload = await window.SimAuth.loadProgress();
          source = "your account";
        } catch (error) {
          payload = null;
        }
      }
      if (!payload?.state || !payload.state.scenarioStarted || payload.state.role !== state.role) return false;
      const restored = applySavedExercise(payload, source, true);
      if (restored) toast("Welcome back", `${state.scenarioTitle} picked up where you left off.`);
      return Boolean(restored);
    }

    let authRun = 0;
    function finishRestoring() {
      document.documentElement.classList.remove("restoring");
    }
    window.setTimeout(finishRestoring, 8000);

    window.addEventListener("simauth:change", async () => {
      const authApi = window.SimAuth;
      const run = ++authRun;
      if (!authApi.user) {
        // Signing out keeps the remembered role for this account; it is tied to the account ID.
        state.loggedIn = false;
        state.user = null;
        state.selectedLoginRole = null;
        state.scenarioStarted = false;
        questionnaire = null;
        authMode = "signin";
        renderLogin();
        showPage("roles");
        finishRestoring();
        return;
      }
      const answered = await loadQuestionnaire();
      if (run !== authRun) return;
      questionnaire = answered.record;
      if (questionnaire && answered.resend) saveQuestionnaire();
      if (!state.loggedIn) restoreSavedSession();
      if (!state.loggedIn) {
        try {
          const [profile, progress] = await Promise.all([authApi.loadProfile(), authApi.loadProgress().catch(() => null)]);
          restoreRoleFromProfile(profile, progress);
        } catch (error) { /* role picker instead */ }
        if (run !== authRun) return;
      }
      if (state.loggedIn) {
        state.user = { ...state.user, name: authApi.displayName };
        authApi.saveProfile({ lastRole: state.role }).catch(() => {});
        if (!state.scenarioStarted) await restoreExerciseForRole();
        if (run !== authRun) return;
        renderLogin();
        const target = initialRoutePage || (state.scenarioStarted ? "warroom" : "scenarios");
        initialRoutePage = null;
        showPage(target);
      } else {
        renderLogin();
        showPage("roles");
      }
      finishRestoring();
    });

    // Autosave: to this browser every 10 seconds and when the page is left,
    // and to the account about once a minute while an exercise is running.
    function autosaveExercise(forceCloud) {
      if (!state.loggedIn || !state.scenarioStarted) return;
      const cloudDue = forceCloud || Date.now() - lastCloudSaveAt > 60000;
      saveExerciseState(false, cloudDue);
    }
    window.setInterval(() => autosaveExercise(false), 10000);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "hidden") autosaveExercise(true);
    });
    window.addEventListener("pagehide", () => autosaveExercise(true));

    if (window.SimAuth && window.SimAuth.ready) window.dispatchEvent(new CustomEvent("simauth:change"));
    initInteractiveCards();
    initLandingMotion();
    requestAnimationFrame(drawMap);
    requestAnimationFrame(drawKillLab);
    requestAnimationFrame(drawRiskRadar);
    window.setInterval(renderLivePulse, PULSE_MS);

