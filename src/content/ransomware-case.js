// How the ransomware exercise is played: its records and alerts, the steps of each role, the
// System Recovery page, and the wording of the shared pages. Same shape as phishing-case.js;
// src/app.js reads it through activeCase, so functions here run only after the app has started.
const ransomwareCase = {
  id: "ransomware-ad",
  incidentId: "INC-2026-0903",
  lesson: ransomwareLesson,
  target: "company servers",
  system: "File server fs-01",
  exposedData: "HR files of current and former employees",
  firstQuery: 'search hostname="fs-01"',
  attackerIp: "10.30.0.44",
  alertId: "locked",
  keyRecords: ["E-201", "E-205", "E-208"],
  keyRecordNames: "VPN, upload and encryption",
  dataRecord: "E-205",
  impactRecords: ["E-205"],
  records: 312,
  people: "312 current and former employees",
  recordsLabel: "People in the HR files",
  healthLabel: "Servers",
  businessImpact: () => state.patchDeployed ? "MEDIUM" : "HIGH",
  nothingDone: "Nothing has been changed on the servers yet.",
  watchText: ["Commander asked the sales team to take orders on paper", "Sales takes orders on paper"],
  sources: { VPNLogs: "VPN", WindowsLogs: "Windows", EndpointLogs: "Endpoint", ProxyLogs: "Web", BackupLogs: "Backup", FileLogs: "Files" },
  pages: {
    "SOC Analyst": ["scenarios", "warroom", "inbox", "siem", "evidence", "hypotheses", "assets", "recovery", "approvals", "detection", "reportbuilder", "realcase"],
    "Incident Commander": ["scenarios", "warroom", "inbox", "hypotheses", "assets", "comms", "approvals", "reportbuilder", "realcase"],
    "Legal/Compliance": ["scenarios", "warroom", "legal", "hypotheses", "assets", "comms", "evidence", "reportbuilder", "realcase"]
  },
  briefing: {
    scenario: "INC-2026-0903, three servers encrypted by ransomware.",
    soc: "Files on three servers can't be opened, and each folder has a ransom note. Find out how the attacker got in and when. You need that time to choose a backup you can trust.",
    objective: "Check the alert from the file server."
  },
  evidenceRows: [
    { id: "E-201", source: "VPN", suspicious: true, confidence: "High", ip: "203.0.113.77", time: "01:12:20", sourceHost: "vpn-gw", text: "Supplier VPN sign-in", details: "The account of the air conditioning supplier signed in at night from another country. It has no MFA. This is the first event of the attack, so any copy made later may contain the attacker's work." },
    { id: "E-202", source: "Windows", suspicious: true, confidence: "High", ip: "10.30.0.44", time: "01:31:05", sourceHost: "fs-01", text: "Remote desktop to fs-01", details: "The address the VPN gave the supplier account opened a remote desktop on the file server. A supplier for air conditioning has no work to do there." },
    { id: "E-203", source: "Endpoint", suspicious: true, confidence: "High", ip: "10.30.0.44", time: "01:58:41", sourceHost: "fs-01", text: "Password theft", details: "The endpoint tool saw a program read passwords from memory. It was set to log only, so it did not stop the program, and nobody was watching at night." },
    { id: "E-204", source: "Windows", suspicious: true, confidence: "High", ip: "10.20.1.11", time: "02:16:12", sourceHost: "dc-01", text: "Administrator sign-in to dc-01", details: "adm.kola signed in to the domain controller from the file server. Ines Kola was asleep. The attacker now controls every account in the company." },
    { id: "E-205", source: "Web", suspicious: true, confidence: "High", ip: "10.20.1.11", time: "03:05:48", sourceHost: "fs-01", text: "HR archive uploaded", details: "A 3.8 GB archive left for a file sharing site. HR says it holds the files of 312 current and former employees. A backup can't undo this part." },
    { id: "E-206", source: "Windows", suspicious: true, confidence: "High", ip: "10.20.1.11", time: "03:20:10", sourceHost: "dc-01", text: "Scheduled task", details: "The task SysUpdate was planned on all servers for 08:40. The encryption started one minute later. If you restore a server with the task still on it, it runs again." },
    { id: "E-207", source: "Backup", suspicious: true, confidence: "High", ip: "10.20.1.5", time: "03:32:55", sourceHost: "backup-01", text: "Backups deleted", details: "All 14 backup sets on backup-01 were deleted by hand. Copies that the attacker could not reach are the only ones left." },
    { id: "E-208", source: "Files", suspicious: true, confidence: "High", ip: "10.20.1.11", time: "08:41:03", sourceHost: "fs-01", text: "Files encrypted", details: "48,210 files on fs-01 were renamed to .locked within minutes. app-02 and backup-01 followed." }
  ],
  inboxAlerts: [
    { id: "locked", sev: "HIGH", title: "Thousands of files renamed", asset: "fs-01, app-02, backup-01", real: true, sourceIp: "10.20.1.11", destination: "fs-01", rule: "FILE_MASS_RENAME_01", timestamp: "08:41:03", request: "48,210 files renamed to .locked", related: ["A ransom note in every folder", "The order system is down", "The backup server is hit too"], detail: "Staff can't open shared files. The note asks for money and says that stolen files will be published." },
    { id: "film", sev: "MEDIUM", title: "Large upload to an outside site", asset: "lena.fox", real: false, sourceIp: "10.20.7.28", destination: "video-host.example", rule: "PROXY_UPLOAD_04", timestamp: "08:15:09", request: "autumn-film.mp4, 2.1 GB", related: ["The laptop belongs to marketing", "The film launch is on their calendar", "The company has an account at this video host"], detail: "A laptop sent a big file out of the company." },
    { id: "certificate", sev: "MEDIUM", title: "New scheduled task on a server", asset: "mail-01", real: false, sourceIp: "10.20.9.2", destination: "mail-01", rule: "WIN_TASK_07", timestamp: "07:10:22", request: "Task MailCertRenewal, runs at 23:00", related: ["Change approved on Monday", "Created by the IT deployment account", "Only on mail-01"], detail: "A new task was created on the mail server." },
    { id: "retention", sev: "LOW", title: "Backup set deleted", asset: "backup-01", real: false, sourceIp: "10.20.1.20", destination: "backup-01", rule: "BKP_DELETE_02", timestamp: "00:30:00", request: "1 backup set deleted", related: ["The set was 31 days old", "Deleted by the backup account", "Happens every night"], detail: "One set was removed from the backup server." }
  ],
  savedSearches: [
    ["Everything on fs-01", 'search hostname="fs-01"'],
    ["Remote sign-ins", 'WindowsLogs | where event_type == "remote_sign_in"'],
    ["VPN without MFA", 'VPNLogs | where mfa == "not set up"'],
    ["Large uploads", "ProxyLogs | where megabytes > 500"],
    ["All backup events", "BackupLogs | sort timestamp asc"]
  ],
  investigations: [
    { id: "ioc", label: "Keep the ransom note", desc: "Save one note and one locked file. Don't reply to the note.", score: 4, risk: -2, evidence: 7, note: "The note and the file are saved. Experts can use them to name the ransomware." },
    { id: "snapshot", label: "Ask IT about the backups", desc: "Which copies exist, and where are they?", score: 5, risk: -1, evidence: 9, note: "There is a snapshot on fs-01, a backup on backup-01, and an offline disk in the safe." },
    { id: "owner", label: "Ask sales what is down", desc: "Find out what the outage costs per hour.", score: 4, risk: -3, evidence: 3, note: "No new orders since 08:41. Sales has started to write them on paper." }
  ],
  story: [
    {
      time: "09:12", title: "Files can't be opened", tags: ["Detection", "Triage"], choices: [], map: "", terminal: "", story: "",
      mini: "$ dir \\\\fs-01\\sales\noffers-2026.xlsx.locked\nREAD-ME.txt",
      translation: "The encryption is the last thing the attacker does. By the time you see it, they have been inside for hours or weeks. Look back before you rebuild.",
      feed: [
        { time: "08:41", title: "File server", summary: "48,210 files renamed in a few minutes", source: "File log", severity: "High", impact: "Nobody can open shared files.", response: "Find out who used fs-01 last night.", detail: "The same thing happened on app-02 and backup-01 within a minute." },
        { time: "08:52", title: "Sales calls", summary: "The order system is down", source: "Sales", severity: "High", impact: "Customers can't order.", response: "Tell the Incident Commander what the outage costs.", detail: "Sales takes about 40 orders in a normal hour." }
      ],
      evidence: {
        "Ransom note": { explain: "The text file in every folder.", log: "READ-ME.txt\n\nYour files are locked. We also have a copy of your documents.\nPay within 72 hours or we publish them.\nDo not call the police. Do not use your own backups." },
        "Backup plan": { explain: "What the IT team wrote down about backups.", log: "Every night 00:15   all servers to backup-01, kept 30 days\nEvery day 06:00     snapshot stored on fs-01\nEvery evening 22:00 all servers to an offline disk, unplugged and put in the safe\nFirst of the month  second offline disk, kept in the bank" }
      }
    },
    {
      time: "09:20", title: "Trace the attacker back to the start", tags: ["Evidence", "Scope"], choices: [], map: "", terminal: "", story: "",
      mini: "$ last-signins --server fs-01 --since 00:00\nwaiting for your search",
      translation: "You need two times: when the attacker came in and when they left with data. The first decides which backup you can use. The second decides who has to be told.",
      feed: [
        { time: "09:20", title: "Ines Kola", summary: "\"I didn't sign in last night\"", source: "IT", severity: "High", impact: "Someone else has an administrator password.", response: "Search for adm.kola between midnight and 04:00.", detail: "Ines signed in to mail-01 at 08:20 from the admin workstation. The other sign-ins were someone else." },
        { time: "09:24", title: "The supplier", summary: "Nobody there worked last night", source: "Purchasing", severity: "High", impact: "The supplier's account was used by a stranger.", response: "Search VPNLogs for vendor.hvac.", detail: "The account was made three years ago to repair the air conditioning. It never got MFA." }
      ],
      evidence: {
        "HR folder list": { explain: "What HR says was in the folder that was archived.", log: "hr-archive.zip, 3.8 GB\n  Payroll      name, salary, bank account number\n  Contracts    name, home address\n  Sick notes   name, reason for absence\n240 current and 72 former employees" },
        "Account list": { explain: "The two accounts that turn up in last night's logs.", log: "vendor.hvac   supplier, VPN and fs-01, no MFA, last used in March\nadm.kola      domain administrator, MFA only on the VPN" }
      }
    },
    {
      time: "09:40", title: "Stop it and remove the attacker", tags: ["Containment"], choices: [], map: "", terminal: "", story: "",
      mini: "$ network status\nfs-01 connected\napp-02 connected\nbackup-01 connected\ndc-01 connected",
      translation: "Pull the network cable and leave the power on. A server that is switched off loses what was in its memory, and that can be the best evidence you have.",
      feed: [
        { time: "09:40", title: "Office laptops", summary: "Two people report .locked files", source: "Help desk", severity: "High", impact: "The encryption may be spreading.", response: "Disconnect every server the attacker used, also the ones that look healthy.", detail: "Both laptops were connected to shared folders on fs-01." }
      ],
      evidence: {
        "Server list": { explain: "The six servers and their state right now.", log: "fs-01      encrypted, connected\napp-02     encrypted, connected\nbackup-01  encrypted, connected\ndc-01      running, connected\nmail-01    running, connected\nweb-01     running, connected" }
      }
    },
    {
      time: "11:30", title: "Bring the company back", tags: ["Recovery", "Report"], choices: [], map: "", terminal: "", story: "",
      mini: "$ restore plan\nclean copy: ?\norder: ?",
      translation: "Restore too early or from the wrong copy, and the attacker comes back with your files. Rebuild on clean machines, test, then reconnect.",
      feed: [
        { time: "11:30", title: "Clean servers ready", summary: "IT has empty machines on a separate network", source: "IT", severity: "Low", impact: "You can restore without touching the infected servers.", response: "Choose the copy and the order on the System Recovery page.", detail: "The separate network has no connection to the old servers." }
      ],
      evidence: {
        "Reconnect checklist": { explain: "What has to be true before the servers go back on the network.", log: "supplier account disabled\nadministrator passwords reset\nscheduled task deleted everywhere\nMFA on every VPN account\nservers rebuilt from a clean copy\nrestore tested on the separate network" }
      }
    }
  ],

  // ----- System Recovery page -----
  // [id, label, note, result, record that has to be found first]. The last one is the wrong idea.
  lockoutActions: [
    ["vpn", "Disable the supplier's VPN account", "vendor.hvac can't sign in any more.", "vendor.hvac is disabled. The supplier will get a new account when they need one.", "E-201"],
    ["admin", "Reset all administrator passwords", "Includes the krbtgt account, twice, so old Windows tickets stop working.", "All administrator passwords are new. Stolen Windows tickets no longer work.", "E-204"],
    ["task", "Delete the scheduled task everywhere", "Removes SysUpdate from every server.", "SysUpdate is gone from all six servers.", "E-206"],
    ["mfa", "Require MFA for every VPN account", "A stolen password alone won't open the VPN.", "Every VPN account now needs MFA, suppliers included."],
    ["decryptor", "Run the free test decryptor from the ransom note", "The note offers to unlock two files.", "That program comes from the attacker, and you would run it inside your own network. Experts have to test such a tool on an isolated machine first."]
  ],
  evicted: () => ["vpn", "admin", "task", "mfa"].every(id => state.accountActions[id]),
  restored: () => state.recovery.order.length === lesson.restoreOrder.length,

  recoverySteps() {
    const ready = Boolean(state.recovery.isolated && ransomwareCase.evicted() && state.recovery.backup);
    return [
      { view: "isolate", label: "Disconnect", done: state.recovery.isolated, open: true },
      { view: "memory", label: "Preserve", done: state.snapshotFirst !== null, open: true },
      { view: "evict", label: "Lock out", done: ransomwareCase.evicted(), open: true },
      { view: "backup", label: "Choose a backup", done: Boolean(state.recovery.backup), open: true },
      { view: "restore", label: "Restore", done: Boolean(state.appsecDeploymentRequested || state.patchDeployed), open: ready, locked: "Disconnect the servers, lock the attacker out and choose a backup first. Otherwise they encrypt the restored servers too." }
    ];
  },
  steps: { page: "recovery", list: () => ransomwareCase.recoverySteps() },

  renderPage(page) {
    if (page === "recovery") ransomwareCase.renderRecovery();
  },

  renderRecovery() {
    if (!$("systemList")) return;
    const recovery = state.recovery;
    const on = (root, selector, run) => root.querySelectorAll(selector).forEach(button => button.addEventListener("click", () => run(button)));

    if (setHTML($("systemList"), Object.entries(lesson.systems).map(([id, [needed, name, what]]) => `<button class="check" type="button" data-system="${id}" aria-pressed="${Boolean(recovery.systems[id])}" ${recovery.isolated ? "disabled" : ""}><span class="check-mark" aria-hidden="true"></span><b>${name}</b><span class="state ${recovery.isolated && needed ? "is-good" : ""}">${recovery.isolated && needed ? "Disconnected" : what}</span></button>`).join(""))) {
      on($("systemList"), "[data-system]", button => {
        const id = button.dataset.system;
        recovery.systems[id] = !recovery.systems[id];
        setHTML($("systemFeedback"), "");
        ransomwareCase.renderRecovery();
        $("systemList").querySelector(`[data-system="${id}"]`).focus();
      });
    }
    $("confirmSystemsBtn").disabled = recovery.isolated;
    setText($("confirmSystemsBtn"), recovery.isolated ? "Servers disconnected" : "Disconnect the marked servers");

    const preserved = state.snapshotFirst !== null;
    $("memoryBtn").disabled = preserved || !recovery.isolated;
    setText($("memoryBtn"), preserved ? "Memory and disks copied" : "Copy the memory and the disks");
    setText($("memoryNote"), preserved || recovery.isolated ? "" : "Disconnect the servers first. While they are connected, the encryption can still spread.");

    if (setHTML($("evictActions"), ransomwareCase.lockoutActions.map(([id, label, note]) => {
      const done = Boolean(state.accountActions[id]);
      return `<button class="option ${done ? "selected good" : ""}" type="button" data-evict="${id}" ${done ? "disabled" : ""}><strong>${label}${done ? ", done" : ""}</strong><span>${note}</span></button>`;
    }).join(""))) on($("evictActions"), "[data-evict]", button => ransomwareCase.evict(button.dataset.evict));

    if (setHTML($("backupOptions"), lesson.backups.options.map(([id, label, note]) => {
      const chosen = recovery.backup === id;
      return `<button class="option ${chosen ? "selected good" : ""}" type="button" data-backup="${id}" ${recovery.backup ? "disabled" : ""}><strong>${label}${chosen ? ", chosen" : ""}</strong><span>${note}</span></button>`;
    }).join(""))) on($("backupOptions"), "[data-backup]", button => ransomwareCase.chooseBackup(button.dataset.backup));

    // Shown in name order, so the list does not give the right order away.
    const servers = [...lesson.restoreOrder].sort((a, b) => a[0].localeCompare(b[0]));
    if (setHTML($("restoreOrder"), servers.map(([id, label]) => {
      const at = recovery.order.indexOf(id);
      return `<button class="option ${at >= 0 ? "selected good" : ""}" type="button" data-restore="${id}" ${at >= 0 ? "disabled" : ""}><strong>${label}</strong><span>${at >= 0 ? `Restored as number ${at + 1}, test passed` : "Waiting"}</span></button>`;
    }).join(""))) on($("restoreOrder"), "[data-restore]", button => ransomwareCase.restore(button.dataset.restore));

    const asked = state.appsecDeploymentRequested || state.patchDeployed;
    $("requestReconnectBtn").disabled = Boolean(asked) || !ransomwareCase.restored() || !appsecReady();
    setText($("requestReconnectBtn"), state.patchDeployed ? "Servers are back" : asked ? "Waiting for the Incident Commander" : "Ask to reconnect the servers");
    setText($("reconnectNote"), ransomwareCase.restored() && !appsecReady() && !asked ? "The Incident Commander has to choose a containment decision first." : "");
    renderStepFlow("recovery", ransomwareCase.recoverySteps());
  },

  afterRecovery() {
    if (scenarioRuntime) syncRuntimeState();
    ransomwareCase.renderRecovery();
    renderMetrics();
    renderReportBuilder();
    renderObjective();
  },

  // A button that was just used is disabled, so the keyboard moves to the next one in its list.
  focusNext(id) {
    const next = $(id).querySelector("button:not(:disabled)");
    if (next) next.focus();
  },

  disconnect() {
    const entries = Object.entries(lesson.systems);
    const marked = state.recovery.systems;
    const problems = entries.filter(([id, [needed]]) => marked[id] && !needed).map(([, [, , , why]]) => why);
    const missing = entries.filter(([id, [needed]]) => needed && !marked[id]).length;
    if (missing) problems.push(`${missing === 1 ? "One server the attacker used is" : `${missing} servers the attacker used are`} not marked. Check the remote sign-ins in WindowsLogs.`);
    if (problems.length) {
      noteMistake("isolate", "Your list of servers to disconnect was wrong", problems.join(" "));
      setHTML($("systemFeedback"), problemList("Nothing is disconnected yet. Check the list again.", problems));
      renderObjective();
      return;
    }
    state.recovery.isolated = true;
    state.appliedRecs.contain = true;
    state.containmentTime ??= state.elapsedSeconds;
    state.incidentClock.containedAt ??= state.elapsedSeconds;
    state.attackerHold = Math.max(state.attackerHold, 50);
    state.risk = clamp(state.risk - 12, 0, 100);
    state.score += 8;
    if (scenarioRuntime) scenarioRuntime.recordDefenderAction("isolate_systems").forEach(applyRuntimeEvent);
    setHTML($("systemFeedback"), `<p>Four servers are off the network and still switched on. ${lesson.systems["dc-01"][3]}</p>`);
    updateHandoff("commander", "SOC disconnected fs-01, app-02, backup-01 and dc-01. Email and the website still run.");
    logAction("Disconnected fs-01, app-02, backup-01 and dc-01 from the network");
    ransomwareCase.afterRecovery();
  },

  preserve() {
    if (state.snapshotFirst !== null || !state.recovery.isolated) return;
    state.snapshotFirst = !Object.keys(state.accountActions).length && !state.recovery.order.length;
    state.evidence = clamp(state.evidence + 12, 0, 100);
    state.score += 6;
    logAction("Copied the memory and the disks of the four servers");
    toast("Evidence saved", state.snapshotFirst ? "You have the servers as the attacker left them." : "Saved, but some things had already changed.");
    ransomwareCase.afterRecovery();
  },

  evict(id) {
    const [, label, , result, record] = ransomwareCase.lockoutActions.find(item => item[0] === id);
    if (id === "decryptor") {
      noteMistake("evict", "You tried to run a program from the attacker", result);
      setHTML($("evictFeedback"), `<p>${result}</p>`);
      renderObjective();
      return;
    }
    if (record && !state.collectedEvidence[record]) {
      setHTML($("evictFeedback"), "<p>You haven't found the reason for this yet. Search the logs of last night and add the record to the case.</p>");
      return;
    }
    state.accountActions[id] = true;
    state.risk = clamp(state.risk - 5, 0, 100);
    state.score += 3;
    logAction(`System recovery: ${label.charAt(0).toLowerCase()}${label.slice(1)}`);
    const done = ransomwareCase.evicted();
    setHTML($("evictFeedback"), `<p>${result}</p>${done ? "<p>Everything the attacker used to get in or stay in is closed.</p>" : ""}`);
    if (done) {
      if (scenarioRuntime) scenarioRuntime.recordDefenderAction("evict").forEach(applyRuntimeEvent);
      updateHandoff("commander", "The attacker has no working account or task left.");
    }
    ransomwareCase.afterRecovery();
    ransomwareCase.focusNext("evictActions");
  },

  chooseBackup(id) {
    if (state.recovery.backup) return;
    const [, label, , why] = lesson.backups.options.find(item => item[0] === id);
    if (id !== lesson.backups.right) {
      noteMistake("backup", `You chose the wrong copy: ${label}`, why);
      setHTML($("backupFeedback"), `<p>${why}</p>`);
      renderObjective();
      return;
    }
    state.recovery.backup = id;
    state.score += 8;
    setHTML($("backupFeedback"), "<p>The copy was finished before the attacker came in, and the disk was in the safe while they were inside. It is the newest copy with both.</p>");
    updateHandoff("commander", "A clean copy exists: the offline disk from 22:00. Work since then has to be entered again.");
    logAction("Chose the offline disk from 22:00 for the restore");
    ransomwareCase.afterRecovery();
  },

  restore(id) {
    const { order } = state.recovery;
    const next = lesson.restoreOrder[order.length];
    if (!next || order.includes(id)) return;
    if (id !== next[0]) {
      noteMistake("restore", `You tried to restore ${id} too early`, next[2]);
      setHTML($("restoreFeedback"), `<p>Not yet. ${next[2]}</p>`);
      renderObjective();
      return;
    }
    order.push(id);
    state.score += 3;
    logAction(`Rebuilt ${id} on a clean machine and tested it`);
    setHTML($("restoreFeedback"), ransomwareCase.restored() ? "<p>All three servers run on the separate network, and the tests passed. IT also set up an empty backup-01, so tonight's backup can run.</p>" : `<p>${id} is rebuilt and tested on the separate network.</p>`);
    ransomwareCase.afterRecovery();
    ransomwareCase.focusNext("restoreOrder");
  },

  requestReconnect() {
    if (state.appsecDeploymentRequested || state.patchDeployed || !ransomwareCase.restored() || !appsecReady()) return;
    state.appsecDeploymentRequested = true;
    state.patchTested = true;
    updateHandoff("commander", "SOC asks to reconnect the rebuilt servers. The tests passed.");
    state.approvals.push({ id: `APR-${String(42 + state.approvals.length).padStart(4, "0")}`, type: "Reconnect the rebuilt servers", restore: true, status: "pending", elapsed: 0, requester: state.user ? state.user.name : state.role, owner: "Incident Commander", evidenceAttached: true, evidenceAtRequest: state.evidence, reason: "The attacker is locked out. The servers were rebuilt from the offline copy of 22:00 and tested on a separate network.", impact: "Orders and shared files work again. Work since 22:00 yesterday has to be entered by hand." });
    logAction("Asked the Incident Commander to reconnect the rebuilt servers");
    toast("Request sent", "The Incident Commander decides on it.");
    ransomwareCase.afterRecovery();
  },

  // ----- What each role does, step by step -----
  objectives() {
    if (state.role === "Incident Commander") return [
      {
        title: "Take command of the incident",
        text: "Accept command, then find out what the outage costs and what the attackers want.",
        steps: [
          { label: "Read the team's updates to judge business impact", done: state.evidence >= 20 || state.approvals.length > 0, page: "inbox", target: "#socInbox" },
          { label: "The SOC Analyst escalates the incident to you", done: commandReady() || Boolean(state.commanderAccepted), owner: "SOC Analyst" },
          { label: "Accept incident command", done: Boolean(state.commanderAccepted), blocked: !commandReady() && !state.commanderAccepted, page: "warroom", target: "#commanderDecisionActions" }
        ]
      },
      {
        title: "Stop the damage",
        text: "Decide how much of the network goes down, and answer the people who want to know if you will pay.",
        steps: [
          { hint: "containment", label: "Choose a containment decision that stops the attacker", done: appsecReady(), blocked: !state.commanderAccepted, page: "warroom", target: "#commanderDecisionActions" },
          { hint: "messages", label: "Answer at least two messages", done: Object.keys(state.commandComms).length >= 2, page: "comms", target: "#commsGrid" }
        ]
      },
      {
        title: "Recover and close",
        text: "Let the servers back on the network when they are clean, then close with an executive report.",
        steps: [
          { label: "The SOC Analyst rebuilds the servers and asks to reconnect them", done: Boolean(state.appsecDeploymentRequested || state.patchDeployed), owner: "SOC Analyst" },
          { label: "Approve reconnecting the servers", done: Boolean(state.patchDeployed), blocked: !state.appsecDeploymentRequested, page: "approvals", target: "#approvalQueue" },
          { label: "Authorize recovery", done: Boolean(state.recoveryAuthorized), blocked: !state.patchDeployed || state.monitoringStableSince === null, wait: state.patchDeployed ? "Opens after the servers stay quiet for a few seconds." : "", page: "warroom", target: "#commanderDecisionActions" },
          { label: "The SOC Analyst writes a detection rule for the attack", done: Boolean(state.rule.best), owner: "SOC Analyst" },
          { label: "Legal records its decision and reviews two communications", done: Boolean(state.legalDecisionRecorded) && Object.keys(state.legalComms).length >= 2, owner: "Legal/Compliance" },
          { label: "Bring report readiness to 80% or more", done: state.reportReadiness >= 80, blocked: !state.recoveryAuthorized || !state.legalDecisionRecorded, wait: "Unlocks after recovery is authorized and Legal records its decision.", page: "reportbuilder", target: "#reportChecklist" }
        ]
      }
    ];
    if (state.role !== "SOC Analyst") return null;
    const has = id => Boolean(state.collectedEvidence[id]);
    const pane = view => () => window.PageViews.show("recovery", view);
    return [
      {
        title: "Check the alert",
        text: "Files are encrypted on three servers. Find out who was on them last night.",
        steps: [
          { label: "Open the file server alert and start the investigation", done: alertStatus() === "INVESTIGATING" || socEscalated(), page: "inbox", target: "#socInbox" },
          { hint: "search", label: "Search the logs of fs-01", done: relatedTrafficSearched() || has("E-202"), page: "siem", target: "#siemQueryForm .btn", prepare: () => { $("siemQueryInput").value = ransomwareCase.firstQuery; } },
          { hint: "firstRecord", label: "Add one record of the attack to the case", done: collectedIds().length > 0, page: "evidence", target: "#evidenceLogRows" }
        ]
      },
      {
        title: "Trace the attack back to the start",
        text: "Find the first sign-in, the stolen files and what the attacker prepared before the encryption.",
        steps: [
          { hint: "keyRecords", label: "Collect the first sign-in, the upload and the encryption", done: socScoped(), page: "evidence", target: "#evidenceLogRows" },
          { label: "Open the alert and escalate it to the Incident Commander", done: socEscalated(), blocked: !socScoped(), page: "inbox", target: "#socInbox" },
          { hint: "prepared", label: "Collect the administrator sign-in, the scheduled task and the deleted backups", done: has("E-204") && has("E-206") && has("E-207"), page: "evidence", target: "#evidenceLogRows" }
        ]
      },
      {
        title: "Stop it and lock the attacker out",
        text: "Disconnect the right servers, save the evidence, close every way in, then finish your analysis.",
        steps: [
          { hint: "isolate", label: "Disconnect every server the attacker used", done: state.recovery.isolated, page: "recovery", target: "#systemList", prepare: pane("isolate") },
          { label: "Copy the memory and the disks", done: state.snapshotFirst !== null, page: "recovery", target: "#memoryBtn", prepare: pane("memory") },
          { hint: "evict", label: "Close every way back in", done: ransomwareCase.evicted(), page: "recovery", target: "#evictActions", prepare: pane("evict") },
          { hint: "techniques", label: "Match each collected record to an ATT&CK technique", done: collectedIds().length > 0 && collectedIds().every(id => state.attackTags[id]), page: "evidence", target: "[data-tag-evidence]" },
          { hint: "verdicts", label: "Give your verdict on the five hypotheses", done: Object.keys(lesson.hypotheses).every(id => state.hypothesisOverrides[id]), page: "hypotheses", target: "#hypothesisGrid" },
          { hint: "alerts", label: "Decide on the other three alerts in the inbox", done: falseAlarmsDecided() === 3, page: "inbox", target: "#socInbox" },
          { label: "The Incident Commander decides on containment", done: appsecReady(), owner: "Incident Commander" }
        ]
      },
      {
        title: "Recover and report",
        text: "Choose a backup you can trust, rebuild in the right order and finish the report.",
        steps: [
          { hint: "backup", label: "Choose the backup to restore from", done: Boolean(state.recovery.backup), page: "recovery", target: "#backupOptions", prepare: pane("backup") },
          { hint: "order", label: "Restore the servers in the right order", done: ransomwareCase.restored(), page: "recovery", target: "#restoreOrder", prepare: pane("restore") },
          { label: "Ask to reconnect the servers", done: Boolean(state.appsecDeploymentRequested || state.patchDeployed), page: "recovery", target: "#requestReconnectBtn", prepare: pane("restore") },
          { hint: "rule", label: "Write a rule that would catch the next attack earlier", done: Boolean(state.rule.best), page: "detection", target: "#ruleQuery" },
          { label: "The Incident Commander approves the request", done: Boolean(state.patchDeployed), owner: "Incident Commander" },
          { label: "Bring report readiness to 80% or more", done: state.reportReadiness >= 80, blocked: !state.patchDeployed, wait: "Unlocks after the servers are back.", page: "reportbuilder", target: "#reportChecklist" }
        ]
      }
    ];
  },

  // ----- Incident Commander -----
  commanderOptions: {
    targeted: ["Keep the affected servers offline", "SOC rebuilds them from a clean copy. Email, the website and the offices keep working."],
    blockip: ["Disable the supplier's account only", "Closes the way in. The servers stay connected."],
    isolate: ["Shut down the whole network", "Nothing can spread. 240 people can't work, and the response team loses email."],
    wait: ["Leave the servers connected and watch", "You may learn more about the attacker while the encryption goes on."],
    more: ["Request more evidence", "The SOC looks further. That takes about 3 more minutes."],
    business: ["Ask about business impact", "Adds lost orders and customer contact to the record."],
    "support-watch": ["Ask sales to work on paper", "Orders go on slowly while the system is down."],
    authorizeRecovery: ["Authorize recovery", "The servers are back and have stayed quiet."]
  },
  situation: confidence => `SOC confidence is ${confidence}%. Orders and shared files are down. ${state.recordsExposed === null ? "Nobody knows yet if files were stolen." : "The attacker also copied HR files about 312 people."} The note asks for money within 72 hours.`,

  decide(action) {
    const contained = () => {
      state.containmentTime ??= state.elapsedSeconds;
      state.incidentClock.containedAt ??= state.elapsedSeconds;
    };
    const run = type => {
      if (!scenarioRuntime) return;
      scenarioRuntime.recordDefenderAction(type).forEach(applyRuntimeEvent);
      syncRuntimeState();
    };
    if (action === "more") {
      state.evidence = clamp(state.evidence + 8, 0, 100);
      state.attackerProgress = clamp(state.attackerProgress + 5, 0, 100);
      logAction("Requested more evidence about the servers", "Incident Commander");
      toast("More evidence requested", "You learn more, and the outage gets longer.", "bad");
    }
    if (action === "targeted") {
      state.commandDecision = "targeted containment";
      run("contain_servers");
      state.risk = clamp(state.risk - 18, 0, 100);
      contained();
      updateHandoff("legal", "The affected servers stay offline. HR files were copied before the encryption.");
      logAction("Approved keeping the affected servers offline and rebuilding them", "Incident Commander");
      toast("Containment approved", "The affected servers stay offline. Everything else keeps running.");
    }
    if (action === "isolate") {
      state.commandDecision = "full isolation";
      run("network_shutdown");
      state.risk = clamp(state.risk - 24, 0, 100);
      state.loss += 120000;
      contained();
      updateHandoff("legal", "The whole network is off. HR files were copied before the encryption.");
      logAction("Approved shutting down the whole network", "Incident Commander");
      toast("The network is off", "The encryption can't spread. Nobody can work either.", "bad");
    }
    if (action === "blockip") {
      state.commandDecision = "block source IP only";
      noteMistake("command", "You only disabled the supplier's account", "The attacker had been using a stolen administrator account since 02:16. The supplier's account was only the way in.");
      run("supplier_only");
      state.risk = clamp(state.risk - 4, 0, 100);
      state.attackerProgress = clamp(state.attackerProgress + 9, 0, 100);
      state.score -= 7;
      logAction("Approved disabling the supplier's account only", "Incident Commander");
      toast("Partial containment", "The attacker still has an administrator account.", "bad");
    }
    if (action === "wait") {
      state.commandDecision = "continue monitoring";
      noteMistake("command", "You left the servers connected", "The encryption can reach every machine that shares a folder with them.");
      state.risk = clamp(state.risk + 10, 0, 100);
      state.attackerProgress = clamp(state.attackerProgress + 14, 0, 100);
      state.loss += 40000;
      state.score -= 10;
      logAction("Left the servers connected", "Incident Commander");
      toast("Containment delayed", "More machines can be encrypted.", "bad");
    }
  },

  commanderBoard(confidence) {
    const { isolated, backup } = state.recovery;
    return {
      attack: [["The attacker", ransomwareCase.evicted() ? "Locked out" : "Probably still has an administrator account"], ["Evidence", `${confidence}% command confidence`], ["Affected servers", isolated ? "Disconnected" : "Still connected"]],
      teams: [
        ["SOC", alertStatus() ? "Working on the alert" : "Has not started"],
        ["IT", state.patchDeployed ? "Servers are back" : backup ? "Rebuilding from the offline copy" : "Waiting for a backup choice"],
        ["Sales", state.patchDeployed ? "Takes orders again" : "Writes orders on paper"],
        ["Legal", state.legalDecisionRecorded ? "Decision recorded" : state.recordsExposed === null ? "Waiting for facts" : "Reviewing the HR files"],
        ["CEO", state.commandComms.ceo ? "Has your advice on the ransom" : "Asks about the ransom"]
      ],
      briefings: [
        ["SOC", isolated ? "The affected servers are disconnected." : `Confidence ${confidence}%. Waiting for your direction.`],
        ["IT", backup ? "The offline copy from 22:00 is clean." : "Doesn't know yet which backup is safe."],
        ["Sales", "About 40 orders an hour can't be entered."]
      ],
      business: [["Orders", state.patchDeployed ? "Working" : "Down"], ["Shared files", state.patchDeployed ? "Working" : "Down"], ["Employees", state.recordsExposed === null ? "Not known" : "Files of 312 people copied"], ["Deadline in the note", "72 hours"]]
    };
  },

  commanderUpdates: () => [
    { time: "09:12", source: "SOC Analyst", title: "Ransomware on three servers", status: `Confidence: ${Math.round(commanderConfidence())}%`, action: "View handoff", risk: "HIGH", detail: "The file server, the order system and the backup server are encrypted. The order in which it happened is not clear yet." },
    { time: "09:16", source: "Sales", title: "No orders since 08:41", status: "About 40 orders an hour", action: "Request update", risk: "HIGH", detail: "Sales can work on paper for a day or two. After that, customers will go elsewhere." },
    { time: "09:25", source: "IT", title: "One backup disk is in the safe", status: "Not checked yet", action: "Assign owner", risk: "MEDIUM", detail: "The disk gets a copy every evening and is unplugged afterwards. SOC has to say if that copy is from before the attack." },
    { time: "09:33", source: "HR", title: "The note mentions stolen documents", status: "Nobody has been told", action: "Acknowledge", risk: "HIGH", detail: "The HR folder on fs-01 holds payroll, contracts and sick notes." }
  ],

  commanderMessages: [
    ["ceo", "CEO", "They want €400,000. Should we pay and get this over with?", ["Yes. It is cheaper than being down for a week.", "Not now. We have a copy they couldn't reach. A payment doesn't guarantee a working key, and it doesn't bring the stolen files back.", "Offer them half and see what happens."], 1],
    ["it", "IT", "The 06:00 snapshot is the newest. Shall we restore it right away?", ["Yes, the newest copy loses the least work.", "Use any copy, but do it fast.", "No. The attacker was inside from 01:12. Wait until SOC names a copy from before that."], 2],
    ["press", "Press office", "A journalist asks if we were hacked. What do we say?", ["We had a cyber attack, some systems are down, and we are working with experts. We will tell people directly if their data is affected.", "It is a planned update.", "All data is safe, because we have backups."], 0],
    ["staff", "Office manager", "People want to switch their laptops back on. Is that all right?", ["Yes, laptops are not affected.", "Not yet. Leave them off the network until SOC has checked them, and tell us if you see .locked files.", "Yes, but delete any .locked files first."], 1]
  ],

  // ----- Legal -----
  legalDrafts: [
    ["staff", "Letter to employees", "We had a technical problem. Your data is safe.", "Request changes", "The HR files were copied. People need to know so they can protect themselves.", "CHANGES REQUESTED"],
    ["ceo", "CEO request", "If we pay, can we skip the notification?", "Cannot confirm yet", "Paying doesn't undo the breach, and the duty to notify stays. Also check with the police and the bank whether the payment would be legal at all.", "CHANGES REQUESTED"],
    ["former", "Letter to former employees", "Someone broke into our network and copied HR files with your name, address, salary, bank account number and any sick notes. Watch your bank account and be careful with calls about it. You can reach us at this number.", "Approve", "It says what was taken, what can happen and what to do. It doesn't guess.", "APPROVED"],
    ["police", "Police report", "Hand over the ransom note, the time of the first sign-in, the addresses used and a copy of the evidence.", "Approve", "The police need these facts, and reporting does not delay the recovery.", "APPROVED"]
  ],
  legalChain: () => [
    ["Security incident", true, "Ransomware on three servers."],
    ["Personal data involved", state.legalExposureSaved, "Types of data in the copied archive."],
    ["Exposure assessment", state.legalExposureSaved, "Who is affected and how high the risk is."],
    ["Notification decision", state.legalDecisionRecorded, "What the authority and the 312 people are told."],
    ["Communication approval", Object.keys(state.legalComms).length >= 2, "Wording for employees, the CEO and the police."],
    ["Legal decision", state.reportReadiness >= 85, "Compliance report ready."]
  ],
  legalRecords: marked => ({
    "Incident Facts": { explain: "What the SOC has confirmed, and what is still open.", log: "Incident: INC-2026-0903\nSystem: file server fs-01\nKnown: an attacker copied an HR archive and later encrypted three servers\nUnknown: whether anything else was copied" },
    "Personal Data": { explain: "What each record says about personal data. You decide which types it supports.", log: `E-202 Windows log: vendor.hvac on fs-01 at 01:31\nE-205 web log: hr-archive.zip, 3.8 GB, sent to a file sharing site at 03:05\nFolders in the archive:\n  Payroll      name, salary, bank account number\n  Contracts    name, home address\n  Sick notes   name, reason for absence\nPeople: 240 current and 72 former employees\nOrder database: on app-02, encrypted, no upload in the logs\nYou marked: ${marked}` },
    "Exposure": { explain: "Who is affected, and how high the risk is.", log: state.legalExposureSaved ? "Copied by the attacker: Confirmed\nPeople affected: 312\nHealth data: Yes, sick notes\nRisk to individuals: HIGH" : "Exposure assessment not saved yet." },
    "Business Impact": { explain: "Background for the timing and the wording of messages.", log: `Service health: ${state.serviceHealth}%\nRisk: ${state.risk}%\nRansom note: threatens to publish the files` },
    "Legal Record": { explain: "The decision, the reasons and what follows from it.", log: state.legalDecisionRecorded ? `Breach: ${state.legalBreachStatus}\nAuthority notification: ${state.legalAuthorityNotification}\nAffected people: ${state.legalSubjectNotification}\nRationale: ${state.legalRationale}` : "Legal decision not recorded yet." }
  }),
  riskLevel: "HIGH",
  technicalAppendix: "VPN, Windows, web and backup records from SOC. Supporting material, not a legal conclusion.",

  // ----- Shared pages -----
  containment(role) {
    if (role === "SOC Analyst") return [["open_recovery", "Go to System Recovery", "Disconnect servers, lock the attacker out and restore from a backup."]];
    const { targeted, blockip, isolate } = ransomwareCase.commanderOptions;
    return [["contain_servers", ...targeted], ["supplier_only", ...blockip], ["network_shutdown", ...isolate]];
  },
  inboxText: {
    real: ["The right alert", "The encrypted servers are now under investigation. Evidence +6%"],
    dismissed: ["You dismissed the ransomware alert", "Thousands of files renamed within minutes, with a note in every folder, is never routine."],
    notReady: ["You escalated before the evidence was ready", "The Incident Commander needs to know how the attacker got in, what they copied and what they encrypted."],
    handoff: "The attacker copied HR files before the encryption."
  },
  onCollect(id) {
    if (id === "E-201") updateHandoff("commander", "The attacker came in at 01:12 through a supplier's VPN account.");
    if (id === "E-205") updateHandoff("legal", "HR files about 312 people were copied to an outside site.");
    if (id === "E-207") updateHandoff("commander", "The backups on backup-01 are gone. SOC is checking the offline disk.");
  },
  deployed: { action: "systems_restored", commander: "The servers are back. Waiting to see that they stay quiet.", legal: "The systems are restored. The copied HR files are still with the attacker." },
  stable: { commander: "The rebuilt servers have stayed quiet: no unknown sign-ins and no renamed files.", log: "Server watch: unknown sign-ins 0, new tasks 0, renamed files 0", toast: "The rebuilt servers have stayed quiet." },
  blockers: { fix: "Servers not restored", monitoring: "Restored servers not watched long enough" },
  recovery: ["Servers", "restored", "not restored"],
  preservation: ["Memory and disks not copied", "Memory and disks copied before anything changed", "Memory and disks copied after you had made changes"],
  extraSkills({ wrong, tries }) {
    const done = ["vpn", "admin", "task", "mfa"].filter(id => state.accountActions[id]).length;
    const quality = (ok, kind) => ok ? Math.max(40, 100 - 20 * wrong(kind)) : 0;
    const { isolated, backup } = state.recovery;
    return [
      ["Disconnecting", quality(isolated, "isolate"), isolated ? `The right four servers, ${tries(wrong("isolate"))}` : "The servers are still connected"],
      ["Lockout", Math.max(0, done * 25 - 20 * wrong("evict")), `${done} of 4 ways in closed${wrong("evict") ? ", after trying the attacker's program" : ""}`],
      ["Backup choice", quality(backup, "backup"), backup ? `A clean copy, ${tries(wrong("backup"))}` : "No backup chosen"],
      ["Restore order", quality(ransomwareCase.restored(), "restore"), ransomwareCase.restored() ? `Sign-in first, ${tries(wrong("restore"))}` : "The servers are not rebuilt"]
    ];
  },

  injects(inject) {
    inject("orders-lost", 75, () => {
      state.loss += 9000;
      updateHandoff("commander", "Sales has lost its first large order because of the outage.");
      logAction("Inject: a large customer ordered somewhere else", "Sales");
      toast("Sales", "A large customer ordered somewhere else.", "event");
    });
    inject("ceo-status", 180, () => {
      logAction("Inject: CEO asked whether to pay", "CEO");
      if (!state.commandComms.ceo) state.loss += 7000;
      toast("CEO", "Wants your advice on the ransom.", "event");
    });
    inject("restore-pressure", 300, () => {
      if (state.recovery.backup) return;
      logAction("Inject: IT wants to restore the newest snapshot", "IT");
      toast("IT", "Wants to restore the 06:00 snapshot. Nobody has told them which copy is safe.", "event");
    });
  },

  liveLabels: ["Way in", "Servers", "Backups"],
  liveStatus: () => [
    [state.collectedEvidence["E-201"] ? "supplier account, 01:12" : "way in not known", state.accountActions.vpn ? "supplier account disabled" : "VPN log not checked"],
    [state.recovery.isolated ? "four servers disconnected" : "three servers encrypted", state.patchDeployed ? "servers are back" : "orders are down"],
    [state.recovery.backup ? "offline copy chosen" : "no backup chosen", state.collectedEvidence["E-207"] ? "14 sets deleted by the attacker" : "backup log not checked"],
    [alertStatus() ? "SOC working on the alert" : "No response action yet", state.patchDeployed ? "recovery under watch" : "recovery not started"]
  ],

  // ----- Reports -----
  reportTitle: "Ransomware on three servers",
  reportSummary: "An attacker used a supplier's VPN account, copied HR files and encrypted three servers.",
  reportParts: [
    ["entry", "Way in", "The supplier account and the time of the first sign-in."],
    ["path", "Path through the network", "Which servers and accounts were used."],
    ["stolen", "Stolen files", "What was copied and who it is about."],
    ["evict", "Lockout", "Each way in and when it was closed."],
    ["backup", "Backup choice", "Why this copy could be trusted."],
    ["rule", "Detection rule", "What would raise the alarm before the encryption."]
  ],
  reportItems() {
    const has = id => Boolean(state.collectedEvidence[id]);
    if (state.role === "Incident Commander") return [
      { label: "Incident summary", done: state.commanderAccepted, page: "warroom", missing: "accept incident command" },
      { label: "Containment decision", done: appsecReady(), page: "warroom", missing: "choose a decision that stops the attacker" },
      { label: "Data exposure", done: state.recordsExposed !== null, owner: "SOC Analyst", missing: "confirm what the attacker copied" },
      { label: "Communications", done: Object.keys(state.commandComms).length >= 2, page: "comms", missing: "answer two messages" },
      { label: "Legal decision", done: state.legalDecisionRecorded, owner: "Legal/Compliance", missing: "record the notification decision" },
      { label: "Servers restored", done: state.patchDeployed, page: "approvals", missing: "approve the request from SOC" },
      { label: "Recovery authorized", done: state.recoveryAuthorized, page: "warroom", missing: "authorize recovery" }
    ];
    return [
      { label: "Way in", done: has("E-201"), page: "evidence", evidenceId: "E-201", missing: "collect the first sign-in" },
      { label: "Data exposure", done: has("E-205"), page: "evidence", evidenceId: "E-205", missing: "collect the upload" },
      { label: "Preparation", done: has("E-206") && has("E-207"), page: "evidence", evidenceId: "E-206", missing: "collect the scheduled task and the deleted backups" },
      { label: "Servers disconnected", done: state.recovery.isolated, page: "recovery", view: "isolate", missing: "disconnect every server the attacker used" },
      { label: "Attacker locked out", done: ransomwareCase.evicted(), page: "recovery", view: "evict", missing: "close every way in" },
      { label: "Clean backup", done: Boolean(state.recovery.backup), page: "recovery", view: "backup", missing: "choose the copy to restore from" },
      { label: "Detection rule", done: Boolean(state.rule.best), page: "detection", missing: "deploy a rule" },
      { label: "Servers restored", done: state.patchDeployed, owner: "Incident Commander", missing: "wait for approval" }
    ];
  },
  journey: () => {
    const { isolated, backup } = state.recovery;
    const evicted = ransomwareCase.evicted();
    return [
      ["File server alert", true, "Thousands of files were renamed at 08:41."],
      ["SOC scoping", socScoped(), socScoped() ? "The way in, the stolen files and the encryption are on record." : "Collect the first sign-in, the upload and the encryption."],
      ["Command decision", appsecReady(), appsecReady() ? "The Commander chose how much of the network goes down." : "The Commander still has to choose a decision that stops the attacker."],
      ["Servers disconnected", isolated, isolated ? "Four servers are off the network, dc-01 included." : "The attacker's servers are still connected."],
      ["Lockout", evicted, evicted ? "Accounts, passwords, the task and MFA are dealt with." : "The attacker still has a way in."],
      ["Clean backup", Boolean(backup), backup ? "The offline copy from 22:00 is older than the attack." : "Nobody has chosen a copy yet."],
      ["Servers restored", state.patchDeployed, state.patchDeployed ? "Orders and files work again." : "Waiting for the rebuild and the Commander's approval."],
      ["Legal assessment", state.legalDecisionRecorded && Object.keys(state.legalComms).length >= 2, state.legalDecisionRecorded ? "The decision and its reasons are recorded." : "Legal has to decide who is told."],
      ["Final closure", closureBlockers().length === 0, closureBlockers().length ? "Some steps are still open." : "Every step is done."]
    ];
  },
  finalReport: (report, contained) => ({
    recordsLabel: "People affected",
    whatHappened: [
      ["Company", "Northstar Digital Services"], ["System", "File server, order system and backup server"], ["Severity", "Critical"],
      ["First alert", "Files renamed on fs-01 at 08:41"], ["Root cause", "A supplier's VPN account without MFA"],
      ["Data", report.records ? `HR files about ${report.records} people were copied` : "Copying not confirmed in this run"],
      ["Data at risk", "Names, addresses, salaries, bank account numbers and sick notes"], ["Lost work", "Everything since 22:00 the evening before"]
    ],
    standing: [
      ["Containment", contained], ["Servers", report.patchDeployed ? "Restored from the offline copy" : "Not restored yet"],
      ["Legal assessment", report.legalDone ? "Completed" : "Pending"], ["Remaining risk", report.patchDeployed && report.legalDone ? "Medium. The attackers may still publish the HR files" : "High"]
    ],
    followUp: [
      ["IT", "Test a full restore from the offline disk every three months"], ["SOC", "Set the endpoint tool to block, and have alerts answered at night"],
      ["Commander", "List which systems come back first, and keep a copy on paper"], ["Legal", "Delete HR files the company no longer needs"]
    ],
    nextRun: ["Find the first sign-in before you think about backups", "Follow the accounts, also to servers that look healthy", "Disconnect servers and leave them switched on", "Close every way in before you restore", "Ask of each backup: when was it made, and who could reach it?", "Remember that a restore doesn't bring stolen files back"]
  })
};
