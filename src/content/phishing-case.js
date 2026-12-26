// How the phishing exercise is played: its records and alerts, the steps of each role, the
// Account Response page, and the wording of the shared pages. src/app.js reads it through
// activeCase, so functions here run only after the app has started.
const phishingCase = {
  id: "phishing-account-takeover",
  incidentId: "INC-2026-0825",
  lesson: phishingLesson,
  target: "staff email",
  system: "Company email and sign-in",
  exposedData: "Supplier contacts and bank account numbers",
  firstQuery: 'search username="dana.wells"',
  attackerIp: "203.0.113.77",
  alertId: "phish",
  keyRecords: ["E-101", "E-103", "E-106"],
  keyRecordNames: "email, sign-in and mailbox",
  dataRecord: "E-106",
  impactRecords: ["E-106"],
  records: 64,
  people: "64 people in the supplier file",
  recordsLabel: "People in the file",
  healthLabel: "Account",
  nothingDone: "Nothing has been changed on the account yet.",
  watchText: ["Commander asked finance to watch payment changes", "Finance is watching payments"],
  sources: { EmailLogs: "Email", ProxyLogs: "Web", AuthLogs: "Sign-in", MailboxLogs: "Mailbox", HelpDesk: "Help desk" },
  pages: {
    "SOC Analyst": ["scenarios", "warroom", "inbox", "siem", "evidence", "hypotheses", "assets", "response", "approvals", "detection", "reportbuilder", "realcase"],
    "Incident Commander": ["scenarios", "warroom", "inbox", "hypotheses", "assets", "comms", "approvals", "reportbuilder", "realcase"],
    "Legal/Compliance": ["scenarios", "warroom", "legal", "hypotheses", "assets", "comms", "evidence", "reportbuilder", "realcase"]
  },
  briefing: {
    scenario: "INC-2026-0825, possible account takeover in finance.",
    soc: "Dana Wells in finance typed a password into a page reached from an email. Find out if someone used it, collect the records that prove it, then escalate.",
    objective: "Check the employee's report."
  },
  evidenceRows: [
    { id: "E-101", source: "Email", suspicious: true, confidence: "Medium", ip: "192.0.2.25", time: "08:31:10", sourceHost: "mail-gateway", text: "Phishing email", details: "The sender and the link use northstar-login.example, a domain that was one day old. The company uses northstar.example." },
    { id: "E-102", source: "Web", suspicious: true, confidence: "High", ip: "10.20.7.30", time: "08:34:41", sourceHost: "web-proxy", text: "Form sent", details: "Dana sent a form on the fake page. A POST means something was typed in and sent." },
    { id: "E-103", source: "Sign-in", suspicious: true, confidence: "High", ip: "203.0.113.77", time: "08:34:58", sourceHost: "idp-prod", text: "Sign-in", details: "Someone signed in as Dana 17 seconds after the form was sent, from another country, on an unknown browser. The MFA code was accepted because the fake page passed it on." },
    { id: "E-104", source: "Sign-in", suspicious: true, confidence: "High", ip: "203.0.113.77", time: "08:37:20", sourceHost: "idp-prod", text: "New MFA device", details: "The attacker added a second MFA device to Dana's account. It keeps working after a password reset." },
    { id: "E-105", source: "Mailbox", suspicious: true, confidence: "High", ip: "203.0.113.77", time: "08:39:05", sourceHost: "mailbox-dana", text: "Inbox rule", details: "The rule moves emails about banks and passwords to a folder nobody reads, so Dana misses the warnings and the replies." },
    { id: "E-106", source: "Mailbox", suspicious: true, confidence: "High", ip: "203.0.113.77", time: "08:44:30", sourceHost: "mailbox-dana", text: "File opened", details: "The attacker opened the supplier payments file. Finance says it lists 64 people with names, email addresses and bank account numbers." },
    { id: "E-107", source: "Email", suspicious: true, confidence: "High", ip: "203.0.113.77", time: "08:52:16", sourceHost: "mail-gateway", text: "Email sent", details: "Three customers got an email from Dana's real address asking them to pay into a new account." },
    { id: "E-108", source: "Help desk", suspicious: true, confidence: "Medium", ip: "n/a", time: "09:09:48", sourceHost: "help-desk", text: "Employee report", details: "Dana reported the page about 35 minutes after typing the password. The report gives you a start time." }
  ],
  inboxAlerts: [
    { id: "phish", sev: "HIGH", title: "Employee typed a password into a strange page", asset: "dana.wells, finance", real: true, sourceIp: "Not known yet", destination: "northstar-login.example", rule: "Reported to the help desk", timestamp: "09:09:48", request: "https://northstar-login.example/sso", related: ["Email \"Your password expires today\"", "Dana typed a password and a code", "The page showed an error, then went blank"], detail: "Dana says the page looked like ours. It asked for the password and the code from the phone." },
    { id: "travel", sev: "MEDIUM", title: "Sign-in from another country", asset: "marc.ito", real: false, sourceIp: "198.51.100.140", destination: "idp-prod", rule: "IAM_TRAVEL_04", timestamp: "08:12:40", request: "Sign-in from DE, code accepted", related: ["The address is a company VPN exit", "The laptop is the usual one", "Approved travel this week"], detail: "Marc signed in from Germany. Marc usually signs in from Tirana." },
    { id: "newdevice", sev: "MEDIUM", title: "New MFA device added", asset: "sam.oduya", real: false, sourceIp: "192.0.2.10", destination: "idp-prod", rule: "IAM_MFA_02", timestamp: "08:21:15", request: "Authenticator on iPhone 15 added", related: ["The address is the office", "Sam's first week", "Help desk ticket for the new phone"], detail: "A new phone was added to Sam's account." },
    { id: "newsletter", sev: "LOW", title: "Bulk email with a tracking link", asset: "lena.fox", real: false, sourceIp: "192.0.2.25", destination: "design-weekly.example", rule: "MAIL_BULK_11", timestamp: "08:24:02", request: "This week in design", related: ["Lena subscribed last year", "The domain is five years old", "31 other readers here"], detail: "A newsletter link records who opens it." }
  ],
  savedSearches: [
    ["Everything about Dana", 'search username="dana.wells"'],
    ["Failed sign-ins", 'AuthLogs | where result == "failed"'],
    ["Emails with young domains", "EmailLogs | where link_age_days < 30"],
    ["Forms sent on websites", 'ProxyLogs | where http_method == "POST"'],
    ["Mailbox changes", 'MailboxLogs | where event_type != "mailbox_read"']
  ],
  investigations: [
    { id: "ioc", label: "List what to search for", desc: "Write down the domain, the addresses and the subject line.", score: 4, risk: -3, evidence: 7, note: "The list is ready. Everyone on the team now searches for the same things." },
    { id: "snapshot", label: "Ask Dana what happened", desc: "A calm call: what did the page ask for, and when?", score: 5, risk: -1, evidence: 9, note: "Dana typed the password and the code from the phone. The page then showed an error." },
    { id: "owner", label: "Tell finance to be careful", desc: "Ask them to check payment changes by phone.", score: 4, risk: -4, evidence: 3, note: "Finance now confirms every change of bank details by phone." }
  ],
  story: [
    {
      time: "09:12", title: "An employee reports a strange sign-in page", tags: ["Detection", "Triage"], choices: [], map: "", terminal: "", story: "",
      mini: "$ helpdesk show HD-3107\nfrom=dana.wells\nsubject=I typed my password on a page that looked like ours",
      translation: "Most phishing is found because someone speaks up. Thank the person who reports it. If people get blamed, the next one stays quiet.",
      feed: [
        { time: "09:09", title: "Help desk ticket", summary: "Dana typed a password into a strange page", source: "Help desk", severity: "High", impact: "Someone may have Dana's password.", response: "Check the sign-in log for Dana first.", detail: "Dana works in finance and has access to supplier payments and customer invoices." },
        { time: "09:11", title: "Email gateway", summary: "The same email reached five people", source: "Email gateway", severity: "Medium", impact: "Dana may not be the only one.", response: "Find out who opened the link and who typed something.", detail: "The gateway marked the email \"no threat found\"." }
      ],
      evidence: {
        "Reported email": { explain: "The email Dana forwarded to the help desk.", log: "From: it-support@northstar-login.example\nTo: dana.wells@northstar.example\nSubject: Your password expires today\n\nYour password expires in 2 hours. Sign in to keep it:\nhttps://northstar-login.example/sso" },
        "Domain check": { explain: "Who owns the domain in the link, and since when.", log: "domain: northstar-login.example\nregistered: 1 day ago\nowner: hidden\n\ndomain: northstar.example\nregistered: 3,100 days ago\nowner: Northstar Digital Services" },
        "Help desk ticket": { explain: "What Dana remembers.", log: "HD-3107, 09:09:48\nI typed my password and the code from my phone on a page that looked like ours. It showed an error and went blank. I'm sorry, I only noticed the address afterwards." }
      }
    },
    {
      time: "09:20", title: "Find out what the attacker reached", tags: ["Evidence", "Scope"], choices: [], map: "", terminal: "", story: "",
      mini: "$ mailbox-audit --user dana.wells --since 08:30\nwaiting for your search",
      translation: "The password was the start. What matters for the company is what the attacker read, changed and sent with it.",
      feed: [
        { time: "09:20", title: "Finance calls", summary: "A customer asks about new bank details", source: "Finance", severity: "High", impact: "Someone may be sending emails as Dana.", response: "Search the email log for mail sent from Dana's address.", detail: "The customer rang because the email felt odd. Finance never changed its bank details." },
        { time: "09:22", title: "Dana sees no replies", summary: "The inbox looks quiet", source: "Dana Wells", severity: "Medium", impact: "Something may be hiding emails.", response: "Look for changes to the mailbox itself.", detail: "Dana says two people mentioned emails that never showed up." }
      ],
      evidence: {
        "File inventory": { explain: "What finance says is in the files in Dana's mailbox.", log: "supplier-payments.xlsx\n  64 people: name, email address, bank account number\ninvoice-template.docx\n  no personal data" },
        "Account settings": { explain: "How each of the five people signs in.", log: "dana.wells   password + code from an app\nomar.reyes   password + security key\npriya.nair   password + code from an app\nlena.fox     password + code from an app\nmarc.ito     password + code from an app" }
      }
    },
    {
      time: "09:40", title: "Lock the attacker out", tags: ["Containment"], choices: [], map: "", terminal: "", story: "",
      mini: "$ account status dana.wells\nsessions=3\nmfa_devices=2\ninbox_rules=1",
      translation: "Resetting the password feels like the fix. Sessions, devices and rules outlive a password, so check each one.",
      feed: [
        { time: "09:40", title: "Account status", summary: "Three open sessions on Dana's account", source: "Sign-in service", severity: "High", impact: "A new password won't end them.", response: "Go through the account step by step on the Account Response page.", detail: "Dana has one laptop and one phone." }
      ],
      evidence: {
        "Account status": { explain: "The state of the account before you change anything.", log: "account: dana.wells\nopen sessions: 3\nMFA devices: 2\ninbox rules: 1" }
      }
    },
    {
      time: "10:15", title: "Restore the account and report", tags: ["Recovery", "Report"], choices: [], map: "", terminal: "", story: "",
      mini: "$ account watch dana.wells --days 14\nstatus=watching",
      translation: "Getting an employee back to work is part of the response. So is making the same trick fail next time.",
      feed: [
        { time: "10:15", title: "Security key ready", summary: "IT has a key for Dana", source: "IT", severity: "Low", impact: "A fake page can't pass a key on.", response: "Restore the account once every step is checked.", detail: "The key works only on the company's real sign-in page." }
      ],
      evidence: {
        "Restore checklist": { explain: "What has to be true before Dana gets the account back.", log: "attacker's sessions ended\nnew password set\nattacker's MFA device removed\ninbox rule deleted\nother stolen passwords reset\nemail removed from every mailbox" }
      }
    }
  ],

  // ----- Account Response page -----
  lockoutActions: [
    ["sessions", "End all open sessions", "Signs everyone out of the account, on every device.", "Three sessions ended, one of them from 203.0.113.77."],
    ["password", "Set a new password", "The old one stops working.", "The new password works. Dana gets it by phone."],
    ["device", "Remove the MFA device the attacker added", "Leaves Dana's own phone in place.", "Authenticator on Pixel 7 removed.", "E-104"],
    ["rule", "Delete the inbox rule", "New emails reach the inbox again.", "The rule is gone. Four hidden emails are back in the inbox.", "E-105"],
    ["delete", "Delete the account", "Nobody can use it again.", "Deleting the account would also delete the mailbox log and the emails you need as evidence. Lock the attacker out and keep the account."]
  ],
  lockedOut: () => ["sessions", "password", "device", "rule"].every(id => state.accountActions[id]),

  responseSteps() {
    const ready = phishingCase.lockedOut() && state.mailPurged;
    return [
      { view: "preserve", label: "Preserve", done: state.snapshotFirst !== null, open: true },
      { view: "lockout", label: "Lock out", done: phishingCase.lockedOut(), open: true },
      { view: "victims", label: "Other people", done: Boolean(state.victimsConfirmed && state.mailPurged), open: true },
      { view: "restore", label: "Restore", done: Boolean(state.appsecDeploymentRequested || state.patchDeployed), open: ready, locked: "Lock the attacker out and deal with the other people first." }
    ];
  },

  steps: { page: "response", list: () => phishingCase.responseSteps() },

  renderPage(page) {
    if (page === "response") phishingCase.renderResponse();
  },

  renderResponse() {
    if (!$("lockoutActions")) return;
    const on = (root, selector, run) => root.querySelectorAll(selector).forEach(button => button.addEventListener("click", () => run(button)));
    const preserved = state.snapshotFirst !== null;
    setText($("preserveBtn"), preserved ? "Logs and email saved" : "Save the logs and the email");
    $("preserveBtn").disabled = preserved;

    if (setHTML($("lockoutActions"), phishingCase.lockoutActions.map(([id, label, note]) => {
      const done = Boolean(state.accountActions[id]);
      return `<button class="option ${done ? "selected good" : ""}" type="button" data-lockout="${id}" ${done ? "disabled" : ""}><strong>${label}${done ? ", done" : ""}</strong><span>${note}</span></button>`;
    }).join(""))) on($("lockoutActions"), "[data-lockout]", button => phishingCase.lockOut(button.dataset.lockout));

    if (setHTML($("victimList"), Object.entries(lesson.victims).map(([id, [needed, name]]) => `<button class="check" type="button" data-victim="${id}" aria-pressed="${Boolean(state.victims[id])}" ${state.victimsConfirmed ? "disabled" : ""}><span class="check-mark" aria-hidden="true"></span><b>${name}</b>${state.victimsConfirmed && needed ? `<span class="state is-good">Password reset</span>` : ""}</button>`).join(""))) {
      on($("victimList"), "[data-victim]", button => {
        const id = button.dataset.victim;
        state.victims[id] = !state.victims[id];
        setHTML($("victimFeedback"), "");
        phishingCase.renderResponse();
        $("victimList").querySelector(`[data-victim="${id}"]`).focus();
      });
    }
    $("confirmVictimsBtn").disabled = state.victimsConfirmed;
    setText($("confirmVictimsBtn"), state.victimsConfirmed ? "Passwords reset" : "Reset the marked passwords");
    $("purgeMailBtn").disabled = state.mailPurged;
    setText($("purgeMailBtn"), state.mailPurged ? "Email removed" : "Remove the email from all mailboxes");

    setHTML($("restoreChecks"), kvRows([
      ["Attacker locked out", phishingCase.lockedOut() ? "Yes" : "Not yet"],
      ["Other stolen passwords", state.victimsConfirmed ? "Reset" : "Not checked"],
      ["Phishing email", state.mailPurged ? "Removed from five mailboxes" : "Still in mailboxes"],
      ["Commander's containment decision", appsecReady() ? "Made" : "Missing"]
    ]));
    const asked = state.appsecDeploymentRequested || state.patchDeployed;
    $("requestRestoreBtn").disabled = Boolean(asked) || !appsecReady();
    setText($("requestRestoreBtn"), state.patchDeployed ? "Account restored" : asked ? "Waiting for the Incident Commander" : "Ask to restore the account");
    renderStepFlow("response", phishingCase.responseSteps());
  },

  afterResponse() {
    if (scenarioRuntime) syncRuntimeState();
    phishingCase.renderResponse();
    renderMetrics();
    renderReportBuilder();
    renderObjective();
  },

  preserve() {
    if (state.snapshotFirst !== null) return;
    state.snapshotFirst = !Object.keys(state.accountActions).length && !state.mailPurged;
    state.evidence = clamp(state.evidence + 12, 0, 100);
    state.score += 6;
    state.attackerHold = Math.max(state.attackerHold, 30);
    logAction("Saved the sign-in log, the mailbox log and a copy of the phishing email");
    toast("Evidence saved", state.snapshotFirst ? "You have the logs as they were before you changed anything." : "Saved, but some settings had already changed.");
    phishingCase.afterResponse();
  },

  lockOut(id) {
    const [, label, , result, record] = phishingCase.lockoutActions.find(item => item[0] === id);
    if (id === "delete") {
      noteMistake("lockout", "You tried to delete Dana's account", result);
      setHTML($("lockoutFeedback"), `<p>${result}</p>`);
      renderObjective();
      return;
    }
    if (record && !state.collectedEvidence[record]) {
      setHTML($("lockoutFeedback"), `<p>You haven't found it yet. Search the logs for changes made from the attacker's address and add the record to the case.</p>`);
      return;
    }
    state.accountActions[id] = true;
    state.risk = clamp(state.risk - 5, 0, 100);
    state.score += 3;
    logAction(`Account response: ${label.toLowerCase()}`);
    const left = ["sessions", "password", "device", "rule"].filter(item => !state.accountActions[item]).length;
    const stillIn = id === "password" && !state.accountActions.sessions ? " The attacker's open session still works." : "";
    setHTML($("lockoutFeedback"), `<p>${result}${stillIn}</p>${left ? "" : "<p>The attacker has no way left into this account.</p>"}`);
    if (!left) {
      state.appliedRecs.contain = true;
      if (state.containmentTime === null) state.containmentTime = state.elapsedSeconds;
      if (state.incidentClock.containedAt === null) state.incidentClock.containedAt = state.elapsedSeconds;
      state.attackerHold = Math.max(state.attackerHold, 50);
      if (scenarioRuntime) scenarioRuntime.recordDefenderAction("lockout").forEach(applyRuntimeEvent);
      updateHandoff("commander", "Dana's account is locked down: sessions, password, MFA device and inbox rule.");
    }
    phishingCase.afterResponse();
    // The button that was pressed is disabled now, so the keyboard moves to the next one.
    const next = $("lockoutActions").querySelector("button:not(:disabled)");
    if (next) next.focus();
  },

  confirmVictims() {
    const entries = Object.entries(lesson.victims);
    const problems = entries.filter(([id, [needed]]) => state.victims[id] && !needed).map(([, [, , why]]) => why);
    const missing = entries.filter(([id, [needed]]) => needed && !state.victims[id]).length;
    if (missing) problems.push("Someone who typed a password is missing. Look for forms sent to the fake page in ProxyLogs.");
    if (problems.length) {
      noteMistake("victims", "Your list of people who need a new password was wrong", problems.join(" "));
      setHTML($("victimFeedback"), problemList("Not reset yet. Check the list again.", problems));
      renderObjective();
      return;
    }
    state.victimsConfirmed = true;
    state.score += 8;
    state.risk = clamp(state.risk - 6, 0, 100);
    if (scenarioRuntime) scenarioRuntime.recordDefenderAction("victims_reset").forEach(applyRuntimeEvent);
    setHTML($("victimFeedback"), `<p>${lesson.victims["omar.reyes"][2]}</p>`);
    logAction("Reset the password of every other person who typed one");
    phishingCase.afterResponse();
  },

  purgeMail() {
    state.mailPurged = true;
    state.risk = clamp(state.risk - 4, 0, 100);
    logAction("Removed the phishing email from five mailboxes");
    toast("Email removed", state.snapshotFirst === null ? "It is gone from five mailboxes. You have not saved a copy yet." : "It is gone from five mailboxes. Your saved copy stays in the case.", state.snapshotFirst === null ? "warn" : "good");
    phishingCase.afterResponse();
  },

  requestRestore() {
    if (state.appsecDeploymentRequested || state.patchDeployed || !appsecReady()) return;
    state.appsecDeploymentRequested = true;
    state.patchTested = true;
    updateHandoff("commander", "SOC asks to restore Dana's account. Every step is checked.");
    state.approvals.push({ id: `APR-${String(42 + state.approvals.length).padStart(4, "0")}`, type: "Restore Dana's account", restore: true, status: "pending", elapsed: 0, requester: state.user ? state.user.name : state.role, owner: "Incident Commander", evidenceAttached: true, evidenceAtRequest: state.evidence, reason: "The attacker is locked out, the other stolen password is reset and the email is gone. Dana gets a security key.", impact: "Dana can work again. The account stays under watch for 14 days." });
    logAction("Asked the Incident Commander to restore Dana's account");
    toast("Request sent", "The Incident Commander decides on it.");
    phishingCase.afterResponse();
  },

  // ----- What each role does, step by step -----
  objectives() {
    if (state.role === "Incident Commander") return [
      {
        title: "Take command of the incident",
        text: "Accept command, then find out what the account takeover could cost the business.",
        steps: [
          { label: "Read the team's updates to judge business impact", done: state.evidence >= 20 || state.approvals.length > 0, page: "inbox", target: "#socInbox" },
          { label: "The SOC Analyst escalates the incident to you", done: commandReady() || Boolean(state.commanderAccepted), owner: "SOC Analyst" },
          { label: "Accept incident command", done: Boolean(state.commanderAccepted), blocked: !commandReady() && !state.commanderAccepted, page: "warroom", target: "#commanderDecisionActions" }
        ]
      },
      {
        title: "Contain the takeover",
        text: "Decide how far the response goes, and keep the people around the incident informed.",
        steps: [
          { hint: "containment", label: "Choose a containment decision that stops the attacker", done: appsecReady(), blocked: !state.commanderAccepted, page: "warroom", target: "#commanderDecisionActions" },
          { hint: "messages", label: "Answer at least two messages", done: Object.keys(state.commandComms).length >= 2, page: "comms", target: "#commsGrid" }
        ]
      },
      {
        title: "Recover and close",
        text: "Give the account back when it is safe, then close with an executive report.",
        steps: [
          { label: "The SOC Analyst cleans up and asks to restore the account", done: Boolean(state.appsecDeploymentRequested || state.patchDeployed), owner: "SOC Analyst" },
          { label: "Approve restoring the account", done: Boolean(state.patchDeployed), blocked: !state.appsecDeploymentRequested, page: "approvals", target: "#approvalQueue" },
          { label: "Authorize recovery", done: Boolean(state.recoveryAuthorized), blocked: !state.patchDeployed || state.monitoringStableSince === null, wait: state.patchDeployed ? "Opens after the account stays quiet for a few seconds." : "", page: "warroom", target: "#commanderDecisionActions" },
          { label: "The SOC Analyst writes a detection rule for the attack", done: Boolean(state.rule.best), owner: "SOC Analyst" },
          { label: "Legal records its decision and reviews two communications", done: Boolean(state.legalDecisionRecorded) && Object.keys(state.legalComms).length >= 2, owner: "Legal/Compliance" },
          { label: "Bring report readiness to 80% or more", done: state.reportReadiness >= 80, blocked: !state.recoveryAuthorized || !state.legalDecisionRecorded, wait: "Unlocks after recovery is authorized and Legal records its decision.", page: "reportbuilder", target: "#reportChecklist" }
        ]
      }
    ];
    if (state.role !== "SOC Analyst") return null;
    const status = state.inboxStatuses.phish;
    const has = id => Boolean(state.collectedEvidence[id]);
    const pane = view => () => window.PageViews.show("response", view);
    return [
      {
        title: "Check the report",
        text: "Dana typed a password into a strange page. Find out if someone used it.",
        steps: [
          { label: "Open Dana's report and start the investigation", done: status === "INVESTIGATING" || socEscalated(), page: "inbox", target: "#socInbox" },
          { hint: "search", label: "Search the logs for Dana's account", done: relatedTrafficSearched() || has("E-103"), page: "siem", target: "#siemQueryForm .btn", prepare: () => { $("siemQueryInput").value = phishingCase.firstQuery; } },
          { hint: "firstRecord", label: "Add one record of the attack to the case", done: collectedIds().length > 0, page: "evidence", target: "#evidenceLogRows" }
        ]
      },
      {
        title: "Work out what the attacker did",
        text: "Follow the attacker from the email to the mailbox: what they read, changed and sent.",
        steps: [
          { hint: "keyRecords", label: "Collect the email, the sign-in and the file the attacker opened", done: socScoped(), page: "evidence", target: "#evidenceLogRows" },
          { hint: "staying", label: "Collect the two changes the attacker made to the account", done: has("E-104") && has("E-105"), page: "evidence", target: "#evidenceLogRows" },
          { label: "Open Dana's report and escalate it to the Incident Commander", done: socEscalated(), blocked: !socScoped(), page: "inbox", target: "#socInbox" }
        ]
      },
      {
        title: "Lock the attacker out",
        text: "Save the evidence, close every way in, then finish your analysis.",
        steps: [
          { label: "Save the logs and the email before you change anything", done: state.snapshotFirst !== null, page: "response", target: "#preserveBtn", prepare: pane("preserve") },
          { hint: "lockout", label: "Remove every way the attacker can use Dana's account", done: phishingCase.lockedOut(), page: "response", target: "#lockoutActions", prepare: pane("lockout") },
          { hint: "victims", label: "Find who else needs a new password", done: state.victimsConfirmed, page: "response", target: "#victimList", prepare: pane("victims") },
          { label: "Remove the email from all mailboxes", done: state.mailPurged, page: "response", target: "#purgeMailBtn", prepare: pane("victims") },
          { hint: "techniques", label: "Match each collected record to an ATT&CK technique", done: collectedIds().length > 0 && collectedIds().every(id => state.attackTags[id]), page: "evidence", target: "[data-tag-evidence]" },
          { hint: "verdicts", label: "Give your verdict on the five hypotheses", done: Object.keys(lesson.hypotheses).every(id => state.hypothesisOverrides[id]), page: "hypotheses", target: "#hypothesisGrid" },
          { hint: "alerts", label: "Decide on the other three alerts in the inbox", done: falseAlarmsDecided() === 3, page: "inbox", target: "#socInbox" },
          { label: "The Incident Commander decides on containment", done: appsecReady(), owner: "Incident Commander" }
        ]
      },
      {
        title: "Recover and report",
        text: "Get Dana back to work, write a rule for the next email and finish the report.",
        steps: [
          { label: "Ask to restore Dana's account", done: Boolean(state.appsecDeploymentRequested || state.patchDeployed), page: "response", target: "#requestRestoreBtn", prepare: pane("restore") },
          { hint: "rule", label: "Write a rule that would catch the next phishing email", done: Boolean(state.rule.best), page: "detection", target: "#ruleQuery" },
          { label: "The Incident Commander approves the request", done: Boolean(state.patchDeployed), owner: "Incident Commander" },
          { label: "Bring report readiness to 80% or more", done: state.reportReadiness >= 80, blocked: !state.patchDeployed, wait: "Unlocks after the account is restored.", page: "reportbuilder", target: "#reportChecklist" }
        ]
      }
    ];
  },

  // ----- Incident Commander -----
  commanderOptions: {
    targeted: ["Contain the affected accounts", "Locks those accounts, holds changes to bank details and warns the three customers by phone."],
    blockip: ["Reset Dana's password only", "Quick and quiet. Nothing else on the account changes."],
    isolate: ["Turn off email for the whole company", "The attacker loses the mailbox. 240 people can't send or receive email."],
    wait: ["Keep watching", "You learn more about the attacker, who keeps the account meanwhile."],
    more: ["Request more evidence", "The SOC looks further. That takes about 3 more minutes."],
    business: ["Ask about business impact", "Adds payments and customer contact to the record."],
    "support-watch": ["Ask finance to watch payments", "You hear at once if bank details change."],
    authorizeRecovery: ["Authorize recovery", "Dana's account is back and has stayed quiet."]
  },
  situation: confidence => `SOC confidence is ${confidence}%. ${state.recordsExposed === null ? "What the attacker read is not confirmed yet." : "The attacker opened a file about 64 people. Nobody knows if they kept a copy."} Three customers may have been sent false bank details.`,

  decide(action) {
    const contained = () => {
      state.containmentTime ??= state.elapsedSeconds;
      state.incidentClock.containedAt ??= state.elapsedSeconds;
    };
    const run = type => { if (scenarioRuntime) scenarioRuntime.recordDefenderAction(type).forEach(applyRuntimeEvent); };
    if (action === "more") {
      state.evidence = clamp(state.evidence + 8, 0, 100);
      state.attackerProgress = clamp(state.attackerProgress + 5, 0, 100);
      logAction("Requested more evidence about the mailbox", "Incident Commander");
      toast("More evidence requested", "You learn more, and the attacker gets more time.", "bad");
    }
    if (action === "targeted") {
      state.commandDecision = "targeted containment";
      run("contain_account");
      state.risk = clamp(state.risk - 18, 0, 100);
      contained();
      updateHandoff("legal", "The Commander contained the accounts. A file about 64 people was opened.");
      logAction("Approved containment of the affected accounts and a hold on payment changes", "Incident Commander");
      toast("Containment approved", "The accounts are locked and finance checks every payment change.");
    }
    if (action === "isolate") {
      state.commandDecision = "full isolation";
      run("email_shutdown");
      state.risk = clamp(state.risk - 24, 0, 100);
      state.loss += 90000;
      contained();
      updateHandoff("legal", "Company email is off. A file about 64 people was opened.");
      logAction("Approved turning off company email", "Incident Commander");
      toast("Email is off", "The attacker is out. So is everyone else.", "bad");
    }
    if (action === "blockip") {
      state.commandDecision = "block source IP only";
      noteMistake("command", "You only reset the password", "The attacker was already signed in and had their own MFA device. A new password ends neither.");
      run("password_only");
      state.risk = clamp(state.risk - 4, 0, 100);
      state.attackerProgress = clamp(state.attackerProgress + 9, 0, 100);
      state.score -= 7;
      logAction("Approved a password reset only", "Incident Commander");
      toast("Partial containment", "The password is new, but the attacker is still signed in.", "bad");
    }
    if (action === "wait") {
      state.commandDecision = "continue monitoring";
      noteMistake("command", "You kept watching without containing the account", "The attacker was already sending emails to customers from Dana's address.");
      state.risk = clamp(state.risk + 10, 0, 100);
      state.attackerProgress = clamp(state.attackerProgress + 14, 0, 100);
      state.loss += 22000;
      state.score -= 10;
      logAction("Kept monitoring without containment", "Incident Commander");
      toast("Containment delayed", "The attacker still has the mailbox.", "bad");
    }
  },

  commanderBoard(confidence) {
    const locked = phishingCase.lockedOut();
    return {
      attack: [["The attacker", locked ? "Locked out of Dana's account" : "Probably still in Dana's mailbox"], ["Evidence", `${confidence}% command confidence`], ["Company email", state.serviceHealth > 85 ? "Working" : "Not working"]],
      teams: [
        ["SOC", state.inboxStatuses.phish ? "Working on the report" : "Has not started"],
        ["IT", state.patchDeployed ? "Account restored" : "Security key for Dana is ready"],
        ["Finance", state.commandDecision === "targeted containment" ? "Checks payment changes by phone" : "Waiting for instructions"],
        ["Legal", state.legalDecisionRecorded ? "Decision recorded" : state.recordsExposed === null ? "Waiting for facts" : "Reviewing the supplier file"],
        ["CTO", state.commandComms.cto ? "Briefed" : "Waiting for a briefing"]
      ],
      briefings: [
        ["SOC", locked ? "Dana's account is locked down." : `Confidence ${confidence}%. Waiting for your direction.`],
        ["Finance", state.collectedEvidence["E-107"] ? "Three customers got false bank details." : "One customer asked about new bank details."],
        ["IT", state.victimsConfirmed ? "All stolen passwords are reset." : "Doesn't know yet how many people typed a password."]
      ],
      business: [["Email", state.serviceHealth > 85 ? "Working" : "Not working"], ["Customers", state.collectedEvidence["E-107"] ? "Three got false bank details" : "Not known"], ["Suppliers", state.recordsExposed === null ? "Not known" : "64 people in the opened file"], ["Payments", state.commandDecision === "targeted containment" ? "Changes on hold" : "Running as usual"]]
    };
  },

  commanderUpdates: () => [
    { time: "09:12", source: "SOC Analyst", title: "An employee typed a password into a fake page", status: `Confidence: ${Math.round(commanderConfidence())}%`, action: "View handoff", risk: "HIGH", detail: "The account belongs to someone in finance, who can see payments and invoices." },
    { time: "09:20", source: "Finance", title: "A customer asks about new bank details", status: "Finance changed nothing", action: "Request update", risk: "HIGH", detail: "Someone may be writing to customers from Dana's address." },
    { time: "09:24", source: "IT", title: "Security keys are in stock", status: "One is ready for Dana", action: "Assign owner", risk: "LOW", detail: "A key works only on the real sign-in page, so a fake page can't use it." },
    { time: "09:31", source: "HR", title: "Staff are asking if they are affected", status: "No message has gone out", action: "Acknowledge", risk: "MEDIUM", detail: "Five people got the email. The rest of the company has heard rumours." }
  ],

  commanderMessages: [
    ["cto", "CTO", "Has data been stolen?", ["Yes, all our suppliers' bank details are gone.", "The attacker opened a file about 64 people. We don't know yet if they kept a copy.", "No, it is only one mailbox."], 1],
    ["finance", "Finance", "A customer asks if our bank details changed. What do I tell them?", ["Reply to their email and say it was a mistake.", "Wait until the investigation is over.", "Phone them on a number we already have. Our details did not change, so they should not pay the new account."], 2],
    ["it", "IT", "Can we reset Dana's password and close this?", ["Not yet. End the open sessions, and remove the new MFA device and the inbox rule too.", "Yes, that solves it.", "Delete the account to be safe."], 0],
    ["hr", "HR", "Should the warning to staff say it was Dana?", ["Yes, so people learn from it.", "No. Show the email, say what to do, and thank the person who reported it.", "Don't send a warning. It only worries people."], 1]
  ],

  // ----- Legal -----
  legalDrafts: [
    ["support", "Letter to the 64 people", "Criminals have stolen your bank details and will use them.", "Request changes", "The file was opened. Nobody has shown that it was copied or used.", "CHANGES REQUESTED"],
    ["cto", "CTO request", "Can we tell suppliers that nothing left the company?", "Cannot confirm yet", "Downloads are not logged, so the evidence can't support that.", "CHANGES REQUESTED"],
    ["pr", "Notice to customers", "Someone sent emails from one of our addresses. Our bank details have not changed. Please phone us before you pay a new account.", "Approve", "It states what is known and tells people how to protect themselves.", "APPROVED"],
    ["dpo", "DPO briefing", "Prepare the facts, the types of data, the timeline and a recommendation on notification.", "Approve", "The DPO needs this to advise on the decision.", "APPROVED"]
  ],
  legalChain: () => [
    ["Security incident", true, "Takeover of a finance employee's account."],
    ["Personal data involved", state.legalExposureSaved, "Types of data in the opened file."],
    ["Exposure assessment", state.legalExposureSaved, "Who is affected and how high the risk is."],
    ["Notification decision", state.legalDecisionRecorded, "What the authority and the 64 people are told."],
    ["Communication approval", Object.keys(state.legalComms).length >= 2, "Wording for customers, suppliers and the DPO."],
    ["Legal decision", state.reportReadiness >= 85, "Compliance report ready."]
  ],
  legalRecords: marked => ({
    "Incident Facts": { explain: "What the SOC has confirmed, and what is still open.", log: "Incident: INC-2026-0825\nSystem: a finance employee's mailbox\nKnown: someone signed in with the employee's password and opened a file\nUnknown: whether the file was copied" },
    "Personal Data": { explain: "What each record says about personal data. You decide which types it supports.", log: `E-103 sign-in log: dana.wells signed in from 203.0.113.77\nE-106 mailbox log: supplier-payments.xlsx opened from the same address\nFile columns: contact name, email address, bank account number\nRows: 64 people, all sole traders or contact persons\nPayroll and ID documents: kept in the HR system, no sign-in from this address\nYou marked: ${marked}` },
    "Exposure": { explain: "Who is affected, and how high the risk is.", log: state.legalExposureSaved ? "Personal data access: Confirmed\nCopied by the attacker: Not established\nPeople affected: 64\nRisk to individuals: HIGH" : "Exposure assessment not saved yet." },
    "Business Impact": { explain: "Background for the timing and the wording of messages.", log: `Service health: ${state.serviceHealth}%\nRisk: ${state.risk}%\nFinance: a customer received an email with false bank details` },
    "Legal Record": { explain: "The decision, the reasons and what follows from it.", log: state.legalDecisionRecorded ? `Breach: ${state.legalBreachStatus}\nAuthority notification: ${state.legalAuthorityNotification}\nAffected people: ${state.legalSubjectNotification}\nRationale: ${state.legalRationale}` : "Legal decision not recorded yet." }
  }),
  riskLevel: "HIGH",
  technicalAppendix: "Email, sign-in and mailbox records from SOC. Supporting material, not a legal conclusion.",

  // ----- Shared pages -----
  containment(role) {
    if (role === "SOC Analyst") return [["open_response", "Go to Account Response", "Lock the attacker out of Dana's account and find the other people affected."]];
    return [["contain_account", ...phishingCase.commanderOptions.targeted], ["password_only", ...phishingCase.commanderOptions.blockip], ["email_shutdown", ...phishingCase.commanderOptions.isolate]];
  },
  inboxText: {
    real: ["The right alert", "Dana's report is now under investigation. Evidence +6%"],
    dismissed: ["You dismissed Dana's report", "Dana typed a password and a code. That needs a check of the sign-in log every time."],
    notReady: ["You escalated before the evidence was ready", "The Incident Commander needs the email, sign-in and mailbox records to decide on containment."],
    handoff: "The attacker opened a file about 64 people."
  },
  onCollect(id) {
    if (id === "E-103") updateHandoff("commander", "Someone signed in as Dana from outside the company.");
    if (id === "E-106") updateHandoff("legal", "A file with personal data about 64 people was opened.");
    if (id === "E-107") updateHandoff("commander", "Three customers got false bank details from Dana's address.");
  },
  deployed: { action: "account_restored", commander: "Dana's account is back. Waiting to see that it stays quiet.", legal: "The account is restored. Legal can include that in the record." },
  stable: { commander: "Dana's account has stayed quiet: no sign-ins from unknown addresses.", log: "Account watch: sign-ins from unknown addresses 0, new rules 0, new devices 0", toast: "Dana's account has stayed quiet." },
  blockers: { fix: "Account not restored", monitoring: "Restored account not watched long enough" },
  recovery: ["Account", "restored", "not restored"],
  preservation: ["Logs not saved", "Logs saved before you changed the account", "Logs saved after you had changed the account"],
  extraSkills({ wrong, tries }) {
    const done = ["sessions", "password", "device", "rule"].filter(id => state.accountActions[id]).length;
    return [
      ["Lockout", Math.max(0, done * 25 - 20 * wrong("lockout")), `${done} of 4 ways in closed${wrong("lockout") ? ", after trying to delete the account" : ""}`],
      ["Other people", (state.victimsConfirmed ? Math.max(40, 100 - 20 * wrong("victims")) : 0), state.victimsConfirmed ? `Found, ${tries(wrong("victims"))}` : "Not checked"]
    ];
  },

  injects(inject) {
    inject("customer-call", 75, () => {
      state.risk = clamp(state.risk + 2, 0, 100);
      updateHandoff("commander", "A second customer asked finance about new bank details.");
      logAction("Inject: a second customer asked about new bank details", "Finance");
      toast("Finance", "A second customer asks about new bank details.", "event");
    });
    inject("cto-status", 180, () => {
      logAction("Inject: CTO asked for a status update", "CTO");
      if (!state.commandComms.cto) state.loss += 7000;
      toast("CTO", "Asks for a status update.", "event");
    });
    inject("customer-paying", 260, () => {
      if (state.commandDecision === "targeted containment") return;
      state.loss += 14000;
      state.risk = clamp(state.risk + 4, 0, 100);
      logAction("Inject: a customer is about to pay the new account", "Finance");
      toast("Finance", "A customer is about to pay the new account. Nobody has warned them.", "event");
    });
  },

  liveLabels: ["Email and web", "Sign-ins", "Mailbox"],
  liveStatus: () => [
    [state.collectedEvidence["E-101"] ? "phishing email found" : "reported email under review", state.mailPurged ? "email removed from five mailboxes" : "email still in mailboxes"],
    [state.collectedEvidence["E-103"] ? "sign-in from 203.0.113.77 confirmed" : "sign-in log not checked", state.accountActions.sessions ? "all sessions ended" : "three sessions open"],
    [state.collectedEvidence["E-106"] ? "supplier file opened" : "mailbox log not checked", state.accountActions.rule ? "inbox rule deleted" : "mailbox settings not checked"],
    [state.inboxStatuses.phish ? "SOC working on the report" : "No response action yet", state.patchDeployed ? "account restored" : "account not restored"]
  ],

  // ----- Reports -----
  reportTitle: "Takeover of a finance employee's account",
  reportSummary: "Someone used a stolen password to enter a finance employee's mailbox.",
  reportParts: [
    ["email", "Phishing email", "How the attack started and who received it."],
    ["signin", "Sign-in records", "Shows the attacker using the account."],
    ["mailbox", "Mailbox log", "What was read, changed and sent."],
    ["people", "Other people affected", "Who else typed a password."],
    ["lockout", "Account response", "Each way in and when it was closed."],
    ["rule", "Detection rule", "What would catch the next email."]
  ],
  reportItems() {
    const has = id => Boolean(state.collectedEvidence[id]);
    if (state.role === "Incident Commander") return [
      { label: "Incident summary", done: state.commanderAccepted, page: "warroom", missing: "accept incident command" },
      { label: "Containment decision", done: appsecReady(), page: "warroom", missing: "choose a decision that stops the attacker" },
      { label: "Data exposure", done: state.recordsExposed !== null, owner: "SOC Analyst", missing: "confirm what the attacker read" },
      { label: "Communications", done: Object.keys(state.commandComms).length >= 2, page: "comms", missing: "answer two messages" },
      { label: "Legal decision", done: state.legalDecisionRecorded, owner: "Legal/Compliance", missing: "record the notification decision" },
      { label: "Account restored", done: state.patchDeployed, page: "approvals", missing: "approve the request from SOC" },
      { label: "Recovery authorized", done: state.recoveryAuthorized, page: "warroom", missing: "authorize recovery" }
    ];
    return [
      { label: "Attack vector", done: has("E-101") || has("E-102"), page: "evidence", evidenceId: "E-101", missing: "collect the phishing email" },
      { label: "Attacker's sign-in", done: has("E-103"), page: "evidence", evidenceId: "E-103", missing: "collect the sign-in" },
      { label: "Data exposure", done: has("E-106"), page: "evidence", evidenceId: "E-106", missing: "collect the file the attacker opened" },
      { label: "Changes to the account", done: has("E-104") && has("E-105"), page: "evidence", evidenceId: "E-104", missing: "collect the new device and the inbox rule" },
      { label: "Account locked down", done: phishingCase.lockedOut(), page: "response", view: "lockout", missing: "close every way in" },
      { label: "Other people affected", done: state.victimsConfirmed && state.mailPurged, page: "response", view: "victims", missing: "check who else typed a password and remove the email" },
      { label: "Detection rule", done: Boolean(state.rule.best), page: "detection", missing: "deploy a rule" },
      { label: "Account restored", done: state.patchDeployed, owner: "Incident Commander", missing: "wait for approval" }
    ];
  },
  journey: () => [
    ["Employee report", true, "Dana told the help desk about a strange page."],
    ["SOC scoping", socScoped(), socScoped() ? "The email, the sign-in and the opened file tell one story." : "Collect the email, the sign-in and the opened file."],
    ["Command decision", appsecReady(), appsecReady() ? "The Commander chose how far containment goes." : "The Commander still has to choose a decision that stops the attacker."],
    ["Lockout", phishingCase.lockedOut(), phishingCase.lockedOut() ? "Sessions, password, MFA device and inbox rule are dealt with." : "The attacker still has a way into the account."],
    ["Other people", state.victimsConfirmed && state.mailPurged, state.victimsConfirmed && state.mailPurged ? "All stolen passwords are reset and the email is gone." : "Someone else may have typed a password."],
    ["Account restored", state.patchDeployed, state.patchDeployed ? "Dana works again, with a security key." : "Waiting for the clean-up and the Commander's approval."],
    ["Legal assessment", state.legalDecisionRecorded && Object.keys(state.legalComms).length >= 2, state.legalDecisionRecorded ? "The decision and its reasons are recorded." : "Legal has to decide who is told."],
    ["Final closure", closureBlockers().length === 0, closureBlockers().length ? "Some steps are still open." : "Every step is done."]
  ],
  finalReport: (report, contained) => ({
    recordsLabel: "People affected",
    whatHappened: [
      ["Company", "Northstar Digital Services"], ["System", "A finance employee's mailbox"], ["Severity", "High"],
      ["First alert", "An employee's report to the help desk"], ["Root cause", "A fake sign-in page passed on the password and the MFA code"],
      ["Data", report.records ? `A file about ${report.records} people was opened` : "Access not confirmed in this run"],
      ["Data at risk", "Names, email addresses and bank account numbers"], ["Copied by the attacker", "Not established"]
    ],
    standing: [
      ["Containment", contained], ["Account", report.patchDeployed ? "Restored, with a security key" : "Not restored yet"],
      ["Legal assessment", report.legalDone ? "Completed" : "Pending"], ["Remaining risk", report.patchDeployed && report.legalDone ? "Low. Customers may still get false emails" : "Medium"]
    ],
    followUp: [
      ["IT", "Give finance and administrators security keys within 14 days"], ["SOC", "Turn on download logging for mailboxes"],
      ["Commander", "Agree with finance that bank details change only after a phone call"], ["Legal", "Archive the reasons for the notification decision"]
    ],
    nextRun: ["Start from the person who reported it and follow the time", "Look for changes to the account as well as things that were read", "Save the logs before you change anything", "End sessions before you reset the password", "Check who else sent the form", "Say only what a record proves"]
  })
};
