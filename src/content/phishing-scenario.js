// The phishing / account takeover incident: its systems, hypotheses and logs.
// Loaded before src/engine/scenario-engine.js, which finds it in window.ScenarioPacks.
window.ScenarioPacks = window.ScenarioPacks || {};
window.ScenarioPacks["phishing-account-takeover"] = (function phishingScenario() {
  const ATTACKER = "203.0.113.77";
  const ATTACKER_2 = "198.51.100.82";
  const OFFICE = "192.0.2.10";

  const definition = {
    id: "phishing-account-takeover",
    incidentId: "INC-2026-0825",
    title: "Phishing / Account Takeover",
    description: "A finance employee typed a password into a fake sign-in page. Find out what the attacker did with the account, lock them out and decide who has to be told.",
    difficulty: "Beginner",
    category: "Identity Compromise",
    complexity: "4 phase investigation",
    environment: "Email gateway, sign-in service, web proxy, staff mailboxes",
    availableRoles: ["SOC Analyst", "Incident Commander", "Legal/Compliance"],
    referenceImplementation: true,
    seed: "phishing-2026-0825",
    startStage: "Initial Access",
    initialAlerts: [
      { id: "ALERT-HD-3107", source: "HelpDesk", title: "Employee reports a strange sign-in page", severity: "HIGH", asset: "dana.wells mailbox", summary: "Dana Wells entered a password on a page reached from an email" }
    ],
    assets: [
      { id: "mailbox-dana", name: "Dana Wells's mailbox", type: "Finance mailbox", criticality: "HIGH", operationalStatus: "Healthy", securityState: "At Risk", isolation: "Not isolated", logging: "Active", activeSessions: 3 },
      { id: "idp-prod", name: "Sign-in service", type: "Identity", criticality: "CRITICAL", operationalStatus: "Healthy", securityState: "Under Investigation", isolation: "Not isolated", logging: "Active", activeSessions: 238 },
      { id: "mail-gateway", name: "Email gateway", type: "Security Control", criticality: "HIGH", operationalStatus: "Healthy", securityState: "Suspicious", isolation: "Not isolated", logging: "Active", activeSessions: 0 },
      { id: "web-proxy", name: "Web proxy", type: "Security Control", criticality: "MEDIUM", operationalStatus: "Healthy", securityState: "Monitoring", isolation: "Not isolated", logging: "Active", activeSessions: 0 }
    ],
    services: [
      { id: "email", name: "Company email", status: "Healthy", businessImpact: "Low", health: 100 },
      { id: "signin", name: "Staff sign-in", status: "Healthy", businessImpact: "Low", health: 100 },
      { id: "payments", name: "Payments", status: "Healthy", businessImpact: "Low", health: 100 }
    ],
    users: [
      { username: "dana.wells", role: "Finance specialist", privilege: "supplier payments and customer invoices" },
      { username: "omar.reyes", role: "Sales manager", privilege: "standard user, signs in with a security key" },
      { username: "priya.nair", role: "Designer", privilege: "standard user" }
    ],
    groundTruth: {
      successfulExploit: true,
      dataExfiltrated: false,
      persistenceEstablished: true,
      recordsQueried: 64,
      attackerIPs: [ATTACKER, ATTACKER_2]
    },
    playerKnowledge: {
      initialFacts: [
        "Dana Wells typed a password into a page reached from an email",
        "Dana works in finance, on supplier payments and customer invoices",
        "The email reached more than one person"
      ],
      unknowns: [
        "Whether anyone signed in with the password",
        "What the attacker read or changed",
        "Whether the attacker has another way back in",
        "Who else typed a password"
      ]
    },
    objectives: [
      "Check the report against the email, web and sign-in logs",
      "Find what the attacker read, changed and sent",
      "Remove every way back into the account",
      "Find the other people who typed a password",
      "Decide who has to be told"
    ],
    tasks: [
      { id: "TASK-001", title: "Preserve the mailbox audit log", owner: "SOC Analyst", status: "Pending", priority: "High", phase: "Detection", dependencies: [], relatedEvidence: [] },
      { id: "TASK-002", title: "Trace the attacker's session", owner: "SOC Analyst", status: "Pending", priority: "High", phase: "Investigation", dependencies: [], relatedEvidence: ["E-103", "E-106"] },
      { id: "TASK-003", title: "Find everyone who used the fake page", owner: "SOC Analyst", status: "Pending", priority: "High", phase: "Investigation", dependencies: ["TASK-002"], relatedEvidence: ["E-102"] },
      { id: "TASK-004", title: "Hold changes to bank details", owner: "Incident Commander", status: "Pending", priority: "High", phase: "Containment", dependencies: ["TASK-002"], relatedEvidence: ["E-107"] },
      { id: "TASK-005", title: "Decide on notifications", owner: "Legal/Compliance", status: "Pending", priority: "High", phase: "Legal", dependencies: ["TASK-002"], relatedEvidence: ["E-106"] }
    ],
    evidence: [
      { id: "E-101", name: "Phishing email", type: "Email log", source: "mail-gateway", sourceLog: "EmailLogs", eventSelector: { event_id: "MAIL-5512" } },
      { id: "E-102", name: "Password form submitted", type: "Web log", source: "web-proxy", sourceLog: "ProxyLogs", eventSelector: { event_id: "WEB-7731" } },
      { id: "E-103", name: "Sign-in from the attacker's address", type: "Sign-in log", source: "idp-prod", sourceLog: "AuthLogs", eventSelector: { event_id: "SIGN-4410" } },
      { id: "E-104", name: "New MFA device", type: "Sign-in log", source: "idp-prod", sourceLog: "AuthLogs", eventSelector: { event_id: "SIGN-4418" } },
      { id: "E-105", name: "Inbox rule", type: "Mailbox audit", source: "mailbox-dana", sourceLog: "MailboxLogs", eventSelector: { event_id: "MBX-2203" } },
      { id: "E-106", name: "Supplier file opened", type: "Mailbox audit", source: "mailbox-dana", sourceLog: "MailboxLogs", eventSelector: { event_id: "MBX-2211" } },
      { id: "E-107", name: "Email sent to customers", type: "Email log", source: "mail-gateway", sourceLog: "EmailLogs", eventSelector: { event_id: "MAIL-5590" } },
      { id: "E-108", name: "Employee report", type: "Help desk record", source: "help-desk", sourceLog: "HelpDesk", eventSelector: { event_id: "HD-3107" } }
    ],
    hypotheses: [
      { id: "HYP-101", title: "The attacker signed in to Dana's account", status: "Possible", baseConfidence: 30, supportingEvidence: ["E-101", "E-102"], confirmingEvidence: ["E-103"], contradictions: [] },
      { id: "HYP-102", title: "The attacker set up a way to get back in", status: "Needs More Evidence", baseConfidence: 20, supportingEvidence: ["E-103", "E-105"], confirmingEvidence: ["E-104"], contradictions: [] },
      { id: "HYP-103", title: "The attacker kept a copy of the supplier file", status: "Possible", baseConfidence: 22, supportingEvidence: ["E-106"], confirmingEvidence: [], contradictions: ["The mailbox log records that a file was opened, not whether it was saved"] },
      { id: "HYP-104", title: "The attacker got into Omar's account", status: "Needs More Evidence", baseConfidence: 14, supportingEvidence: [], confirmingEvidence: [], contradictions: ["The sign-in for omar.reyes from 198.51.100.82 failed"] },
      { id: "HYP-105", title: "A customer has already paid the attacker", status: "Needs More Evidence", baseConfidence: 16, supportingEvidence: ["E-107"], confirmingEvidence: [], contradictions: ["No payment record is in the logs"] }
    ],
    expectedTechniques: [
      { id: "T1566.002", tactic: "Initial Access", technique: "Spearphishing Link", activity: "Email with a link to a fake sign-in page", evidence: ["E-101", "E-102"], telemetry: ["EmailLogs", "ProxyLogs"], response: "Remove the email from every mailbox" },
      { id: "T1078.004", tactic: "Initial Access", technique: "Cloud Accounts", activity: "Sign-in with Dana's password and code", evidence: ["E-103"], telemetry: ["AuthLogs"], response: "End sessions and reset the password" },
      { id: "T1098.005", tactic: "Persistence", technique: "Device Registration", activity: "New MFA device on Dana's account", evidence: ["E-104"], telemetry: ["AuthLogs"], response: "Remove the device" },
      { id: "T1564.008", tactic: "Stealth", technique: "Email Hiding Rules", activity: "Inbox rule that hides replies", evidence: ["E-105"], telemetry: ["MailboxLogs"], response: "Delete the rule" },
      { id: "T1114.002", tactic: "Collection", technique: "Remote Email Collection", activity: "Supplier file opened in the mailbox", evidence: ["E-106"], telemetry: ["MailboxLogs"], response: "Work out whose data the file holds" },
      { id: "T1657", tactic: "Impact", technique: "Financial Theft", activity: "Email with new bank details", evidence: ["E-107"], telemetry: ["EmailLogs"], response: "Phone the customers and hold payment changes" }
    ],
    detectionGaps: [
      { id: "GAP-101", title: "Downloads from mailboxes are not logged", impact: "Nobody can prove or rule out that the attacker kept the supplier file.", recommendation: "Turn on download logging for mailboxes and shared files." },
      { id: "GAP-102", title: "Most staff use codes for MFA", impact: "A fake page can pass a code on while it is still valid.", recommendation: "Give staff security keys, starting with finance and administrators." }
    ],
    // What the attacker does next while nobody stops them, and what each response changes.
    pressure: [
      { id: "attacker-session", after: 120, unless: ["lockout", "contain_account", "email_shutdown"], stage: "Collection", severity: "HIGH", title: "The attacker is still in the mailbox", message: `Dana's mailbox shows new activity from ${ATTACKER}. The session is still open.` },
      { id: "attacker-omar", after: 240, unless: ["victims_reset", "email_shutdown"], stage: "Credential Access", severity: "MEDIUM", title: "Another sign-in attempt", message: `Someone tried omar.reyes again from ${ATTACKER_2}. The sign-in failed.` }
    ],
    responses: {
      lockout: { stage: "Containment", assets: { "mailbox-dana": { securityState: "Contained", activeSessions: 0 } }, event: { id: "lockout", severity: "MEDIUM", title: "The attacker is locked out", message: "Dana's sessions, password, MFA device and inbox rule are all dealt with." } },
      victims_reset: { stage: "Containment", assets: { "idp-prod": { securityState: "Monitoring" } }, event: { id: "victims-reset", severity: "LOW", title: "Omar's password was reset", message: "The stolen password no longer works." } },
      contain_account: { stage: "Containment", services: { payments: { status: "On hold", businessImpact: "Medium", health: 88 } }, event: { id: "payments-hold", severity: "MEDIUM", title: "Payment changes on hold", message: "Finance won't change bank details until a phone call confirms them." } },
      password_only: { event: { id: "password-only", severity: "HIGH", title: "The attacker is still signed in", message: "The password is new, but the session that was already open still works." } },
      email_shutdown: { stage: "Containment", assets: { "mail-gateway": { operationalStatus: "Major Impact", isolation: "Isolated" } }, services: { email: { status: "Major Impact", businessImpact: "High", health: 30 } }, event: { id: "email-off", severity: "CRITICAL", title: "Company email is off", message: "The attacker can't use the mailbox. Neither can anyone else." } },
      account_restored: { stage: "Remediation", assets: { "mailbox-dana": { securityState: "Healthy", activeSessions: 1 }, "mail-gateway": { operationalStatus: "Healthy", isolation: "Not isolated", securityState: "Monitoring" }, "idp-prod": { securityState: "Monitoring" } }, services: { email: { status: "Healthy", businessImpact: "Low", health: 100 }, payments: { status: "Healthy", businessImpact: "Low", health: 100 } }, event: { id: "account-restored", severity: "LOW", title: "Dana's account is back", message: "Dana signs in with a security key. The account stays under watch." } }
    },
    queryHints: {
      empty: "No rows matched. Try a username, or search one word from the email.",
      attacker: "Recommended next step: look for the same address in AuthLogs, MailboxLogs and EmailLogs.",
      attackerSoft: "The same address may appear in more than one log.",
      other: "Recommended next step: follow one user from the email to the web page to the sign-in.",
      otherSoft: "Ask if this event fits the user's normal day."
    }
  };

  function createTelemetry(scenario, difficulty, seed, { seededRandom, pick, timestampAt }) {
    const random = seededRandom(`${scenario.seed}:${seed}:${difficulty.label}`);
    const rows = [];
    // Seconds from 09:08, where every scenario's clock starts.
    const at = time => { const [h, m, s] = time.split(":").map(Number); return (h * 60 + m - 548) * 60 + s; };
    const add = (event_id, time, source, hostname, event_type, extra) => rows.push({ event_id, timestamp: timestampAt(typeof time === "string" ? at(time) : time), source, hostname, event_type, severity: "LOW", ...extra });
    const mail = (id, time, extra) => add(id, time, "EmailLogs", "mail-gateway", "email_delivered", { src_ip: "192.0.2.25", action: "delivered", ...extra });
    const web = (id, time, username, uri, method, extra) => add(id, time, "ProxyLogs", "web-proxy", "page_visit", { username, src_ip: `10.20.7.${20 + username.length}`, uri, http_method: method, status_code: 200, action: "allowed", ...extra });
    const signIn = (id, time, username, src_ip, result, extra) => add(id, time, "AuthLogs", "idp-prod", "sign_in", { username, src_ip, result, country: "AL", mfa: "code accepted", device: "known laptop", ...extra });
    const box = (id, time, username, src_ip, event_type, extra) => add(id, time, "MailboxLogs", `mailbox-${username.split(".")[0]}`, event_type, { username, src_ip, ...extra });

    // ----- The attack -----
    const lure = { username: "", sender: "it-support@northstar-login.example", subject: "Your password expires today", link_domain: "northstar-login.example", link_age_days: 1, verdict: "no threat found", severity: "MEDIUM" };
    mail("MAIL-5512", "08:31:10", { ...lure, username: "dana.wells", evidenceId: "E-101", finding: "The email links to a domain that was one day old." });
    ["omar.reyes", "priya.nair", "lena.fox", "marc.ito"].forEach((username, index) => mail(`MAIL-${5513 + index}`, at("08:31:11") + index, { ...lure, username, attack: true }));
    const page = "https://northstar-login.example/sso";
    web("WEB-7728", "08:34:02", "dana.wells", page, "GET", { attack: true, severity: "MEDIUM" });
    web("WEB-7731", "08:34:41", "dana.wells", page, "POST", { evidenceId: "E-102", severity: "MEDIUM", finding: "Dana sent a form on the fake page, seconds before the sign-in from another address." });
    web("WEB-7734", "08:35:20", "priya.nair", page, "GET", { attack: true, severity: "MEDIUM" });
    web("WEB-7736", "08:35:48", "omar.reyes", page, "GET", { attack: true, severity: "MEDIUM" });
    web("WEB-7738", "08:36:09", "omar.reyes", page, "POST", { attack: true, severity: "MEDIUM" });
    const outside = { country: "NL", device: "unknown browser" };
    signIn("SIGN-4410", "08:34:58", "dana.wells", ATTACKER, "success", { ...outside, evidenceId: "E-103", severity: "HIGH", finding: "Someone signed in as Dana from an address Dana never uses." });
    signIn("SIGN-4415", "08:36:31", "omar.reyes", ATTACKER_2, "failed", { ...outside, mfa: "security key missing", severity: "MEDIUM", attack: true });
    add("SIGN-4418", "08:37:20", "AuthLogs", "idp-prod", "mfa_device_added", { username: "dana.wells", src_ip: ATTACKER, result: "success", country: "NL", device: "Authenticator on Pixel 7", severity: "HIGH", evidenceId: "E-104", finding: "A second MFA device was added to Dana's account from the attacker's address." });
    box("MBX-2203", "08:39:05", "dana.wells", ATTACKER, "inbox_rule_created", { rule: "if the subject has \"bank\" or \"password\", move to RSS Feeds", severity: "HIGH", evidenceId: "E-105", finding: "A new inbox rule hides emails about banks and passwords from Dana." });
    box("MBX-2211", "08:44:30", "dana.wells", ATTACKER, "file_opened", { file: "supplier-payments.xlsx", severity: "HIGH", evidenceId: "E-106", finding: "The attacker opened the supplier payments file." });
    add("MAIL-5590", "08:52:16", "EmailLogs", "mail-gateway", "email_sent", { username: "dana.wells", src_ip: ATTACKER, sender: "dana.wells@northstar.example", subject: "Our new bank details", recipients: 3, action: "sent", severity: "HIGH", evidenceId: "E-107", finding: "Three customers got new bank details from Dana's address." });
    add("HD-3107", "09:09:48", "HelpDesk", "help-desk", "user_report", { username: "dana.wells", src_ip: "n/a", ticket: "I typed my password on a page that looked like ours", severity: "MEDIUM", evidenceId: "E-108" });

    // ----- Events that look odd and are not part of it -----
    const decoy = (why, extra = {}) => ({ decoy: true, why, severity: "MEDIUM", ...extra });
    signIn("SIGN-4377", "08:12:40", "marc.ito", "198.51.100.140", "success", { country: "DE", ...decoy("Marc is on a work trip and signs in through the company VPN in Germany. The laptop is the usual one.") });
    add("SIGN-4391", "08:21:15", "AuthLogs", "idp-prod", "mfa_device_added", { username: "sam.oduya", src_ip: OFFICE, result: "success", country: "AL", device: "Authenticator on iPhone 15", ...decoy("Sam started this week. The help desk set up the phone from the office address.") });
    box("MBX-2188", "08:26:33", "lena.fox", OFFICE, "inbox_rule_created", { rule: "if the sender is news@design-weekly.example, move to Read later", ...decoy("Lena sorts a newsletter from the office. The rule hides nothing that matters.") });
    box("MBX-2240", "09:00:00", "archive.svc", "10.20.6.5", "mailbox_read", { items: 5200, ...decoy("This is the nightly archive job. It reads many mailboxes with its own account, from an internal server.") });
    mail("MAIL-5480", "08:05:12", { username: "dana.wells", sender: "it@northstar.example", subject: "Password rules are changing in October", link_domain: "intranet.northstar.example", link_age_days: 3100, verdict: "internal", ...decoy("This one is from the real IT team. It links to the intranet, a domain that is years old.") });
    mail("MAIL-5498", "08:24:02", { username: "lena.fox", sender: "news@design-weekly.example", subject: "This week in design", link_domain: "design-weekly.example", link_age_days: 1900, verdict: "bulk mail", ...decoy("Lena subscribed to this newsletter. Its domain is years old.") });
    signIn("SIGN-4402", "08:28:09", "dana.wells", OFFICE, "success", { decoy: true, why: "This is Dana's own sign-in: the office address and the known laptop." });
    web("WEB-7702", "08:29:30", "marc.ito", "https://spring-summit.example/tickets", "POST", decoy("Marc sent a form to buy an event ticket. The site has nothing to do with the fake page."));

    // ----- A normal morning -----
    const people = ["omar.reyes", "priya.nair", "lena.fox", "marc.ito", "sam.oduya", "ines.kola", "tom.becker", "ana.lind"];
    const sites = ["https://intranet.northstar.example/home", "https://news.example/today", "https://maps.example/route", "https://crm.northstar.example/leads"];
    const subjects = [["news@design-weekly.example", "This week in design", "design-weekly.example", 1900], ["hr@northstar.example", "Holiday calendar", "intranet.northstar.example", 3100], ["billing@office-supplies.example", "Your order has shipped", "office-supplies.example", 2400]];
    for (let index = 0; index < 390; index += 1) {
      const username = random() < 0.03 ? "dana.wells" : pick(random, people);
      const time = Math.floor(random() * 5400) - 5160;
      const kind = random();
      if (kind < 0.42) web(`WEB-${6000 + index}`, time, username, pick(random, sites), "GET");
      else if (kind < 0.64) { const [sender, subject, link_domain, link_age_days] = pick(random, subjects); mail(`MAIL-${4000 + index}`, time, { username, sender, subject, link_domain, link_age_days, verdict: "no threat found" }); }
      else if (kind < 0.82) signIn(`SIGN-${3000 + index}`, time, username, OFFICE, random() < 0.93 ? "success" : "failed");
      else box(`MBX-${1000 + index}`, time, username, OFFICE, "mailbox_read", { items: 1 + Math.floor(random() * 12) });
    }
    for (let index = 0; index < Math.round(60 * difficulty.falsePositiveRate); index += 1) signIn(`SIGN-${5000 + index}`, Math.floor(random() * 5000) - 5000, pick(random, people), "198.51.100.140", "failed", { country: "DE", severity: "MEDIUM", mfa: "not reached", decoy: false, why: "Someone mistyped a password on the company VPN. Nothing followed it." });
    if (difficulty.logCompleteness < 0.8) add("GAP-MBX-DL", "08:45:00", "DetectionGaps", "mailbox-dana", "log_gap", { username: "system", src_ip: "n/a", severity: "MEDIUM", summary: "Mailbox downloads are not logged" });
    return rows.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  }

  // How the log viewer words each event of this scenario, without judging it.
  const describe = {
    email_delivered: row => `Email "${row.subject}" from ${row.sender} to ${row.username}, link to ${row.link_domain}`,
    email_sent: row => `Email "${row.subject}" sent from ${row.sender} to ${row.recipients} outside addresses`,
    page_visit: row => `${row.username} ${row.http_method === "POST" ? "sent a form on" : "opened"} ${row.uri}`,
    sign_in: row => `Sign-in for ${row.username} from ${row.country} on ${row.device}, ${row.result}, MFA: ${row.mfa}`,
    mfa_device_added: row => `MFA device added for ${row.username}: ${row.device}`,
    inbox_rule_created: row => `Inbox rule for ${row.username}: ${row.rule}`,
    file_opened: row => `${row.username} opened ${row.file}`,
    mailbox_read: row => `${row.username} read ${Number(row.items).toLocaleString("en-US")} ${row.items === 1 ? "message" : "messages"}`,
    user_report: row => `${row.username} told the help desk: "${row.ticket}"`
  };

  return { definition, createTelemetry, describe };
})();
