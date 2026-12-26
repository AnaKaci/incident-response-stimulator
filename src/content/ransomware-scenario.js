// The ransomware incident: its systems, hypotheses and logs.
// Loaded before src/engine/scenario-engine.js, which finds it in window.ScenarioPacks.
window.ScenarioPacks = window.ScenarioPacks || {};
window.ScenarioPacks["ransomware-ad"] = (function ransomwareScenario() {
  const OUTSIDE = "203.0.113.77";
  const VPN_ADDRESS = "10.30.0.44";
  const FS = "10.20.1.11";
  const DC = "10.20.1.5";

  const definition = {
    id: "ransomware-ad",
    incidentId: "INC-2026-0903",
    title: "Ransomware / Backup Recovery",
    description: "Three servers were encrypted overnight and a ransom note asks for money. Find out how the attacker got in, throw them out and bring the company back from a backup you can trust.",
    difficulty: "Intermediate",
    category: "Endpoint and Identity Compromise",
    complexity: "4 phase investigation",
    environment: "VPN, Windows servers, domain controller, backup server",
    availableRoles: ["SOC Analyst", "Incident Commander", "Legal/Compliance"],
    referenceImplementation: true,
    seed: "ransomware-2026-0903",
    startStage: "Impact",
    initialAlerts: [
      { id: "ALERT-FS-0841", source: "FileLogs", title: "Thousands of files renamed", severity: "HIGH", asset: "fs-01", summary: "Files on fs-01, app-02 and backup-01 now end in .locked" }
    ],
    assets: [
      { id: "fs-01", name: "fs-01", type: "File server", criticality: "HIGH", operationalStatus: "Down", securityState: "Encrypted", isolation: "Not isolated", logging: "Active", activeSessions: 2 },
      { id: "app-02", name: "app-02", type: "Order system", criticality: "CRITICAL", operationalStatus: "Down", securityState: "Encrypted", isolation: "Not isolated", logging: "Active", activeSessions: 1 },
      { id: "backup-01", name: "backup-01", type: "Backup server", criticality: "CRITICAL", operationalStatus: "Down", securityState: "Encrypted", isolation: "Not isolated", logging: "Active", activeSessions: 1 },
      { id: "dc-01", name: "dc-01", type: "Domain controller", criticality: "CRITICAL", operationalStatus: "Healthy", securityState: "Under Investigation", isolation: "Not isolated", logging: "Active", activeSessions: 214 },
      { id: "mail-01", name: "mail-01", type: "Mail server", criticality: "HIGH", operationalStatus: "Healthy", securityState: "Monitoring", isolation: "Not isolated", logging: "Active", activeSessions: 198 },
      { id: "web-01", name: "web-01", type: "Public website", criticality: "MEDIUM", operationalStatus: "Healthy", securityState: "Monitoring", isolation: "Not isolated", logging: "Active", activeSessions: 57 }
    ],
    services: [
      { id: "orders", name: "Orders", status: "Down", businessImpact: "High", health: 30 },
      { id: "files", name: "Shared files", status: "Down", businessImpact: "High", health: 30 },
      { id: "signin", name: "Staff sign-in", status: "Healthy", businessImpact: "Low", health: 100 },
      { id: "email", name: "Company email", status: "Healthy", businessImpact: "Low", health: 100 }
    ],
    users: [
      { username: "vendor.hvac", role: "Air conditioning supplier", privilege: "VPN and fs-01, no MFA" },
      { username: "adm.kola", role: "Ines Kola's administrator account", privilege: "domain administrator" }
    ],
    groundTruth: {
      successfulExploit: true,
      dataExfiltrated: true,
      persistenceEstablished: true,
      recordsQueried: 312,
      attackerIPs: [OUTSIDE, VPN_ADDRESS]
    },
    playerKnowledge: {
      initialFacts: [
        "Files on fs-01, app-02 and backup-01 can't be opened",
        "Each folder has a ransom note",
        "Orders have stopped"
      ],
      unknowns: [
        "How the attacker got in, and when",
        "Which other systems they used",
        "Whether they copied data before they encrypted it",
        "Which backup is safe to use"
      ]
    },
    objectives: [
      "Trace the attack back to the first sign-in",
      "Disconnect every system the attacker used",
      "Remove the attacker's access before you restore anything",
      "Pick a backup from before the attack that they couldn't reach",
      "Decide who has to be told about the stolen files"
    ],
    tasks: [
      { id: "TASK-001", title: "Disconnect the affected servers", owner: "SOC Analyst", status: "Pending", priority: "High", phase: "Containment", dependencies: [], relatedEvidence: ["E-208"] },
      { id: "TASK-002", title: "Find the first sign-in", owner: "SOC Analyst", status: "Pending", priority: "High", phase: "Investigation", dependencies: [], relatedEvidence: ["E-201", "E-202"] },
      { id: "TASK-003", title: "Check which backups survived", owner: "SOC Analyst", status: "Pending", priority: "High", phase: "Recovery", dependencies: ["TASK-002"], relatedEvidence: ["E-207"] },
      { id: "TASK-004", title: "Decide what comes back first", owner: "Incident Commander", status: "Pending", priority: "High", phase: "Recovery", dependencies: ["TASK-003"], relatedEvidence: [] },
      { id: "TASK-005", title: "Decide on notifications", owner: "Legal/Compliance", status: "Pending", priority: "High", phase: "Legal", dependencies: ["TASK-002"], relatedEvidence: ["E-205"] }
    ],
    evidence: [
      { id: "E-201", name: "Supplier VPN sign-in", type: "VPN log", source: "vpn-gw", sourceLog: "VPNLogs", eventSelector: { event_id: "VPN-0112" } },
      { id: "E-202", name: "Remote desktop to fs-01", type: "Windows log", source: "fs-01", sourceLog: "WindowsLogs", eventSelector: { event_id: "WIN-2031" } },
      { id: "E-203", name: "Password theft tool", type: "Endpoint log", source: "fs-01", sourceLog: "EndpointLogs", eventSelector: { event_id: "EDR-0771" } },
      { id: "E-204", name: "Administrator sign-in to dc-01", type: "Windows log", source: "dc-01", sourceLog: "WindowsLogs", eventSelector: { event_id: "WIN-2044" } },
      { id: "E-205", name: "Archive uploaded", type: "Web log", source: "fs-01", sourceLog: "ProxyLogs", eventSelector: { event_id: "WEB-3305" } },
      { id: "E-206", name: "Scheduled task", type: "Windows log", source: "dc-01", sourceLog: "WindowsLogs", eventSelector: { event_id: "WIN-2058" } },
      { id: "E-207", name: "Backups deleted", type: "Backup log", source: "backup-01", sourceLog: "BackupLogs", eventSelector: { event_id: "BKP-0914" } },
      { id: "E-208", name: "Files encrypted", type: "File log", source: "fs-01", sourceLog: "FileLogs", eventSelector: { event_id: "FILE-8841" } }
    ],
    hypotheses: [
      { id: "HYP-201", title: "The attacker came in through the supplier's VPN account", status: "Possible", baseConfidence: 26, supportingEvidence: ["E-202"], confirmingEvidence: ["E-201"], contradictions: [] },
      { id: "HYP-202", title: "The attacker controls a domain administrator account", status: "Needs More Evidence", baseConfidence: 22, supportingEvidence: ["E-203", "E-206"], confirmingEvidence: ["E-204"], contradictions: [] },
      { id: "HYP-203", title: "HR files were copied out before the encryption", status: "Possible", baseConfidence: 20, supportingEvidence: ["E-202"], confirmingEvidence: ["E-205"], contradictions: [] },
      { id: "HYP-204", title: "Customer orders were copied out too", status: "Needs More Evidence", baseConfidence: 14, supportingEvidence: [], confirmingEvidence: [], contradictions: ["The web log shows one large upload by the attacker, and it came from fs-01", "Connections that bypass the proxy are not logged"] },
      { id: "HYP-205", title: "The offline copy from last night is safe to use", status: "Needs More Evidence", baseConfidence: 24, supportingEvidence: ["E-201", "E-207"], confirmingEvidence: [], contradictions: [] }
    ],
    expectedTechniques: [
      { id: "T1133", tactic: "Initial Access", technique: "External Remote Services", activity: "VPN sign-in with a supplier account that has no MFA", evidence: ["E-201"], telemetry: ["VPNLogs"], response: "Disable the account and require MFA" },
      { id: "T1021.001", tactic: "Lateral Movement", technique: "Remote Desktop Protocol", activity: "Remote desktop from the VPN to fs-01", evidence: ["E-202"], telemetry: ["WindowsLogs"], response: "Disconnect the server" },
      { id: "T1003.001", tactic: "Credential Access", technique: "LSASS Memory", activity: "Passwords read from memory on fs-01", evidence: ["E-203"], telemetry: ["EndpointLogs"], response: "Reset administrator passwords" },
      { id: "T1078.002", tactic: "Privilege Escalation", technique: "Domain Accounts", activity: "Sign-in to dc-01 as adm.kola", evidence: ["E-204"], telemetry: ["WindowsLogs"], response: "Reset administrator passwords" },
      { id: "T1567.002", tactic: "Exfiltration", technique: "Exfiltration to Cloud Storage", activity: "HR archive uploaded to a file sharing site", evidence: ["E-205"], telemetry: ["ProxyLogs"], response: "Work out whose data it holds" },
      { id: "T1053.005", tactic: "Execution", technique: "Scheduled Task", activity: "Task that starts the encryption at 08:40", evidence: ["E-206"], telemetry: ["WindowsLogs"], response: "Delete the task everywhere" },
      { id: "T1490", tactic: "Impact", technique: "Inhibit System Recovery", activity: "Backups on backup-01 deleted", evidence: ["E-207"], telemetry: ["BackupLogs"], response: "Use a copy the attacker couldn't reach" },
      { id: "T1486", tactic: "Impact", technique: "Data Encrypted for Impact", activity: "Files encrypted on three servers", evidence: ["E-208"], telemetry: ["FileLogs"], response: "Rebuild and restore" }
    ],
    detectionGaps: [
      { id: "GAP-201", title: "The endpoint tool only watches on servers", impact: "It saw the password theft at 01:58 and did not block it. Nobody looked until morning.", recommendation: "Turn on blocking, and have someone answer alerts at night." },
      { id: "GAP-202", title: "Traffic that bypasses the proxy is not logged", impact: "You can prove one upload. You can't prove there was no other.", recommendation: "Log all outgoing connections from servers." }
    ],
    // What happens while nobody acts, and what each response changes.
    pressure: [
      { id: "spread", after: 120, unless: ["isolate_systems", "contain_servers", "network_shutdown"], stage: "Impact", severity: "HIGH", title: "The encryption is spreading", message: "Two office laptops now show .locked files. The servers are still connected." },
      { id: "extortion", after: 250, unless: [], stage: "Impact", severity: "MEDIUM", title: "The attackers are pushing", message: "A new note says stolen files will go online on Friday." }
    ],
    responses: {
      isolate_systems: { stage: "Containment", assets: { "fs-01": { isolation: "Isolated", activeSessions: 0 }, "app-02": { isolation: "Isolated", activeSessions: 0 }, "backup-01": { isolation: "Isolated", activeSessions: 0 }, "dc-01": { isolation: "Isolated", activeSessions: 0 } }, services: { signin: { status: "Limited", businessImpact: "Medium", health: 60 } }, event: { id: "isolated", severity: "MEDIUM", title: "Four servers are disconnected", message: "They stay switched on, so the evidence in memory is still there." } },
      evict: { stage: "Containment", assets: { "dc-01": { securityState: "Contained" } }, event: { id: "evicted", severity: "MEDIUM", title: "The attacker is locked out", message: "The supplier account, the stolen passwords and the scheduled task no longer work." } },
      contain_servers: { stage: "Containment", event: { id: "contain-servers", severity: "MEDIUM", title: "Recovery plan approved", message: "The affected servers stay disconnected. Email and the website keep running." } },
      supplier_only: { event: { id: "supplier-only", severity: "HIGH", title: "The attacker still has administrator rights", message: "The supplier account is off. The attacker has not needed it since 02:16." } },
      network_shutdown: { stage: "Containment", assets: { "mail-01": { operationalStatus: "Down", isolation: "Isolated" }, "web-01": { operationalStatus: "Down", isolation: "Isolated" } }, services: { email: { status: "Down", businessImpact: "High", health: 10 }, signin: { status: "Down", businessImpact: "High", health: 10 } }, event: { id: "network-off", severity: "CRITICAL", title: "The whole network is off", message: "The encryption can't spread. Email, sign-in and the website are gone too." } },
      systems_restored: {
        stage: "Remediation",
        assets: Object.fromEntries(["fs-01", "app-02", "backup-01", "dc-01", "mail-01", "web-01"].map(id => [id, { operationalStatus: "Healthy", securityState: "Monitoring", isolation: "Not isolated" }])),
        services: Object.fromEntries(["orders", "files", "signin", "email"].map(id => [id, { status: "Healthy", businessImpact: "Low", health: 100 }])),
        event: { id: "restored", severity: "LOW", title: "The servers are back", message: "They were rebuilt and run on the data from the offline copy." }
      }
    },
    queryHints: {
      empty: "No rows matched. Try a server name, or search one word from the alert.",
      attacker: "Recommended next step: go back in time. Search for this address in VPNLogs and WindowsLogs.",
      attackerSoft: "Look for the earliest event from the same address.",
      other: "Recommended next step: follow one account from server to server.",
      otherSoft: "Ask if this event fits the person and the time of night."
    }
  };

  function createTelemetry(scenario, difficulty, seed, { seededRandom, pick, timestampAt }) {
    const random = seededRandom(`${scenario.seed}:${seed}:${difficulty.label}`);
    const rows = [];
    // Seconds from 09:08, where every scenario's clock starts. "-1 22:00:00" is the evening before.
    const at = text => {
      const [time, day] = text.split(" ").reverse();
      const [h, m, s] = time.split(":").map(Number);
      return (h * 60 + m - 548) * 60 + s + Number(day || 0) * 86400;
    };
    const add = (event_id, time, source, hostname, event_type, extra) => rows.push({ event_id, timestamp: timestampAt(typeof time === "string" ? at(time) : time), source, hostname, event_type, severity: "LOW", ...extra });
    const vpn = (id, time, username, src_ip, extra) => add(id, time, "VPNLogs", "vpn-gw", "vpn_sign_in", { username, src_ip, result: "success", mfa: "passed", country: "AL", ...extra });
    const remote = (id, time, hostname, username, src_ip, extra) => add(id, time, "WindowsLogs", hostname, "remote_sign_in", { username, src_ip, method: "remote desktop", result: "success", ...extra });
    const task = (id, time, hostname, username, src_ip, extra) => add(id, time, "WindowsLogs", hostname, "task_created", { username, src_ip, ...extra });
    const upload = (id, time, hostname, username, src_ip, extra) => add(id, time, "ProxyLogs", hostname, "file_upload", { username, src_ip, http_method: "POST", action: "allowed", ...extra });
    const backup = (id, time, event_type, extra) => add(id, time, "BackupLogs", "backup-01", event_type, { username: "backup.svc", src_ip: "10.20.1.20", ...extra });
    const locked = (id, time, hostname, src_ip, files, extra) => add(id, time, "FileLogs", hostname, "files_renamed", { username: "SYSTEM", src_ip, files, extension: ".locked", severity: "HIGH", ...extra });

    // ----- The attack, from the first sign-in to the ransom note -----
    vpn("VPN-0112", "01:12:20", "vendor.hvac", OUTSIDE, { mfa: "not set up", country: "NL", assigned_ip: VPN_ADDRESS, severity: "MEDIUM", evidenceId: "E-201", finding: "A supplier account signed in to the VPN at night, from abroad and without MFA." });
    remote("WIN-2031", "01:31:05", "fs-01", "vendor.hvac", VPN_ADDRESS, { severity: "MEDIUM", evidenceId: "E-202", finding: "The supplier account opened a remote desktop on the file server." });
    add("EDR-0771", "01:58:41", "EndpointLogs", "fs-01", "tool_detected", { username: "vendor.hvac", src_ip: VPN_ADDRESS, tool: "a tool that reads passwords from memory", action: "logged, not blocked", severity: "HIGH", evidenceId: "E-203", finding: "The endpoint tool saw password theft on fs-01 and did not block it." });
    remote("WIN-2044", "02:16:12", "dc-01", "adm.kola", FS, { severity: "HIGH", evidenceId: "E-204", finding: "An administrator account signed in to the domain controller from the file server." });
    remote("WIN-2049", "02:51:30", "app-02", "adm.kola", DC, { severity: "MEDIUM", attack: true });
    upload("WEB-3305", "03:05:48", "fs-01", "adm.kola", FS, { uri: "https://files-drop.example/upload", file: "hr-archive.zip", megabytes: 3800, severity: "HIGH", evidenceId: "E-205", finding: "The file server sent a 3.8 GB archive of HR files to a file sharing site." });
    task("WIN-2058", "03:20:10", "dc-01", "adm.kola", FS, { task: "SysUpdate", runs_at: "08:40", scope: "all servers", severity: "HIGH", evidenceId: "E-206", finding: "A task was planned for all servers at 08:40, a minute before the encryption." });
    remote("WIN-2063", "03:28:02", "backup-01", "adm.kola", DC, { severity: "MEDIUM", attack: true });
    backup("BKP-0914", "03:32:55", "backup_deleted", { username: "adm.kola", src_ip: DC, sets: 14, reason: "deleted by hand", severity: "HIGH", evidenceId: "E-207", finding: "Every backup stored on backup-01 was deleted by hand." });
    locked("FILE-8841", "08:41:03", "fs-01", FS, 48210, { evidenceId: "E-208", finding: "The encryption started on fs-01 at 08:41." });
    locked("FILE-8842", "08:41:20", "app-02", "10.20.1.12", 9127, { attack: true });
    locked("FILE-8843", "08:41:44", "backup-01", "10.20.1.20", 611, { attack: true });

    // ----- What the backup log says about each copy -----
    backup("BKP-0890", "-1 22:00:00", "backup_finished", { copy: "offline disk", covers: "all servers" });
    backup("BKP-0891", "-1 22:40:00", "disk_unplugged", { copy: "offline disk" });
    backup("BKP-0902", "00:15:00", "backup_finished", { copy: "disk on backup-01", covers: "all servers" });
    backup("BKP-0920", "06:00:00", "backup_finished", { copy: "snapshot on fs-01", covers: "all servers" });

    // ----- Events that look odd and are not part of it -----
    const decoy = (why, extra = {}) => ({ decoy: true, why, severity: "MEDIUM", ...extra });
    backup("BKP-0905", "00:30:00", "backup_deleted", { sets: 1, reason: "older than 30 days", ...decoy("The backup system deletes one expired set every night. This one was 31 days old.") });
    remote("WIN-2070", "04:00:00", "web-01", "scan.svc", "10.20.6.9", { method: "scan account", ...decoy("This is the weekly vulnerability scan. It runs from its own server with its own account.") });
    task("WIN-2079", "07:10:22", "mail-01", "it.deploy", "10.20.9.2", { task: "MailCertRenewal", runs_at: "23:00", scope: "mail-01", ...decoy("IT renews the certificate of the mail server tonight. The change was approved on Monday.") });
    remote("WIN-2084", "08:20:15", "mail-01", "adm.kola", "10.20.9.4", decoy("This is Ines Kola's own sign-in, from the usual admin workstation during office hours."));
    upload("WEB-3390", "08:15:09", "ws-lena", "lena.fox", "10.20.7.28", { uri: "https://video-host.example/upload", file: "autumn-film.mp4", megabytes: 2100, ...decoy("Marketing uploads its autumn film to the video host. It is on their calendar.") });
    vpn("VPN-0750", "07:50:44", "marc.ito", "198.51.100.140", { country: "DE", ...decoy("Marc is on a work trip and passed the MFA check on the usual laptop.") });

    // ----- A normal night and morning -----
    const people = ["omar.reyes", "priya.nair", "lena.fox", "marc.ito", "sam.oduya", "dana.wells", "tom.becker", "ana.lind"];
    const servers = ["fs-01", "app-02", "mail-01", "web-01"];
    const commands = ["backup-agent --status", "vssadmin list shadows", "gpupdate /force", "sfc /verifyonly", "defrag C: /A"];
    for (let index = 0; index < 390; index += 1) {
      const username = pick(random, people);
      const address = `10.20.7.${20 + username.length}`;
      const morning = -1700 - Math.floor(random() * 5400);
      const kind = random();
      if (kind < 0.3) add(`FILE-${2000 + index}`, morning, "FileLogs", "fs-01", "files_opened", { username, src_ip: address, files: 1 + Math.floor(random() * 9), folder: pick(random, ["Sales", "Projects", "Templates"]) });
      else if (kind < 0.55) upload(`WEB-${1000 + index}`, morning, `ws-${username.split(".")[0]}`, username, address, { uri: pick(random, ["https://crm.northstar.example/files", "https://printer.example/jobs"]), file: "document.pdf", megabytes: 1 + Math.floor(random() * 14) });
      else if (kind < 0.75) vpn(`VPN-${2000 + index}`, morning, username, `192.0.2.${40 + username.length}`, random() < 0.94 ? {} : { result: "failed", mfa: "wrong code" });
      else add(`EDR-${2000 + index}`, -1700 - Math.floor(random() * 30000), "EndpointLogs", pick(random, servers), "process_run", { username: "SYSTEM", src_ip: "n/a", command_line: pick(random, commands) });
    }
    for (let index = 0; index < Math.round(60 * difficulty.falsePositiveRate); index += 1) vpn(`VPN-${5000 + index}`, -Math.floor(random() * 28000), pick(random, people), "198.51.100.140", { result: "failed", country: "DE", severity: "MEDIUM", mfa: "not reached", why: "Someone mistyped a password on the company VPN. Nothing followed it." });
    if (difficulty.logCompleteness < 0.8) add("GAP-FW-01", "04:00:00", "DetectionGaps", "fw-01", "log_gap", { username: "system", src_ip: "n/a", severity: "MEDIUM", summary: "Connections that bypass the proxy are not logged" });
    return rows.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
  }

  // How the log viewer words each event of this scenario, without judging it.
  const size = megabytes => megabytes >= 1000 ? `${(megabytes / 1000).toFixed(1)} GB` : `${megabytes} MB`;
  const describe = {
    vpn_sign_in: row => `VPN sign-in for ${row.username} from ${row.country}, ${row.result}, MFA: ${row.mfa}${row.assigned_ip ? `, given address ${row.assigned_ip}` : ""}`,
    remote_sign_in: row => `${row.username} signed in to ${row.hostname} by ${row.method} from ${row.src_ip}`,
    tool_detected: row => `Endpoint tool on ${row.hostname} found ${row.tool}, ${row.action}`,
    process_run: row => `${row.hostname} ran ${row.command_line}`,
    task_created: row => `${row.username} created the task ${row.task} for ${row.scope}, runs at ${row.runs_at}`,
    file_upload: row => `${row.username} uploaded ${row.file} (${size(row.megabytes)}) from ${row.hostname} to ${row.uri}`,
    backup_finished: row => `Backup finished: ${row.covers} to ${row.copy}`,
    disk_unplugged: () => "Offline disk unplugged and put in the safe",
    backup_deleted: row => `${row.username} deleted ${row.sets} ${row.sets === 1 ? "backup set" : "backup sets"}, ${row.reason}`,
    files_renamed: row => `${Number(row.files).toLocaleString("en-US")} files on ${row.hostname} renamed to ${row.extension}`,
    files_opened: row => `${row.username} opened ${row.files} ${row.files === 1 ? "file" : "files"} in ${row.folder}`
  };

  return { definition, createTelemetry, describe };
})();
