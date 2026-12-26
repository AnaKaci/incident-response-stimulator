// What the ransomware exercise teaches: the answers student work is checked against, the ATT&CK
// techniques, and the real case it is compared with. Same shape as sql-injection-lesson.js.
const ransomwareLesson = {
  techniques: [
    ["T1133", "External Remote Services", "Initial Access"],
    ["T1021.001", "Remote Desktop Protocol", "Lateral Movement"],
    ["T1003.001", "LSASS Memory", "Credential Access"],
    ["T1078.002", "Domain Accounts", "Several tactics"],
    ["T1567.002", "Exfiltration to Cloud Storage", "Exfiltration"],
    ["T1053.005", "Scheduled Task", "Several tactics"],
    ["T1490", "Inhibit System Recovery", "Impact"],
    ["T1486", "Data Encrypted for Impact", "Impact"],
    ["T1566.002", "Spearphishing Link", "Initial Access"],
    ["none", "No technique fits", ""]
  ],
  tags: {
    "E-201": ["T1133", "The attacker got in through the company VPN, a service that is open to the internet."],
    "E-202": ["T1021.001", "The attacker moved from the VPN to the file server with remote desktop."],
    "E-203": ["T1003.001", "The tool read passwords from the memory of LSASS, the Windows process that handles sign-ins."],
    "E-204": ["T1078.002", "The attacker used a real domain administrator account with its real password."],
    "E-205": ["T1567.002", "The HR archive went to a file sharing site on the internet."],
    "E-206": ["T1053.005", "A scheduled task started the encryption on all servers at the same time."],
    "E-207": ["T1490", "The attacker deleted the backups so the company would have to pay."],
    "E-208": ["T1486", "The attacker encrypted the files to stop the company from working."]
  },
  hypotheses: {
    "HYP-201": [["Confirmed"], "The supplier account signed in from abroad at 01:12:20 without MFA. The address the VPN gave it then opened fs-01."],
    "HYP-202": [["Confirmed"], "Someone signed in to dc-01 as adm.kola from fs-01, minutes after passwords were read from memory there. The same account created the task and deleted the backups."],
    "HYP-203": [["Confirmed"], "The web log shows hr-archive.zip, 3.8 GB, leaving fs-01 for a file sharing site at 03:05:48."],
    "HYP-204": [["Unlikely", "Possible", "Needs More Evidence"], "The attacker's only large upload in the log is the HR archive. Traffic that bypasses the proxy is not logged, so you can't rule out a second copy."],
    "HYP-205": [["Confirmed", "Likely"], "The copy was finished at 22:00 and unplugged at 22:40. The attacker's first sign-in came at 01:12, more than two hours later."]
  },
  falseAlarms: {
    film: "Marketing uploaded its autumn film to the video host, as planned. It came from a laptop, not from a server.",
    certificate: "IT planned the certificate renewal for the mail server, and the change was approved on Monday.",
    retention: "The backup system deletes one expired set every night. The attacker deleted 14 sets by hand, three hours later."
  },
  dataLabels: [["name", "Name"], ["address", "Home address"], ["salary", "Salary data"], ["bank", "Bank account number"], ["special", "Health, religion or similar data"], ["password", "Password hash"], ["orders", "Customer orders"]],
  dataClasses: {
    name: [true, "The payroll files in the archive list names."],
    address: [true, "The staff contracts in the archive list home addresses."],
    salary: [true, "The payroll files in the archive list salaries."],
    bank: [true, "The payroll files in the archive list bank account numbers."],
    special: [true, "The archive holds sick notes. That is health data, which GDPR Article 9 protects more strictly."],
    password: [false, "The attacker used stolen passwords, but the HR archive holds none."],
    orders: [false, "Customer orders are on app-02. They were encrypted, and no record shows them being copied. Mark only what was in the archive."]
  },
  breachQuestions: {
    breach: {
      title: "Is this a personal data breach?",
      right: "copied",
      options: [
        ["locked", "No, ransomware only locks files", "GDPR Article 4(12) counts loss of data as a breach. Here the HR files were copied out as well."],
        ["restored", "Not if we can restore everything", "A restore brings the files back to you. The attacker still has the copy."],
        ["copied", "Yes, HR files were copied and locked", ""]
      ]
    },
    authority: {
      title: "What do you tell the data protection authority?",
      right: "required",
      options: [
        ["friday", "Wait and see if the files go online on Friday", "The 72 hours of GDPR Article 33 start when you become aware of the breach. They don't wait for the attacker."],
        ["required", "Notify within 72 hours of becoming aware", ""],
        ["pay", "Nothing, if paying makes them delete the copy", "You would only have a criminal's word for it. The breach has already happened."]
      ]
    },
    people: {
      title: "What do you tell the 312 current and former employees?",
      right: "tell",
      options: [
        ["tell", "Tell them now what was taken and what to watch for", ""],
        ["staff", "Tell current staff at a meeting", "The files go back years. The 72 former employees would never hear about it."],
        ["quiet", "Say nothing, so the attackers get no attention", "Salaries, bank details and sick notes are a high risk for people. GDPR Article 34 asks you to tell them without undue delay."]
      ]
    }
  },
  subjectNotification: "REQUIRED",
  decisionText: "Decision recorded. Notify the authority within 72 hours, and tell all 312 people without undue delay.",
  citations: {
    required: ["E-201", "E-205"],
    message: "Cite the record that shows the attacker getting in and the one that shows the files leaving.",
    unrelated: {
      "E-207": "E-207 shows that backups were deleted. It does not show anyone taking personal data."
    }
  },
  rationaleWords: [/\b(312|files?|archive|uploads?|records?|logs?|servers?|e-20\d)\b/, /\b(names?|address(es)?|salar(y|ies)|bank|health|sick|personal|payroll|hr)\b/, /\b(risks?|fraud|individuals?|people|employees|staff|cop(y|ied)|unauthori[sz]ed|attackers?|breach)\b/],
  // Which systems have to be disconnected: [disconnect it, name, what it does, why].
  systems: {
    "fs-01": [true, "fs-01", "File server", "The attacker worked on fs-01 from 01:31, and its files are encrypted."],
    "app-02": [true, "app-02", "Order system", "adm.kola signed in to app-02 at 02:51 from dc-01, and its files are encrypted."],
    "backup-01": [true, "backup-01", "Backup server", "The attacker signed in to backup-01 at 03:28 and deleted the backups."],
    "dc-01": [true, "dc-01", "Domain controller", "dc-01 looks healthy, but the attacker used it to reach the other servers and to plan the task."],
    "mail-01": [false, "mail-01", "Mail server", "The sign-in to mail-01 at 08:20 was Ines at the usual workstation. You need email to run the response."],
    "web-01": [false, "web-01", "Public website", "The only odd event on web-01 is the weekly scan."]
  },
  // The backup choice: [id, name, note, why it is wrong].
  backups: {
    right: "offline",
    options: [
      ["snapshot", "Snapshot on fs-01, today 06:00", "Loses almost three hours of work.", "It is the newest copy, but the attacker had been inside since 01:12. The task that starts the encryption is in it, and the snapshot was stored on a server they controlled."],
      ["nightly", "Backup on backup-01, today 00:15", "Loses about nine hours, most of them at night.", "It was made before the attack, but it was stored on backup-01. The attacker deleted all 14 sets there at 03:32."],
      ["offline", "Offline disk, yesterday 22:00", "Loses about eleven hours, most of them at night.", ""],
      ["monthly", "Offline disk, first of the month", "Loses weeks of work.", "It is safe, but it throws away weeks of orders for nothing. A newer copy is just as clean."]
    ]
  },
  // The order in which the servers come back: [id, label, why nothing else can come before it].
  restoreOrder: [
    ["dc-01", "dc-01, staff sign-in", "The other servers check every user with dc-01. Until it is rebuilt, nobody can sign in to them."],
    ["app-02", "app-02, orders", "Every hour without orders costs money. HR and Projects can work on paper for two days."],
    ["fs-01", "fs-01, shared files", ""]
  ],
  scoredRecords: [["E-201"], ["E-202", "E-203"], ["E-204"], ["E-205"], ["E-206"], ["E-207"], ["E-208"]],
  commanderScores: {
    "targeted containment": [100, "You kept the affected servers offline and the rest of the company running"],
    "full isolation": [65, "You stopped the spread, and all other work with it"],
    "block source IP only": [25, "The attacker still had administrator rights"],
    "continue monitoring": [0, "The encryption kept spreading"]
  },
  timeline: [
    ["01:12:20", "The attacker signed in to the VPN with a supplier's account. It had no MFA.", "T1133", "E-201"],
    ["01:31:05", "They opened a remote desktop on the file server.", "T1021.001", "E-202"],
    ["01:58:41", "They read passwords from memory. The endpoint tool noticed and only wrote it down.", "T1003.001", "E-203"],
    ["02:16:12", "They signed in to the domain controller as an administrator.", "T1078.002", "E-204"],
    ["03:05:48", "They uploaded 3.8 GB of HR files.", "T1567.002", "E-205"],
    ["03:20:10", "They planned a task for all servers.", "T1053.005", "E-206"],
    ["03:32:55", "They deleted every backup on the backup server.", "T1490", "E-207"],
    ["08:41:03", "The encryption started.", "T1486", "E-208"]
  ],
  timelineNote: "",
  hints: {
    search: ["Start with the server from the alert and look for who used it last night.", "Run search hostname=\"fs-01\" and look at the events after midnight."],
    firstRecord: ["The encryption is the end of the story. Any step before it counts.", "Look for a remote sign-in to fs-01 at 01:31, or the renamed files at 08:41."],
    keyRecords: ["You need the way in, the copied files and the encryption.", "VPNLogs shows the way in at 01:12. ProxyLogs shows an upload at 03:05. FileLogs shows the encryption at 08:41."],
    prepared: ["Ask how the encryption started everywhere at once, and why the backups are gone.", "Search username=\"adm.kola\". One event creates a task and another deletes backups."],
    isolate: ["A server can look healthy and still belong to the attacker. Follow the accounts.", "Run WindowsLogs | where event_type == \"remote_sign_in\" and check where adm.kola went during the night."],
    evict: ["List everything the attacker used to get in or stay in. Close all of it before you restore.", "Four things need work: the supplier account, the administrator passwords, the scheduled task and the missing MFA."],
    backup: ["Two questions decide it: was the copy made before the attacker came in, and could they reach it?", "The first sign-in was at 01:12 and the backups on backup-01 were deleted at 03:32. Run BackupLogs | sort timestamp asc."],
    order: ["Ask which server the others depend on.", "Sign-in comes first. After that, take the server that costs the most money while it is down."],
    techniques: ["Ask what each record shows: getting in, moving, stealing passwords, stealing files or breaking things.", "Deleting backups and encrypting files are two different techniques. Both belong to Impact."],
    verdicts: ["Give a firm verdict only where a record proves it. A missing log is a reason for doubt.", "Read \"Evidence for and against\" under each one. For the orders, ask what the web log can't see."],
    alerts: ["Compare who did it, from which machine and at what time with the attack.", "Open each alert and read the related events. A plan, an approval or a nightly routine explains a lot."],
    rule: ["The name of the ransomware changes every time. What does nearly every attacker do just before the encryption?", "Look for commands that remove ways to recover: delete shadows, shadowcopy delete, wbadmin delete, recoveryenabled no."],
    dataTypes: ["Mark only what was in the archive that left the company.", "Read the Personal Data record in the Evidence Center. It lists the folders in the archive."],
    breach: ["The attacker did two things to the HR files. A backup fixes only one of them.", "The files were copied, so it is a breach. The 72 hours are running, and sick notes and bank details make the risk high."],
    containment: ["Compare what each option takes away from the attacker with what it costs the company.", "The supplier account is only the front door. Turning off everything also stops email. Look for the option between them."],
    messages: ["Say only what the evidence supports today.", "Paying buys a promise. The offline copy is already in your safe."]
  },
  queryHelp: {
    steps: [
      ["Pick a log source", "BackupLogs"],
      ["Keep only some events", "VPNLogs | where result == \"failed\""],
      ["Combine conditions with and, or", "ProxyLogs | where megabytes > 1000 and username == \"lena.fox\""],
      ["Put the oldest first", "WindowsLogs | sort timestamp asc | take 10"],
      ["Count events by one field", "FileLogs | summarize count by hostname"],
      ["Look for text in every log", "search \"film\""]
    ],
    fields: [
      ["VPNLogs", "timestamp, username, src_ip, assigned_ip, country, mfa, result"],
      ["WindowsLogs", "timestamp, username, src_ip, hostname, event_type, method, task, runs_at, scope"],
      ["EndpointLogs", "timestamp, hostname, event_type, tool, command_line, action"],
      ["ProxyLogs", "timestamp, username, hostname, uri, file, megabytes"],
      ["BackupLogs", "timestamp, username, event_type, copy, covers, sets, reason"],
      ["FileLogs", "timestamp, username, hostname, event_type, files, extension, folder"]
    ],
    compare: "==, !=, contains, not contains, >, <, >=, <="
  },
  notEvidence(row) {
    if (row.event_type === "files_opened") return "Someone opened files in a department folder during the morning.";
    if (row.event_type === "file_upload") return "This is a small file going to a service the company uses.";
    if (row.event_type === "vpn_sign_in") return "This sign-in came from a usual address, and the account uses MFA.";
    if (row.event_type === "process_run") return "This is routine maintenance. The command removes nothing.";
    if (row.event_type === "backup_finished" || row.event_type === "disk_unplugged") return "This is a planned backup, not part of the attack. Remember it for the System Recovery page.";
    return "Nothing links this event to the attacker.";
  },
  // The detection exercise. Each command: [host, user, command, hour, is it an attack, note].
  detection: {
    noun: "command",
    lead: "Write a rule that catches ransomware while it prepares. Before they encrypt files, attackers run commands that remove shadow copies, backups and repair options. When you deploy the rule, it runs on commands it has never seen, where each false alarm costs 25 points.",
    about: "Write a rule that catches ransomware just before the encryption starts. Test it as often as you like on the practice log. Your score comes from new commands the rule has never seen, and each false alarm there costs 25 points.",
    placeholder: "EndpointLogs | where command_line contains \"...\"",
    columns: [["Server", "hostname"], ["User", "username"], ["Command", "command_line"], ["Hour", "hour"]],
    title: row => row.command_line,
    row: ([hostname, username, command_line, hour, attack, why], index) => ({ event_id: `CMD-${index + 1}`, source: "EndpointLogs", event_type: "process_run", hostname, username, command_line, hour, attack, why }),
    model: 'EndpointLogs | where command_line contains "delete shadows" or command_line contains "shadowcopy delete" or command_line contains "wbadmin delete" or command_line contains "recoveryenabled no"',
    modelWhy: "Each part names an action that removes a way to recover. The hour and the user are left out, because attackers use real accounts at any time. Someone still has to answer at night, since these commands often run shortly before the encryption.",
    practice: [
      ["fs-01", "adm.kola", "vssadmin delete shadows /all /quiet", 3, true, "It deletes every shadow copy, the quick way back to older files"],
      ["fs-01", "SYSTEM", "vssadmin list shadows", 2, false, "It only lists the copies"],
      ["backup-01", "backup.svc", "backup-agent delete --expired", 0, false, "The nightly clean-up of old backup sets"],
      ["app-02", "adm.kola", "bcdedit /set {default} recoveryenabled no", 3, true, "It turns off Windows repair at start-up"],
      ["app-02", "SYSTEM", "bcdedit /enum", 9, false, "It only shows the start-up settings"],
      ["mail-01", "it.deploy", "wbadmin start backup -allcritical", 23, false, "It makes a backup"],
      ["backup-01", "adm.kola", "wbadmin delete catalog -quiet", 3, true, "It deletes the list of backups"],
      ["web-01", "it.deploy", "git branch --delete shadow-theme", 14, false, "A developer removes an old branch of the website"],
      ["app-02", "adm.kola", "wmic shadowcopy delete", 3, true, "Another way to delete shadow copies"],
      ["fs-01", "adm.kola", "gpupdate /force", 3, false, "It reloads the policies. Admins run it all the time"],
      ["mail-01", "SYSTEM", "wmic os get lastbootuptime", 4, false, "It asks when the server started"]
    ],
    unseen: [
      ["ws-tom", "tom.becker", "vssadmin.exe Delete Shadows /For=C: /Oldest", 11, true, "It is daytime and a normal user, and it still deletes shadow copies"],
      ["db-03", "svc.sql", "wbadmin delete systemstatebackup -keepversions:0", 1, true, "It deletes the system backups and keeps none"],
      ["fs-01", "adm.kola", "vssadmin list shadowstorage", 3, false, "It only shows how much space the copies use"],
      ["mail-01", "backup.svc", "backup-agent delete --set 0713 --expired", 0, false, "The nightly clean-up"],
      ["dc-01", "adm.lind", "bcdedit.exe /set {current} RecoveryEnabled No", 22, true, "The same setting with other capital letters"],
      ["web-01", "it.deploy", "npm uninstall shadow-dom-tools", 15, false, "A developer removes a package"],
      ["backup-01", "backup.svc", "wbadmin get versions", 3, false, "It lists the backups"],
      ["app-02", "SYSTEM", "WMIC.exe shadowcopy delete /nointeractive", 4, true, "The same trick without questions"],
      ["fs-01", "it.deploy", "bcdedit /set {default} recoveryenabled yes", 10, false, "It turns repair on"],
      ["db-03", "svc.sql", "sqlcmd -Q \"delete from sessions where expired = 1\"", 2, false, "The database clears old sessions"]
    ]
  },
  realCase: {
    name: "Irish health service, 2021",
    short: "the Irish health service",
    heading: "Your exercise next to the real attack",
    lead: "Ransomware stopped the computers of Ireland's health service. Compare how the attack was noticed, and how long it took to come back.",
    intro: "On 14 May 2021, attackers ran the Conti ransomware inside the Health Service Executive (HSE), which runs Ireland's public health service. Hospital staff went back to pen and paper. The HSE says it did not pay.",
    timeline: [
      ["18 March 2021", "The first workstation was infected."],
      ["7 May 2021", "The attackers reached the servers. Antivirus found Cobalt Strike, a tool ransomware groups often use, on six of them. The alerts were not followed up properly."],
      ["13 May 2021", "The antivirus provider wrote to the security team about threats nobody had dealt with. Beaumont Hospital and the Department of Health stopped the attack on their own networks."],
      ["14 May 2021", "The ransomware ran. The HSE shut down all its systems."],
      ["21 May 2021", "The attackers posted a link to a decryption tool. A security company tested it and built its own version before the HSE used it."],
      ["21 September 2021", "All servers were decrypted and 99% of applications were back, 130 days after the attack."]
    ],
    compare: [
      ["Warnings", "The endpoint tool saw password theft at 01:58 and didn't block it", "Antivirus alerts from 7 May were not followed up properly"],
      ["Time inside", "Seven and a half hours", "Eight weeks"],
      ["Damage", "Three servers", "80% of the IT environment, as HSE management reported"],
      ["Backups", "One offline copy was out of reach", "Mainly disks and tapes. Restoring from them would have taken much longer than decrypting"],
      ["Containment", "Four servers disconnected", "The whole network shut down"],
      ["Ransom", "Up to your Incident Commander", "Almost $20 million demanded. The HSE says it did not pay"]
    ],
    lessons: [
      ["Act on early alerts", "The HSE had alerts a week before the encryption. Two organisations that acted on theirs stopped the attack."],
      ["Practise the restore", "An internal audit warned in 2019 that the HSE had no standard way to manage backup and recovery."],
      ["Know what you run", "The HSE lost time because it had no up-to-date list of its applications."]
    ],
    techniques: ["T1486", "T1490"],
    sources: [
      ["Irish State auditor: financial impact of the cyber attack", "https://www.audit.gov.ie/en/find-report/publications/2022/12-financial-impact-of-cyber-security-attack.pdf"],
      ["US health department: lessons from the HSE attack", "https://www.aha.org/system/files/media/file/2022/02/hhs-ocio-hc3-tlp-white-threat-brief-lessons-learned-from-the-hse-attack-2-3-22.pdf"],
      ["CISA: ransomware guide", "https://www.cisa.gov/stopransomware/ransomware-guide"]
    ]
  }
};
