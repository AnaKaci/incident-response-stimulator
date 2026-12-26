// What the SQL injection exercise teaches: the answers student work is checked against,
// the ATT&CK techniques, and the real case it is compared with. Loaded before src/app.js.
// Answers are shown only after a wrong attempt, or in the debrief once the incident is closed.
const sqlInjectionLesson = {
  // [ATT&CK ID, name, tactic]. "none" is a real answer: not every record shows attacker behaviour.
  techniques: [
    ["T1595", "Active Scanning", "Reconnaissance"],
    ["T1190", "Exploit Public-Facing Application", "Initial Access"],
    ["T1505.003", "Web Shell", "Persistence"],
    ["T1078", "Valid Accounts", "Several tactics"],
    ["T1110", "Brute Force", "Credential Access"],
    ["T1213.006", "Databases", "Collection"],
    ["T1041", "Exfiltration Over C2 Channel", "Exfiltration"],
    ["none", "No technique fits", ""]
  ],
  tags: {
    "E-001": ["none", "This is a normal lookup. It gives you a baseline to compare the attack with."],
    "E-002": ["none", "This is another customer's normal lookup, from a different address."],
    "E-003": ["T1190", "The attacker used a flaw in a website anyone can reach to change its database query."],
    "E-004": ["T1190", "The WAF recognised the same exploit attempt. Two records can show one technique."],
    "E-005": ["T1213.006", "The attacker used the query to read 247 rows from the users table."],
    "E-006": ["T1110", "The login failed, so it is an attempt to guess or crack a password. Valid Accounts needs a login that worked."],
    "E-007": ["none", "A customer complaint shows impact. It says nothing about how the attacker worked."],
    "E-008": ["none", "Customer complaints show impact. They say nothing about how the attacker worked."]
  },
  // Verdicts the evidence can carry; the first one is the best answer.
  hypotheses: {
    "HYP-001": [["Confirmed"], "The payload got a 200 response of 48 KB, and the database logged the read 76 seconds later."],
    "HYP-002": [["Confirmed"], "The database audit records 247 rows read from the users table."],
    "HYP-003": [["Possible", "Likely", "Needs More Evidence"], "The attacker received a 48 KB response, but nobody kept its contents and outbound traffic from the database was not logged. You can suspect it. You can't confirm it or rule it out."],
    "HYP-004": [["Unlikely", "Needs More Evidence"], "The only admin login from the attacker's address failed. An attempt is not a compromise."],
    "HYP-005": [["Unlikely", "Rejected"], "The requests came from an outside address, and no record points to an employee."]
  },
  falseAlarms: {
    travel: "The login came from a new VPN exit and had no customer portal session or database activity.",
    powershell: "A signed inventory script ran during an approved IT change window.",
    dns: "The laptop was loading an ad campaign's tracking domain and had no access to the portal."
  },
  // Personal data the evidence supports, and why the rest is not in scope.
  dataClasses: {
    name: [true, "Customers reported seeing another customer's profile (E-008)."],
    email: [true, "The payload selected the email column (E-003)."],
    password: [true, "The payload selected the password_hash column (E-003)."],
    phone: [false, "No record shows the attacker reading phone numbers."],
    payment: [false, "The portal database does not store payment data."],
    auth: [false, "No record shows session tokens or MFA secrets being read."],
    special: [false, "The portal holds no health, religion or similar data."]
  },
  breachQuestions: {
    breach: {
      title: "Is this a personal data breach?",
      right: "confirmed",
      options: [
        ["exfil", "Not until we prove the data left the company", "Access is enough. GDPR Article 4(12) counts unauthorised access to personal data as a breach."],
        ["confirmed", "Yes, someone read personal data without permission", ""],
        ["incident", "No, this is only a security incident", "The database audit shows personal data was read without permission, which makes it a breach too."]
      ]
    },
    authority: {
      title: "What do you tell the data protection authority?",
      right: "required",
      options: [
        ["none", "Nothing, the flaw is being fixed", "A fix does not remove the risk to people whose email and password hash were read."],
        ["wait", "Wait until the final report is ready", "GDPR Article 33 gives you 72 hours from becoming aware. You can send missing details later."],
        ["required", "Notify within 72 hours of becoming aware", ""]
      ]
    }
  },
  subjectNotification: "PENDING",
  decisionText: "Decision recorded. Notify the authority within 72 hours. Whether to tell the affected people is still open.",
  dataLabels: [["name", "Name"], ["email", "Email"], ["phone", "Phone number"], ["password", "Password hash"], ["payment", "Payment data"], ["auth", "Session tokens and MFA secrets"], ["special", "Health, religion or similar data"]],
  rationaleWords: [/\b(247|rows?|records?|database|audit|logs?|query|e-00\d)\b/, /\b(emails?|passwords?|hash(es)?|names?|personal|profiles?)\b/, /\b(risks?|individuals?|customers?|people|users?|unauthori[sz]ed|attackers?|breach)\b/],
  // The key records the evidence score counts; either one of a pair is enough.
  scoredRecords: [["E-003"], ["E-004"], ["E-005"], ["E-006"], ["E-007", "E-008"]],
  commanderScores: {
    "targeted containment": [100, "You blocked the attack and kept the portal online"],
    "full isolation": [60, "You stopped the attack by taking the portal offline"],
    "block source IP only": [25, "The attacker could return from another address"],
    "continue monitoring": [0, "The attack went on"]
  },
  citations: {
    required: ["E-003", "E-005"],
    message: "Cite the record that shows the injected request and the one that shows the rows being read.",
    unrelated: {
      "E-001": "E-001 is a normal customer lookup.",
      "E-002": "E-002 is a normal customer lookup.",
      "E-006": "E-006 is a failed login. It does not show anyone reading personal data."
    }
  },
  rootCause: {
    right: "43",
    options: [
      ["41", "Line 41", "const id = req.query.id;", "Reading a parameter is normal. Nothing is wrong until the value becomes part of the SQL."],
      ["43", "Line 43", "\"SELECT name, email FROM customers WHERE id=\" + id;", ""],
      ["45", "Line 45", "const rows = await db.query(query);", "This line runs the query it is given. The query was already unsafe by then."]
    ]
  },
  patches: {
    right: "parameterized",
    options: [
      ["validation", "Validate the input", "Reject any id that is not a number.", "Worth adding, but the code would still build SQL from text. Any path that skips the check stays open."],
      ["escape", "Escape quotes", "Escape quote characters in id before using it.", "The payload 12 UNION SELECT has no quotes, because id is a number. There is nothing to escape."],
      ["parameterized", "Parameterized query", "Send the SQL and the id to the database separately.", ""],
      ["waf", "WAF rule", "Block requests that contain UNION SELECT.", "The rule stops this pattern at the edge. The same payload written another way still reaches the code."]
    ]
  },
  // [time, what the attacker or the systems did, technique, evidence ID, null if it is only in the SIEM, or "unlogged"]
  timeline: [
    ["09:10:07", "The attacker tried /admin/export and was refused.", "T1595", null],
    ["09:10:12", "The attacker broke the id on purpose, twice, and got database errors back.", "T1190", null],
    ["09:10:28", "The injected request got a 200 response of 48 KB.", "T1190", "E-003"],
    ["09:10:35", "The WAF matched the payload. It was in monitor mode, so it let the request through.", "T1190", "E-004"],
    ["09:11:44", "The portal's database account read 247 rows from the users table.", "T1213.006", "E-005"],
    ["09:17", "The attacker tried to keep a web session open.", null, "unlogged"],
    ["09:19:22", "Customers reported seeing someone else's profile.", null, "E-008"],
    ["09:27:08", "An admin login from the attacker's address failed.", "T1110", "E-006"]
  ],
  timelineNote: "Impact on customers",
  // Hints for the next step, from a nudge to nearly the method. Each one costs points.
  hints: {
    search: ["The alert names a source address. Look for everything else that address did.", "Run search src_ip=\"198.51.100.24\" and compare the response sizes."],
    firstRecord: ["Look for a web request whose id is more than a number.", "On the Evidence Center, open the HTTP requests to /customers. One of them asks the database for passwords."],
    keyRecords: ["You need three logs that tell one story: the request, the alert about it, and what the database did.", "The three records are less than two minutes apart. In the database log, compare the account name with the web portal's own account."],
    techniques: ["Ask what each record shows the attacker doing: getting in, collecting data, or guessing a password. Some records show no technique.", "The request and the WAF alert describe the same action. Reading a table is Collection."],
    verdicts: ["Give a firm verdict only where a record proves it. A missing log is a reason for doubt.", "Look at \"Evidence for and against\" under each one. For exfiltration, check which logs were never kept."],
    alerts: ["For each alert, ask if it touches the customer portal or its database.", "Open each alert and read the related events. An approved change or a known VPN explains a lot."],
    rule: ["Test the UNION SELECT request first, then read which attacks your rule missed. The attacker changes address and spelling.", "The id should be a plain number. Combine the page address with words that never belong in an id, and allow for %20 instead of a space."],
    rootCause: ["Reading input is fine, and running a query is fine. Look for the line that mixes the two.", "Find the line where text from the request is joined to the SQL with a plus sign."],
    fix: ["Three of the four options leave the SQL built from text. Which one stops doing that?", "Pick the option where the database gets the SQL and the value separately, so the value can never become SQL."],
    dataTypes: ["Mark only what a record shows was read. A column that exists is not a column that was read.", "Read the Personal Data record in the Evidence Center. The injected request names two columns, and the support tickets show a third type."],
    breach: ["Under GDPR, does personal data have to leave the company before it counts as a breach?", "Unauthorised access is enough, and the 72 hours run from the moment you are aware. Cite the request and the database read."],
    containment: ["Compare what each option stops with what it costs customers.", "Blocking one address leaves the flaw open, and full isolation takes the portal offline. Look for the option between them."],
    messages: ["Say only what the evidence supports today.", "Avoid the replies that promise safety or announce more than you know."]
  },
  queryHelp: {
    steps: [
      ["Pick a log source", "WAFLogs"],
      ["Keep only some events", "WAFLogs | where severity == \"MEDIUM\""],
      ["Combine conditions with and, or", "HTTPLogs | where status_code == 404 and uri contains \"billing\""],
      ["Put the biggest or newest first", "HTTPLogs | sort bytes_received desc | take 10"],
      ["Count events by one field", "AuthLogs | summarize count by result"],
      ["Look for text in every log", "search \"powershell\""]
    ],
    fields: [
      ["HTTPLogs", "timestamp, src_ip, uri, status_code, bytes_received, user_agent, session_id"],
      ["WAFLogs", "timestamp, src_ip, uri, rule, confidence, action"],
      ["DatabaseLogs", "timestamp, username, table, records_read, action"],
      ["AuthLogs", "timestamp, src_ip, username, result, country"]
    ],
    compare: "==, !=, contains, not contains, >, <, >=, <="
  },
  // The detection exercise. Each request: [address, URI, status, bytes, user agent, is it an attack, note].
  // Students see results on the practice log; the rule is scored on the unseen log.
  detection: {
    noun: "request",
    lead: "Write a rule that catches SQL injection and leaves normal customers alone. It uses the same language as the SIEM. When you deploy it, it runs on new traffic, where each false alarm costs 25 points.",
    about: "Write a rule that catches SQL injection without flagging normal customers. Test it as often as you like on the practice log. Your score comes from new traffic the rule has never seen, and each false alarm there costs 25 points.",
    placeholder: "HTTPLogs | where uri contains \"...\"",
    columns: [["Source IP", "src_ip"], ["Request", "uri"], ["Status", "status_code"], ["Bytes", "bytes_received"], ["User agent", "user_agent"]],
    title: row => row.uri,
    row: ([src_ip, uri, status_code, bytes_received, user_agent, attack, why], index) => ({ event_id: `REQ-${String(index + 1).padStart(2, "0")}`, source: "HTTPLogs", event_type: "http_request", http_method: "GET", src_ip, uri, status_code, bytes_received, user_agent, attack, why }),
    model: 'HTTPLogs | where uri contains "id=" and uri contains "select" or uri contains "id=" and uri contains " or " or uri contains "%20or%20" or uri contains "/**/" or uri contains "order by" or uri contains "sleep(" or uri contains "id=" and uri contains "\'"',
    modelWhy: "It looks for words and symbols that have no place in an id, whoever sends them. It still depends on a list, so new spellings can slip through. That is why the code fix matters more than the rule.",
    practice: [
      ["203.0.113.8", "/customers?id=13", 200, 11402, "Mozilla/5.0", false, "A normal lookup"],
      ["198.51.100.24", "/customers?id=12'", 500, 512, "sqlmap/1.7", true, "A single quote, to see if the database returns an error"],
      ["192.0.2.18", "/search?q=credit union select account", 200, 9100, "Mozilla/5.0", false, "A customer searching for a bank account"],
      ["198.51.100.24", "/customers?id=12 ORDER BY 3--", 500, 512, "sqlmap/1.7", true, "Counting the columns"],
      ["198.51.100.70", "/orders?ref=88&status=open", 200, 6200, "Mozilla/5.0", false, "A normal order search"],
      ["198.51.100.24", "/customers?id=12 UNION SELECT email,password_hash FROM users--", 200, 48212, "sqlmap/1.7", true, "The request from this incident"],
      ["198.51.100.88", "/reports/annual-2025.pdf", 200, 48900, "Mozilla/5.0", false, "A large public file"],
      ["203.0.113.18", "/customers?id=7 or 1=1", 200, 39400, "Mozilla/5.0", true, "A condition that is always true, from another address"],
      ["203.0.113.44", "/customers?name=O'Brien", 200, 10900, "Mozilla/5.0", false, "A customer whose name has an apostrophe"],
      ["203.0.113.18", "/customers?id=7%20OR%201%3D1", 200, 39400, "Mozilla/5.0", true, "The same trick with the spaces written as %20"],
      ["192.0.2.18", "/search?q=black or white shoes", 200, 9400, "Mozilla/5.0", false, "A search with the word or"],
      ["192.0.2.44", "/customers?id=12/**/UNION/**/SELECT/**/email/**/FROM/**/users", 200, 31800, "curl/8.1", true, "SQL comments in place of spaces"],
      ["203.0.113.8", "/support?topic=union membership", 200, 7200, "Mozilla/5.0", false, "A help page about union membership"],
      ["198.51.100.70", "/customers?id=441", 200, 11380, "python-requests/2.31", false, "A partner's script doing normal lookups"]
    ],
    unseen: [
      ["203.0.113.61", "/customers?id=88", 200, 11390, "Mozilla/5.0", false, "A normal lookup"],
      ["203.0.113.77", "/customers?id=3 UnIoN aLl SeLeCt card,name FROM orders--", 200, 27400, "Mozilla/5.0", true, "Mixed upper and lower case"],
      ["192.0.2.90", "/search?q=student union select committee", 200, 9000, "Mozilla/5.0", false, "A search for a student union"],
      ["203.0.113.77", "/orders?id=5%20UNION%20SELECT%20email%20FROM%20users", 200, 26100, "Mozilla/5.0", true, "Another page, with %20 for spaces"],
      ["198.51.100.31", "/reports/price-list.pdf", 200, 61200, "Mozilla/5.0", false, "A large public file"],
      ["192.0.2.131", "/customers?id=9 or 2=2", 200, 39100, "Mozilla/5.0", true, "Always true, with other numbers"],
      ["198.51.100.31", "/customers?name=D'Angelo", 200, 10800, "Mozilla/5.0", false, "A name with an apostrophe"],
      ["192.0.2.131", "/customers?id=9%20or%202%3D2", 200, 39100, "curl/8.1", true, "The same, with %20 for spaces"],
      ["203.0.113.61", "/orders?ref=91&sort=name", 200, 6400, "Mozilla/5.0", false, "A sorted order list"],
      ["192.0.2.131", "/customers?id=9 AND SLEEP(5)", 200, 640, "curl/8.1", true, "Making the database wait, to learn from the delay"],
      ["192.0.2.90", "/search?q=tea or coffee", 200, 9200, "Mozilla/5.0", false, "A search with the word or"],
      ["203.0.113.77", "/customers?id=3/**/or/**/3=3", 200, 38800, "Mozilla/5.0", true, "SQL comments in place of spaces"],
      ["198.51.100.31", "/customers?id=1207", 200, 11410, "python-requests/2.31", false, "A partner's script"],
      ["203.0.113.77", "/orders?id=5'", 500, 512, "Mozilla/5.0", true, "A single quote on another page"]
    ]
  },
  realCase: {
    name: "MOVEit, 2023",
    short: "MOVEit",
    heading: "Your exercise next to MOVEit",
    lead: "A real attack that started with the same kind of flaw as your exercise. Compare what the attackers and the defenders did.",
    intro: "In May 2023 the CL0P group used a SQL injection flaw in MOVEit Transfer, a product companies use to send each other files. The flaw was unknown to the vendor at the time. It is tracked as CVE-2023-34362.",
    timeline: [
      ["27 May 2023", "Earliest exploitation Mandiant found. In some cases data was stolen within minutes of the break-in."],
      ["31 May 2023", "Progress Software, the vendor, published its advisory."],
      ["2 June 2023", "CISA added the flaw to its list of known exploited vulnerabilities."],
      ["7 June 2023", "CISA and the FBI published a joint advisory on CL0P and MOVEit."]
    ],
    compare: [
      ["Way in", "SQL injection in a public customer page", "SQL injection in a public file transfer application"],
      ["After the injection", "Read rows from the users table", "Installed a web shell named LEMURLOOT, then downloaded files"],
      ["Staying in", "Tried to keep a web session open; the logs never confirmed it", "The web shell answered only requests that carried a password in a header"],
      ["First containment", "A WAF rule on one page", "Block all web traffic to the server on ports 80 and 443"],
      ["Fix", "Your own developers fix the code", "Install the vendor's patch, then look for signs of compromise"]
    ],
    lessons: [
      ["Patch, then keep looking", "The attack began days before the patch existed. Progress told customers to check at least the previous 30 days for signs of compromise."],
      ["Look for new files on the server", "A web shell keeps working after the SQL injection is fixed. In MOVEit it was often a file named human2.aspx."],
      ["Know how to switch a service off", "Blocking web traffic closed the way in. File transfers over SFTP kept working, so some business could continue."]
    ],
    techniques: ["T1190", "T1505.003"],
    sources: [
      ["CISA and FBI advisory AA23-158A", "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-158a"],
      ["Mandiant: zero-day vulnerability in MOVEit Transfer", "https://cloud.google.com/blog/topics/threat-intelligence/zero-day-moveit-data-theft"],
      ["CSA Singapore: alert on MOVEit Transfer", "https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2023-073/"],
      ["Rapid7: observed exploitation of MOVEit Transfer", "https://blog.rapid7.com/2023/06/01/rapid7-observed-exploitation-of-critical-moveit-transfer-vulnerability/"]
    ]
  }
};
