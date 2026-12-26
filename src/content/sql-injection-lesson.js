// What the SQL injection exercise teaches: the answers student work is checked against,
// the ATT&CK techniques, and the real case it is compared with. Loaded before src/app.js.
// Answers are shown only after a wrong attempt, or in the debrief once the incident is closed.
const lesson = {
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
  citations: {
    required: ["E-003", "E-005"],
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
    ["09:10:28", "The injected request got a 200 response of 48 KB.", "T1190", "E-003"],
    ["09:10:35", "The WAF matched the payload. It was in monitor mode, so it let the request through.", "T1190", "E-004"],
    ["09:11:44", "The portal's database account read 247 rows from the users table.", "T1213.006", "E-005"],
    ["09:17", "The attacker tried to keep a web session open.", null, "unlogged"],
    ["09:19:22", "Customers reported seeing someone else's profile.", null, "E-008"],
    ["09:27:08", "An admin login from the attacker's address failed.", "T1110", "E-006"]
  ],
  realCase: {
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
