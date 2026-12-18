// Story content for the SQL Injection Data Exposure exercise: the narrative phases,
// their decisions and the feed events each phase adds. Loaded before src/app.js.
const phases = [
      {
        time: "09:12",
        title: "The flag is real. Is this a bug or an incident?",
        tags: ["Detection", "Triage", "CTF → SOC"],
        map: "SQLi traffic is probing the portal.",
        terminal: "flag{union_select_customer_dump}\nGET /customers?id=12 UNION SELECT email,password_hash FROM users--",
        mini: "$ socctl create-incident --severity high\nincident_id=INC-2026-0812\nowner=SOC-L2\nstatus=triage",
        story: "You found a SQL Injection in the customer portal. In the CTF, that proves the exploit. In a real company, the same payload means an attacker may have queried customer data before you arrived. Your first decision determines whether this is handled as a controlled incident or an ignored vulnerability.",
        translation: "The technical flag becomes an indicator of compromise. The real question is not only 'can we patch it?' but 'has it already been exploited?'.",
        feed: [
          { time: "09:12", title: "WAF alert", summary: "UNION SELECT pattern on /customers?id=", source: "Edge WAF", severity: "High", impact: "Active exploit traffic is reaching the portal.", response: "Switch SQLi rule from monitor to block after confirming false-positive risk.", detail: "The payload matches the same technique used to retrieve the CTF flag. In production this is treated as a live exploitation signal." },
          { time: "09:13", title: "Database anomaly", summary: "users table reads are 8x above baseline", source: "DB audit", severity: "High", impact: "Sensitive rows may have been enumerated.", response: "Preserve query logs, identify affected fields, and correlate with web requests.", detail: "A normal customer profile request should not scan tens of thousands of rows from the users table." },
          { time: "09:14", title: "Support ticket", summary: "Two customers report unexpected profile data", source: "Customer Support", severity: "Medium", impact: "Possible data mix-up or unauthorized reads.", response: "Link customer reports to request IDs and preserve affected account records.", detail: "Business reports are often the clue that a technical exploit has visible customer impact." }
        ],
        evidence: {
          "HTTP logs": {
            explain: "These requests connect the CTF payload to real traffic hitting production.",
            log: "09:10:21 198.51.100.24 GET /customers?id=12\n09:10:28 198.51.100.24 GET /customers?id=12 UNION SELECT email,password_hash FROM users--\n09:11:02 198.51.100.24 GET /customers?id=12 UNION SELECT card_last4,phone FROM customers--"
          },
          "Database": {
            explain: "The database behavior shows this was not just a harmless scan.",
            log: "query: SELECT email,password_hash FROM users WHERE customer_id IN impacted_session_scope\nrecords accessed: 247\nrole: web_portal_ro"
          },
          "Business impact": {
            explain: "Real incidents connect technical exploitation to customers, law, reputation, and downtime.",
            log: "system: Customer Portal\ndata classes: email, phone, password_hash, subscription plan\npossible obligations: legal review, customer notification, regulator timeline"
          }
        },
        choices: [
          { label: "Notify SOC and open an incident", desc: "Create a high-severity ticket, preserve indicators, and assign an owner.", tone: "good", outcome: "Strong move. The issue gets ownership, evidence starts being preserved, and no one treats it as a normal bug ticket.", score: 30, risk: -12, evidence: 18, loss: 8000 },
          { label: "Patch immediately without triage", desc: "Fix the query as fast as possible and move on.", tone: "warn", outcome: "The patch helps, but you lose context. If data was queried before the patch, the company still needs to know.", score: 8, risk: -4, evidence: -10, loss: 65000 },
          { label: "Ignore it as a lab finding", desc: "Assume it only matters inside the CTF environment.", tone: "bad", outcome: "The attacker keeps testing the endpoint. A technical alert becomes a customer-data breach.", score: -25, risk: 24, evidence: -8, loss: 280000 },
          { label: "Preserve evidence first", desc: "Export logs, payloads, database traces, and timestamps before changes.", tone: "good", outcome: "Evidence quality improves. The team can now separate your test from attacker activity.", score: 24, risk: -6, evidence: 28, loss: 12000 }
        ]
      },
      {
        time: "09:27",
        title: "Scope the damage before guessing",
        tags: ["Evidence", "Scope", "Forensics"],
        map: "The database path is under investigation.",
        terminal: "$ siem search src_ip=198.51.100.24 earliest=-30d\nmatches=37\nrelated_rules=WAF-1192,DB-8841,IAM-2210",
        mini: "$ db-audit summarize --table users\nrows_accessed=247\nexternal_exfiltration=not_established\nconfidence=medium-high",
        story: "SOC confirms suspicious traffic before your CTF discovery. Now you must determine what happened: which tables were queried, whether credentials were reused, and whether the attacker moved beyond the web app.",
        translation: "A CTF validates exploitation. A real-world investigation validates scope: what was accessed, by whom, when, and with what business impact.",
        feed: [
          { time: "09:22", title: "SIEM correlation", summary: "Same IP attempted /admin/export before SQLi", source: "SIEM", severity: "High", impact: "The actor may have attempted bulk export before exploiting SQLi.", response: "Search the IP, user-agent, and session IDs across 30 days.", detail: "Correlation turns isolated alerts into a timeline: reconnaissance, exploitation, then possible data access." },
          { time: "09:25", title: "IAM alert", summary: "web_portal_ro used from an unusual execution path", source: "Identity logs", severity: "Medium", impact: "The service role may be abused beyond expected application flow.", response: "Rotate the credential and restrict the role while preserving authentication logs.", detail: "Read-only credentials can still cause a breach if they expose sensitive tables." },
          { time: "09:27", title: "Legal message", summary: "Do we have confirmed customer data exposure?", source: "Legal", severity: "Medium", impact: "Notification obligations depend on evidence-backed scope.", response: "Separate confirmed, likely, and unknown facts in the incident record.", detail: "Legal does not need panic. Legal needs facts, timestamps, affected data classes, and confidence levels." }
        ],
        evidence: {
          "SIEM": {
            explain: "Correlation turns separate events into an incident story.",
            log: "rule: Web exploit followed by sensitive table scan\nsource: 198.51.100.24\nconfidence: high\nrelated events: WAF-1192, DB-8841, IAM-2210"
          },
          "Accounts": {
            explain: "Account review checks whether the attacker reused credentials or tokens.",
            log: "web_portal_ro: read-only, no MFA, password rotated 120 days ago\nadmin_exporter: 14 failed login attempts\ncustomer_support_api: no suspicious use"
          },
          "Customer scope": {
            explain: "Scope is the basis for legal, customer, and executive decisions.",
            log: "confirmed records accessed: 247\nexternal exfiltration: not established\nsensitive fields: name, email, password_hash\npayment data: not stored in portal database"
          }
        },
        choices: [
          { label: "Search IoCs across SIEM and DB", desc: "Hunt for IP, payload, query pattern, user-agent, and time window.", tone: "good", outcome: "You discover the attack started two hours before the flag. Scope becomes defensible instead of guessed.", score: 32, risk: -10, evidence: 24, loss: 18000 },
          { label: "Delete your test logs", desc: "Remove your CTF activity so it does not confuse the investigation.", tone: "bad", outcome: "Chain of custody is damaged. The team can no longer cleanly separate testing from attacker actions.", score: -35, risk: 15, evidence: -35, loss: 360000 },
          { label: "Ask only the developer", desc: "Rely on the memory of the person who built the feature.", tone: "warn", outcome: "Developer context helps, but memory is not evidence. Scope remains incomplete.", score: 6, risk: 6, evidence: 4, loss: 90000 },
          { label: "Rotate the service account", desc: "Change database credentials and restrict the web role.", tone: "good", outcome: "The attacker loses a likely replay path and future database access becomes harder.", score: 26, risk: -14, evidence: 8, loss: 16000 }
        ]
      },
      {
        time: "09:45",
        title: "Contain the attack without breaking the business",
        tags: ["Containment", "Patch", "Business"],
        map: "Containment controls are moving between WAF, app, and database.",
        terminal: "$ waf rule enable SQLI-CUSTOMERS-ENDPOINT --mode block\nstatus=blocking\nfalse_positive_estimate=low",
        mini: "$ deploy patch customer-portal#4821\nchange=parameterized_query\nhealth=monitoring",
        story: "The portal is active and customers are online. Leaving the exploit open increases damage, but taking everything offline creates business loss. You need containment that reduces risk while preserving evidence and service.",
        translation: "Patching is only one part. Real containment balances exploit blocking, evidence preservation, uptime, testing, and communication.",
        feed: [
          { time: "09:38", title: "Traffic spike", summary: "Repeated SQLi payloads are still reaching monitor-mode WAF", source: "WAF telemetry", severity: "High", impact: "The attacker is still active while the exploit remains reachable.", response: "Enable blocking for this endpoint and monitor false positives.", detail: "Monitor mode is useful for learning. During active exploitation, it must become enforcement." },
          { time: "09:41", title: "Business owner", summary: "Customer portal should stay online if possible", source: "Product owner", severity: "Medium", impact: "Downtime creates customer and revenue impact.", response: "Prefer targeted containment over full shutdown when technically safe.", detail: "Security decisions are also business decisions. The best response reduces risk without unnecessary outage." },
          { time: "09:45", title: "Dev team", summary: "Parameterized query patch is ready for review", source: "Engineering", severity: "Low", impact: "Permanent remediation is available.", response: "Review, test, deploy, and monitor application health.", detail: "A WAF can buy time. The application patch removes the root cause." }
        ],
        evidence: {
          "Patch diff": {
            explain: "This is the core technical fix: stop building SQL with string concatenation.",
            log: "- query = \"SELECT * FROM customers WHERE id = \" + req.query.id\n+ query = \"SELECT * FROM customers WHERE id = ?\"\n+ db.execute(query, [req.query.id])"
          },
          "WAF": {
            explain: "WAF blocking can reduce immediate risk while the application patch is deployed.",
            log: "candidate rule: block UNION SELECT, information_schema, stacked queries\nmode: monitor -> block\nexpected false positives: low for /customers endpoint"
          },
          "Downtime": {
            explain: "Security decisions directly affect revenue and customer trust.",
            log: "portal users online: 1,284\nestimated revenue impact if offline: €4,500/hour\ncurrent risk if online without block: high"
          }
        },
        choices: [
          { label: "Enable WAF block and deploy tested patch", desc: "Block active payloads, deploy the parameterized query patch, and monitor errors.", tone: "good", outcome: "The exploit path is blocked quickly and the real fix lands with control. This is practical containment.", score: 34, risk: -22, evidence: 6, loss: 22000 },
          { label: "Take the portal offline silently", desc: "Shut everything down without support, legal, or business coordination.", tone: "warn", outcome: "The attack stops, but the business and support teams are surprised. Technical containment creates avoidable chaos.", score: 2, risk: -12, evidence: 2, loss: 140000 },
          { label: "Wait for tomorrow's maintenance window", desc: "Keep the system open until the normal deployment time.", tone: "bad", outcome: "The attacker gets more time. Maintenance windows do not matter when there is active exploitation.", score: -32, risk: 28, evidence: -4, loss: 520000 },
          { label: "Deploy the patch without testing", desc: "Push directly to production as fast as possible.", tone: "warn", outcome: "The vulnerability closes, but checkout errors spike and support volume increases.", score: 8, risk: -8, evidence: 0, loss: 110000 }
        ]
      },
      {
        time: "10:20",
        title: "Close the incident with a real report",
        tags: ["Legal", "Recovery", "Lessons"],
        map: "The incident moves from containment to recovery and reporting.",
        terminal: "$ incident report generate INC-2026-0812\nsections=timeline,scope,impact,actions,lessons\nstatus=draft_ready",
        mini: "$ runbook create web-exploit-response\nowners=SOC,AppSec,Legal,Engineering\nreview=scheduled",
        story: "The exploit path is controlled. Now the company needs a clear record: what happened, what data may have been touched, what actions were taken, and what changes prevent the same weakness from returning.",
        translation: "A real incident does not end with a flag or a patch. It ends with evidence-backed reporting, ownership, lessons learned, and durable fixes.",
        feed: [
          { time: "10:02", title: "SOC update", summary: "No SQLi payloads passed after WAF block", source: "SOC", severity: "Low", impact: "Containment appears effective.", response: "Continue monitoring and validate patch telemetry.", detail: "Good containment is measured, not assumed. Watch both security and application health signals." },
          { time: "10:11", title: "Legal request", summary: "Need written scope and evidence summary", source: "Legal", severity: "Medium", impact: "External communication may depend on the report.", response: "Deliver confirmed facts, likely exposure, unknowns, and next update time.", detail: "A precise report prevents both under-reporting and unnecessary alarm." },
          { time: "10:20", title: "CTO request", summary: "Prepare post-incident actions for board update", source: "Executive", severity: "Medium", impact: "Leadership needs risk reduction, not just technical detail.", response: "Translate the incident into control improvements and owners.", detail: "The board cares about customer risk, business exposure, and whether the same incident can happen again." }
        ],
        evidence: {
          "Timeline": {
            explain: "A clean timeline makes the incident understandable for technical and non-technical stakeholders.",
            log: "09:10 first suspicious SQLi request\n09:12 CTF flag confirms exploitable SQLi\n09:18 SOC ticket opened\n09:31 scope search started\n09:47 WAF block enabled\n10:02 patch deployed and monitored"
          },
          "Report": {
            explain: "The report separates confirmed facts from assumptions.",
            log: "confirmed: SQL Injection existed and was exploited for table scans\nlikely: customer contact data was queried\nnot confirmed: payment data exposure\nactions: SOC escalation, evidence preservation, credential rotation, WAF block, parameterized query patch"
          },
          "Hardening": {
            explain: "This is where a CTF lesson becomes a permanent security improvement.",
            log: "add SAST check for SQLi\nrequire parameterized queries\nrotate DB credentials every 60 days\ncreate runbook: Web exploit -> Incident response\nrun tabletop exercise for SOC + Dev"
          }
        },
        choices: [
          { label: "Write an evidence-backed report", desc: "Include timeline, scope, decisions, business impact, and follow-up actions.", tone: "good", outcome: "The incident closes professionally. Leadership understands the risk and the team has clear next steps.", score: 32, risk: -10, evidence: 10, loss: 10000 },
          { label: "Say only 'it was patched'", desc: "Close the ticket with minimal notes and no scope explanation.", tone: "bad", outcome: "The bug is closed, but the organization did not learn. Audit and legal questions remain unanswered.", score: -20, risk: 12, evidence: -8, loss: 180000 },
          { label: "Blame the developer", desc: "Frame it as a personal mistake instead of a process failure.", tone: "bad", outcome: "Reporting culture gets worse. Next time, people may hide problems instead of escalating them.", score: -24, risk: 18, evidence: 0, loss: 220000 },
          { label: "Create a web-exploit runbook", desc: "Document escalation, evidence, containment, patching, and communication steps.", tone: "good", outcome: "Future response becomes faster, clearer, and less dependent on one person remembering the process.", score: 26, risk: -12, evidence: 8, loss: 14000 }
        ]
      }
    ];
