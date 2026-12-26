// What the phishing exercise teaches: the answers student work is checked against, the ATT&CK
// techniques, and the real case it is compared with. Same shape as sql-injection-lesson.js.
const phishingLesson = {
  techniques: [
    ["T1566.002", "Spearphishing Link", "Initial Access"],
    ["T1078.004", "Cloud Accounts", "Several tactics"],
    ["T1098.005", "Device Registration", "Persistence"],
    ["T1564.008", "Email Hiding Rules", "Stealth"],
    ["T1114.002", "Remote Email Collection", "Collection"],
    ["T1657", "Financial Theft", "Impact"],
    ["T1621", "Multi-Factor Authentication Request Generation", "Credential Access"],
    ["T1190", "Exploit Public-Facing Application", "Initial Access"],
    ["none", "No technique fits", ""]
  ],
  tags: {
    "E-101": ["T1566.002", "The email carried a link to a fake sign-in page."],
    "E-102": ["T1566.002", "Dana followed the link and sent the form, so the phishing worked."],
    "E-103": ["T1078.004", "The attacker signed in with a real account, using Dana's password and code. No software was broken into."],
    "E-104": ["T1098.005", "The attacker added their own MFA device, so they can pass the MFA step again later."],
    "E-105": ["T1564.008", "The rule moves warnings and replies out of the inbox before Dana sees them."],
    "E-106": ["T1114.002", "The attacker read a file from the mailbox over the internet."],
    "E-107": ["T1657", "The email asks customers to pay into a new account. The goal is their money."],
    "E-108": ["none", "This is Dana's own report. It starts the case and shows nothing the attacker did."]
  },
  hypotheses: {
    "HYP-101": [["Confirmed"], "Dana sent the form at 08:34:41, and someone signed in as Dana 17 seconds later from another country with a code that worked."],
    "HYP-102": [["Confirmed"], "The sign-in log shows a new MFA device added from the attacker's address."],
    "HYP-103": [["Possible", "Likely", "Needs More Evidence"], "The log shows that the attacker opened the file. Downloads are not logged, so you can suspect a copy but you can't confirm it or rule it out."],
    "HYP-104": [["Unlikely", "Rejected"], "Omar typed the password, but the sign-in failed. Omar's account asks for a security key, and a fake page can't pass that on."],
    "HYP-105": [["Possible", "Needs More Evidence"], "The email with new bank details went out. No record shows anyone paying, so ask the three customers by phone."]
  },
  falseAlarms: {
    travel: "Marc is on a work trip, and the sign-in came from the company VPN on the usual laptop.",
    newdevice: "Sam started this week, and the help desk set up the phone in the office.",
    newsletter: "The sender is a design magazine that lena.fox subscribed to. Its domain is years old and the link goes to the magazine."
  },
  // [id, label] in the order the page lists them; dataClasses says which ones the evidence supports.
  dataLabels: [["name", "Name"], ["email", "Email"], ["phone", "Phone number"], ["bank", "Bank account number"], ["salary", "Salary data"], ["id", "ID documents"], ["special", "Health, religion or similar data"]],
  dataClasses: {
    name: [true, "The supplier file lists contact names (E-106)."],
    email: [true, "The supplier file lists email addresses (E-106)."],
    bank: [true, "The supplier file lists bank account numbers (E-106)."],
    phone: [false, "The supplier file has no phone numbers."],
    salary: [false, "Payroll files are in the HR system. No record shows the attacker reaching it."],
    id: [false, "No record shows an ID document being opened."],
    special: [false, "Nothing the attacker opened holds health, religion or similar data."]
  },
  breachQuestions: {
    breach: {
      title: "Is this a personal data breach?",
      right: "confirmed",
      options: [
        ["one", "No, only one employee's account was affected", "The account held a file about 64 other people, and the attacker opened it."],
        ["exfil", "Not until we prove the file was copied", "Access is enough. GDPR Article 4(12) counts unauthorised access to personal data as a breach."],
        ["confirmed", "Yes, someone read personal data without permission", ""]
      ]
    },
    authority: {
      title: "What do you tell the data protection authority?",
      right: "required",
      options: [
        ["required", "Notify within 72 hours of becoming aware", ""],
        ["none", "Nothing, the account is locked", "Locking the account does not take back what the attacker read."],
        ["wait", "Wait until we know if a copy exists", "GDPR Article 33 gives you 72 hours from becoming aware. You can send missing details later."]
      ]
    },
    people: {
      title: "What do you tell the 64 people in the file?",
      right: "tell",
      options: [
        ["later", "Tell them only if money goes missing", "By then it is too late to protect them. The attacker is already sending emails about bank details."],
        ["tell", "Tell them now, and warn them about fake payment requests", ""],
        ["website", "Put a general notice on our website", "GDPR Article 34 asks for direct contact when the risk is high, unless that takes disproportionate effort. You have an email address for each of the 64."]
      ]
    }
  },
  subjectNotification: "REQUIRED",
  decisionText: "Decision recorded. Notify the authority within 72 hours, and tell the 64 people in the file without undue delay.",
  citations: {
    required: ["E-103", "E-106"],
    message: "Cite the record that shows the attacker signing in and the one that shows the file being opened.",
    unrelated: {
      "E-101": "E-101 shows the email arriving. It does not show anyone reading personal data.",
      "E-108": "E-108 is Dana's report. It does not show anyone reading personal data."
    }
  },
  rationaleWords: [/\b(64|files?|suppliers?|records?|mailbox|sign-?ins?|logs?|e-10\d)\b/, /\b(names?|emails?|bank|accounts?|numbers?|personal|details)\b/, /\b(risks?|fraud|individuals?|people|payments?|unauthori[sz]ed|attackers?|breach)\b/],
  // Who else has to get a new password: [needs it, name, why].
  victims: {
    "omar.reyes": [true, "Omar Reyes", "Omar sent the form on the fake page too (WEB-7738). The sign-in failed, but the attacker still has the password."],
    "priya.nair": [false, "Priya Nair", "Priya opened the page but never sent the form (WEB-7734). There is no POST, so no password was typed."],
    "lena.fox": [false, "Lena Fox", "Lena got the email and never opened the link."],
    "marc.ito": [false, "Marc Ito", "Marc got the email and never opened the link. The form Marc sent was on a ticket site."]
  },
  scoredRecords: [["E-101", "E-102"], ["E-103"], ["E-104"], ["E-105"], ["E-106"], ["E-107"]],
  commanderScores: {
    "targeted containment": [100, "You contained the affected accounts and held payment changes"],
    "full isolation": [55, "You stopped the attacker by stopping everyone's email"],
    "block source IP only": [25, "The attacker's open session and MFA device still worked"],
    "continue monitoring": [0, "The attacker kept the mailbox"]
  },
  timeline: [
    ["08:31:10", "The phishing email reached five people. The gateway found nothing wrong with it.", "T1566.002", "E-101"],
    ["08:34:41", "Dana typed a password and a code into the fake page, which passed them on straight away.", "T1566.002", "E-102"],
    ["08:34:58", "The attacker signed in to Dana's account.", "T1078.004", "E-103"],
    ["08:36:31", "The attacker tried Omar's password. The sign-in failed, because Omar uses a security key.", "T1078.004", null],
    ["08:37:20", "The attacker added their own MFA device.", "T1098.005", "E-104"],
    ["08:39:05", "The attacker made an inbox rule that hides emails about banks and passwords.", "T1564.008", "E-105"],
    ["08:44:30", "The attacker opened the supplier payments file, with 64 people in it.", "T1114.002", "E-106"],
    ["08:52:16", "Three customers got \"our new bank details\" from Dana's address.", "T1657", "E-107"],
    ["09:09:48", "Dana told the help desk about the strange page.", null, "E-108"]
  ],
  timelineNote: "The report that started the case",
  hints: {
    search: ["Start with Dana. Look at every event for that username in time order.", "Run search username=\"dana.wells\" and compare the source addresses."],
    firstRecord: ["Look for the moment Dana gave the password away.", "In the web log, GET means a page was opened and POST means a form was sent."],
    keyRecords: ["You need the email, the sign-in that followed it, and what was opened in the mailbox.", "Dana sent the form at 08:34:41. The sign-in is within a minute, and the file is about ten minutes later, all from one address."],
    staying: ["Ask what the attacker changed on the account, so they could come back or stay unseen.", "Search for the attacker's address in AuthLogs and MailboxLogs. One event adds a device and the other makes a rule."],
    lockout: ["A new password does not end a session that is already open.", "Undo what the records show the attacker did or used: the session, the password, the MFA device and the inbox rule."],
    victims: ["Getting the email is not the same as typing a password.", "Run ProxyLogs | where uri contains \"northstar-login\" and http_method == \"POST\"."],
    techniques: ["Ask what each record shows the attacker doing: getting in, staying, hiding, reading or stealing.", "The email and the form are one technique. A sign-in with a working password uses a real account."],
    verdicts: ["Give a firm verdict only where a record proves it. A missing log is a reason for doubt.", "Read \"Evidence for and against\" under each one. For Omar, look at the result of the sign-in."],
    alerts: ["For each alert, ask if it touches Dana's account, the fake page or the attacker's addresses.", "Open each alert and read the related events. Travel, a new employee and a subscription explain a lot."],
    rule: ["The next email will use another domain and subject. What do fake sign-in pages have in common?", "Combine a young domain with words like login, sso, verify or mfa. Try different ages against the practice log."],
    dataTypes: ["Mark only what was in the file the attacker opened.", "Read the Personal Data record in the Evidence Center. It lists the columns of the supplier file."],
    breach: ["Think about the people in the file, not only about Dana.", "Unauthorised access is enough for a breach. Names with bank account numbers, plus a fraud attempt under way, make the risk to people high."],
    containment: ["Compare what each option takes away from the attacker with what it costs the company.", "A new password alone leaves the open session. Turning off all email stops 240 people. Look for the option between them."],
    messages: ["Say only what the evidence supports today.", "Remember that the attacker can read and send Dana's email. Some answers are safer by phone."]
  },
  queryHelp: {
    steps: [
      ["Pick a log source", "MailboxLogs"],
      ["Keep only some events", "AuthLogs | where result == \"failed\""],
      ["Combine conditions with and, or", "ProxyLogs | where http_method == \"POST\" and uri contains \"tickets\""],
      ["Put the newest first", "EmailLogs | sort timestamp desc | take 10"],
      ["Count events by one field", "AuthLogs | summarize count by country"],
      ["Look for text in every log", "search \"design\""]
    ],
    fields: [
      ["EmailLogs", "timestamp, username, sender, subject, link_domain, link_age_days, verdict"],
      ["ProxyLogs", "timestamp, username, uri, http_method, status_code"],
      ["AuthLogs", "timestamp, username, src_ip, country, device, mfa, result, event_type"],
      ["MailboxLogs", "timestamp, username, src_ip, event_type, rule, file, items"],
      ["HelpDesk", "timestamp, username, ticket"]
    ],
    compare: "==, !=, contains, not contains, >, <, >=, <="
  },
  notEvidence(row) {
    if (row.event_type === "email_delivered") return "This is ordinary mail from a sender people here know, and its link goes to an established site.";
    if (row.event_type === "page_visit") return "This is normal browsing. The page has nothing to do with the fake sign-in page.";
    if (row.event_type === "sign_in") return "This sign-in came from the office address on a known laptop.";
    if (row.event_type === "mailbox_read") return "This person was reading their own mailbox from the office.";
    return "Nothing links this event to the phishing email or to the attacker.";
  },
  // The detection exercise. Each email: [sender, subject, link domain, age of that domain in days, recipients, is it an attack, note].
  detection: {
    noun: "email",
    lead: "Write a rule that catches phishing emails and leaves normal mail alone. It uses the same language as the SIEM. When you deploy it, it runs on emails it has never seen, where each false alarm costs 25 points.",
    about: "Write a rule that catches phishing emails without flagging normal mail. Test it as often as you like on the practice log. Your score comes from new emails the rule has never seen, and each false alarm there costs 25 points.",
    placeholder: "EmailLogs | where subject contains \"...\"",
    columns: [["Sender", "sender"], ["Subject", "subject"], ["Link goes to", "link_domain"], ["Domain age in days", "link_age_days"], ["Recipients", "recipients"]],
    title: row => `${row.subject}, link to ${row.link_domain}`,
    row: ([sender, subject, link_domain, link_age_days, recipients, attack, why], index) => ({ event_id: `MAIL-${index + 1}`, source: "EmailLogs", event_type: "email_delivered", sender, subject, link_domain, link_age_days, recipients, attack, why }),
    model: 'EmailLogs | where link_age_days < 90 and link_domain contains "login" or link_age_days < 90 and link_domain contains "sso" or link_age_days < 90 and link_domain contains "verify" or link_age_days < 90 and link_domain contains "mfa"',
    modelWhy: "It combines two weak signs: the domain is new, and its name talks about signing in. Either sign alone flags normal mail. Attackers can also buy old domains, so security keys protect people better than any mail rule.",
    practice: [
      ["news@design-weekly.example", "This week in design", "design-weekly.example", 1900, 31, false, "A newsletter"],
      ["it-support@northstar-login.example", "Your password expires today", "northstar-login.example", 1, 5, true, "The email from this incident"],
      ["it@northstar.example", "Password rules are changing in October", "intranet.northstar.example", 3100, 240, false, "A real message from IT about passwords"],
      ["events@spring-summit.example", "Your ticket is ready", "spring-summit.example", 12, 2, false, "An event site that was set up this month"],
      ["security@northstar-sso.example", "Unusual sign-in to your account", "northstar-sso.example", 3, 9, true, "Another name for the same trick"],
      ["noreply@payroll-partner.example", "Your payslip is ready", "login.payroll-partner.example", 1800, 240, false, "The real payroll provider's sign-in page"],
      ["voicemail@phone-service.example", "New voicemail from the director", "verify-voicemail.example", 21, 4, true, "The sender looks unrelated, and the link asks people to sign in"],
      ["billing@office-supplies.example", "Your order has shipped", "office-supplies.example", 2400, 1, false, "An order update"],
      ["hr@northstar.example", "Holiday calendar", "intranet.northstar.example", 3100, 240, false, "A message from HR"],
      ["admin@mfa-update.example", "Set up your new code app", "mfa-update.example", 55, 12, true, "This domain waited almost two months before it was used"],
      ["hello@studio-nord.example", "Portfolio for your review", "studio-nord.example", 40, 1, false, "A new design studio"],
      ["alerts@bank-of-tirana.example", "Verify your card payment", "bank-of-tirana.example", 4200, 1, false, "The company's own bank"]
    ],
    unseen: [
      ["helpdesk@northstar-verify.example", "Confirm your mailbox", "northstar-verify.example", 2, 14, true, "A new domain and a new subject"],
      ["it@northstar.example", "New sign-in page from Monday", "sso.northstar.example", 3100, 240, false, "The company's real sign-in page"],
      ["fair@autumn-fair.example", "Your stand number", "autumn-fair.example", 20, 3, false, "A trade fair with a new site"],
      ["share@files-login.example", "Dana shared a file with you", "files-login.example", 9, 6, true, "It pretends to be a shared file"],
      ["noreply@travel-desk.example", "Sign in to see your booking", "login.travel-desk.example", 2600, 8, false, "The travel agency's real sign-in page"],
      ["support@n0rthstar.example", "Action needed on your account", "n0rthstar-sso.example", 5, 11, true, "The o in the name is a zero"],
      ["jobs@new-hire.example", "Three candidates for you", "new-hire.example", 33, 1, false, "A small recruiter with a new site"],
      ["security@account-check.example", "Your code app stops working today", "mfa-reset.example", 62, 17, true, "A domain that waited two months"],
      ["news@design-weekly.example", "Password tips for designers", "design-weekly.example", 1900, 31, false, "A newsletter with the word password"],
      ["orders@office-supplies.example", "Verify your delivery address", "office-supplies.example", 2400, 1, false, "A normal order question"]
    ]
  },
  realCase: {
    name: "Twilio and Cloudflare, 2022",
    short: "Twilio and Cloudflare",
    heading: "Your exercise next to the real attacks",
    lead: "Two real companies whose staff got messages that led to fake sign-in pages. One was broken into and one was not. Compare what made the difference.",
    intro: "In summer 2022, attackers sent text messages to employees of Twilio and Cloudflare. The links led to pages that copied the companies' sign-in pages. People at both companies typed in their passwords.",
    timeline: [
      ["Mid-July 2022", "Attackers sent hundreds of text messages to current and former Twilio employees."],
      ["20 July 2022", "At least 76 Cloudflare employees got a text in less than a minute. The fake domain was registered less than 40 minutes earlier. Three people typed in their credentials."],
      ["4 August 2022", "Twilio became aware of unauthorized access to some of its internal systems."],
      ["9 August 2022", "The last unauthorized activity Twilio saw. The attackers had reached the accounts of 209 customers and 93 users of its Authy app."]
    ],
    compare: [
      ["The message", "An email about an expiring password", "Text messages, some about an expired password"],
      ["The fake page", "Passed the password and the code on straight away", "At Cloudflare, sent each password and code to the attacker in real time"],
      ["What stopped it", "Omar's security key. Dana had only a code", "Cloudflare's security keys. They work only on the real site"],
      ["Staying in", "A new MFA device on Dana's account", "At Twilio, extra devices added to 93 Authy users' accounts"],
      ["First response", "End the session, then reset the password, device and rule", "Cloudflare blocked the domain, reset the three people's credentials and ended their sessions"]
    ],
    lessons: [
      ["Give people security keys", "Cloudflare gives every employee a key that checks the website's address. Twilio handed out keys to all employees after its attack."],
      ["Treat new domains with care", "Cloudflare decided to restrict sites whose domains were registered in the last 24 hours."],
      ["Look for added devices", "A new password does not remove a device the attacker added. Twilio found the extra Authy devices and removed them."]
    ],
    techniques: ["T1566.002", "T1098.005"],
    sources: [
      ["Cloudflare: the phishing attack and how it was stopped", "https://blog.cloudflare.com/2022-07-sms-phishing-attacks/"],
      ["Twilio: incident report, August 2022", "https://www.twilio.com/en-us/blog/august-2022-social-engineering-attack"]
    ]
  }
};
