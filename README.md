# Incident Response Simulator

Live demo: https://anakaci.github.io/incident-response-stimulator/

Incident Response Simulator is a static, browser-based cybersecurity training platform. It turns an initial security signal into a realistic multi-role incident-response exercise where responders investigate telemetry, preserve evidence, build hypotheses, coordinate containment, remediate the issue, assess legal impact, and close the incident with a report.

## What's New

- Scenario selection screen with difficulty modes.
- Reusable scenario engine backed by JSON scenario definitions in `data/scenarios/`.
- Hidden ground truth separated from player knowledge.
- Mini SIEM with searchable synthetic telemetry, pivoting, a short query guide, and errors that say what to change.
- Routine events mixed in with the attack: students decide what belongs in the case, and a wrong pick comes back with the reason.
- Detection Lab: write a rule, test it on a practice log, then deploy it on traffic or emails it has never seen.
- Account Response page for the phishing scenario: save the evidence, lock the attacker out, find the other victims and restore the account.
- System Recovery page for the ransomware scenario: disconnect servers, save the evidence, lock the attacker out, choose a clean backup and restore in the right order.
- Hints on the harder steps, at 5 points each.
- Real SHA-256 evidence hashing using browser crypto.
- Chain-of-custody history for collected evidence.
- Incident hypothesis tracking with evidence-based confidence.
- Reactive attacker behavior that responds to defender actions.
- Asset state, service health, containment consequences, and incident tasks.
- Checked answers: AppSec picks the faulty line and the fix, and Legal picks data types, answers the breach questions and cites records. Wrong answers come back with the reason.
- MITRE ATT&CK tagging of collected evidence.
- Debrief after closure: the real attack timeline next to the student's findings, verdicts, technique mapping and wrong attempts.
- Scores based on each role's own work, with the reason for every score.
- Real Case page that compares the exercise with the 2023 MOVEit attacks, with sources.
- Classes: a teacher makes a class and hands out its code. The class view shows which step each student is on, common wrong answers, average scores and who has finished.
- Save/resume support through browser local storage.
- UI spacing polish for scenario, objective, AppSec, workspace, evidence, and checklist cards.

## Core Roles

- **SOC Analyst**: triage alerts, search telemetry, collect evidence, create hypotheses, identify IOCs, and escalate findings.
- **Incident Commander**: coordinate response, approve containment, track business impact, assign work, and authorize recovery.
- **AppSec Engineer**: reproduce the exploit safely, inspect code, build the remediation, test the fix, and request deployment.
- **Legal / Compliance**: assess facts, data classes, notification posture, communications, and legal rationale.

## Scenarios

Three scenarios can be played from start to finish:

- **SQL Injection Data Exposure**: an attack on a customer portal, for all four roles. Real case: MOVEit, 2023.
- **Phishing / Account Takeover**: a stolen password in finance, for the SOC Analyst, Incident Commander and Legal. Students trace the attacker through email, web, sign-in and mailbox logs, then close every way back into the account. Real case: Twilio and Cloudflare, 2022.

- **Ransomware / Backup Recovery**: three encrypted servers, for the SOC Analyst, Incident Commander and Legal. Students trace the attack back to the first sign-in, then use that time to pick a backup they can trust. Real case: the Irish health service, 2021.

These are still outlines:

- Business Email Compromise
- Cloud Credential Leak
- Insider Data Exfiltration
- Web Shell / Public Server Compromise
- Supply Chain Compromise

## Classes and Firestore rules

Classes need the current `firestore.rules`. Pushing to GitHub does not publish them: open the Firebase console, go to Firestore Database, then Rules, paste the file and select Publish. Until then the Classes page says that classes aren't switched on. Everything else keeps working.

A student's record in a class holds their name, current step, time on it, hints, wrong answers and scores. Only that student and the teacher who made the class can read it.

## Run Locally

Because the app loads JSON scenario files, serve it over local HTTP:

```bash
python -m http.server 8765 --bind 127.0.0.1
```

Then open:

```text
http://127.0.0.1:8765/index.html
```

No build step is required. The app is plain HTML, CSS, and JavaScript.

## GitHub Pages

This project is deployable directly from the repository root with GitHub Pages.

Live page:

```text
https://anakaci.github.io/incident-response-stimulator/
```

## Project Structure

```text
index.html                     App shell: header, menu, page sections, script order
404.html                       GitHub Pages fallback that keeps page addresses working
firestore.rules                Firestore security rules (own data only, plus what a student shares with a class)
styles/
  main.css                     Theme tokens, base components, sign-in, student guide
  console.css                  App layout after sign-in: menu, case bar, page tabs, tables
src/
  app.js                       The simulator: state, pages, objectives and the student guide
  content/
    sql-injection-story.js     Narrative phases and decisions for the SQL injection exercise
    sql-injection-lesson.js    Correct answers, ATT&CK techniques and the real case for that exercise
    phishing-scenario.js       Systems, hypotheses and logs of the phishing exercise
    phishing-lesson.js         Correct answers, detection exercise and real case for phishing
    phishing-case.js           Steps, alerts and wording of the phishing exercise (activeCase in app.js)
    ransomware-*.js            The same three files for the ransomware exercise
  engine/
    assessment.js              Checks answers, scores each role and builds the debrief
    scenario-engine.js         Loads scenarios, runs telemetry queries and attacker behaviour
    classroom.js               Classes: what students share and what their teacher sees
  roles/                       Page templates for each role
    soc-analyst.js
    incident-commander.js
    appsec-engineer.js
    legal-compliance.js
  services/
    firebase-config.js         Firebase project settings
    auth.js                    Sign-in and saved progress (Firebase Auth + Firestore)
  ui/
    nav-drawer.js              Slide-out menu
    page-views.js              Tabs and numbered steps inside a page
    layout.js                  Help pop-ups and "About this page"
    lightning-background.js    Sign-in screen background
data/
  scenarios/                   Scenario definitions (JSON)
docs/
  PLATFORM_SUMMARY.md          Platform overview
```

Scripts are plain browser scripts loaded in order from `index.html`; there is no build step.

## Development Notes

- Keep the existing SOC/cyber visual design intact.
- Prefer scoped CSS changes for UI polish.
- Keep scenario logic in scenario data and the scenario engine where possible.
- Do not expose `groundTruth` in responder-facing UI.
- Test role switching, SIEM queries, evidence collection, hypotheses, containment actions, save/resume, and report generation after significant edits.

