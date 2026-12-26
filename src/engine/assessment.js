// Checks student work against src/content/sql-injection-lesson.js, scores each role on its own
// work, and builds the debrief. Loaded before src/app.js; everything here is called later, once its state exists.

// What the checks keep track of. Starting, saving and restarting an exercise all use this list.
function freshAssessment() {
  return {
    attempts: {},
    mistakes: [],
    firstReplies: {},
    attackTags: {},
    baselineFirst: false,
    snapshotFirst: null,
    rootCauseLine: "",
    legalAnswers: {},
    legalCites: {}
  };
}

const problemList = (lead, problems) => `<p>${lead}</p><ul class="finding-list">${problems.map(item => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`;

const techniqueName = id => {
  const found = lesson.techniques.find(item => item[0] === id);
  return !found ? "Not tagged" : id === "none" ? found[1] : `${id} ${found[1]}`;
};

// A wrong answer is remembered twice: as a count for the score, and in words for the debrief.
function noteMistake(kind, what, why) {
  state.attempts[kind] = (state.attempts[kind] || 0) + 1;
  state.mistakes.push({ role: state.role, what, why });
  if (state.mistakes.length > 40) state.mistakes.shift();
}

// Only the first reply to a message earns full marks; a corrected one earns half.
function noteReply(id, good, from, label) {
  const key = `${state.role}:${id}`;
  if (state.firstReplies[key] === undefined) state.firstReplies[key] = good ? 100 : 0;
  else if (good && state.firstReplies[key] === 0) state.firstReplies[key] = 50;
  if (!good) noteMistake("reply", `You answered ${from} with "${label}"`, "The evidence did not support that message yet, or it left the reader without a reason.");
}

// Returns the problems with the marked data types; an empty list means they match the evidence.
function dataClassProblems() {
  const marked = id => Boolean(state.legalDataClasses[id]);
  const entries = Object.entries(lesson.dataClasses);
  const problems = entries.filter(([id, [supported]]) => marked(id) && !supported).map(([, [, why]]) => why);
  const missing = entries.filter(([id, [supported]]) => supported && !marked(id)).length;
  if (missing) problems.push(`The evidence supports ${missing} more data ${missing === 1 ? "type" : "types"}. Read the Personal Data record in the Evidence Center.`);
  return problems;
}

// The rationale is free text, so this checks that it says something about this case, not that it is well argued.
function rationaleProblem(text) {
  const words = String(text).toLowerCase().match(/[a-z0-9]{2,}/g) || [];
  const about = [/\b(247|rows?|records?|database|audit|logs?|query|e-00\d)\b/, /\b(emails?|passwords?|hash(es)?|names?|personal|profiles?)\b/, /\b(risks?|individuals?|customers?|people|users?|unauthori[sz]ed|attackers?|breach)\b/];
  const covered = about.filter(pattern => pattern.test(words.join(" ")) || pattern.test(String(text).toLowerCase())).length;
  return new Set(words).size >= 8 && covered >= 2 ? "" : "Write at least eight different words that say what was read, whose data it was, and the risk to them.";
}

function decisionProblems(rationale) {
  const problems = [];
  Object.entries(lesson.breachQuestions).forEach(([id, question]) => {
    const picked = question.options.find(item => item[0] === state.legalAnswers[id]);
    if (!picked) problems.push(`Answer the question "${question.title}"`);
    else if (picked[0] !== question.right) problems.push(picked[2]);
  });
  const cited = Object.keys(state.legalCites).filter(id => state.legalCites[id]);
  cited.filter(id => lesson.citations.unrelated[id]).forEach(id => problems.push(lesson.citations.unrelated[id]));
  if (!lesson.citations.required.every(id => cited.includes(id))) problems.push("Cite the record that shows the injected request and the one that shows the rows being read.");
  const text = rationaleProblem(rationale);
  if (text) problems.push(text);
  return problems;
}

const FALSE_ALARM_CLOSED = ["DISMISSED", "RESOLVED"];
const collectedIds = () => Object.keys(state.collectedEvidence);
const tagIsRight = id => state.attackTags[id] === lesson.tags[id]?.[0];
const verdictIsRight = id => Boolean(lesson.hypotheses[id]?.[0].includes(state.hypothesisOverrides[id]));
const falseAlarmsDecided = () => Object.keys(lesson.falseAlarms).filter(id => [...FALSE_ALARM_CLOSED, "ESCALATED"].includes(state.inboxStatuses[id])).length;

// The score of each role: [skill, 0 to 100, what it is based on].
function roleSkills() {
  const share = (part, whole) => whole ? Math.round(part / whole * 100) : 0;
  const wrong = kind => state.attempts[kind] || 0;
  const tries = count => count ? `${count} wrong ${count === 1 ? "attempt" : "attempts"} first` : "right the first time";
  // Getting there after wrong attempts still counts, at 20 points less for each one.
  const quality = (done, kind) => done ? Math.max(40, 100 - 20 * wrong(kind)) : 0;
  const plan = reportPlan();
  const included = plan.sections.filter(item => state.selectedEvidence[item[0]]).length;
  const ready = plan.items.filter(item => item.done).length;
  const reporting = ["Reporting", Math.round(share(ready, plan.items.length) * .6 + share(included, plan.sections.length) * .4), `${ready} of ${plan.items.length} checklist items done, ${included} of ${plan.sections.length} parts included`];
  const replies = () => {
    const marks = Object.entries(state.firstReplies).filter(([key]) => key.startsWith(`${state.role}:`)).map(item => item[1]);
    return ["Communication", Math.round(marks.reduce((sum, mark) => sum + mark, 0) / Math.max(2, marks.length)), `${marks.length} of at least 2 messages answered, ${marks.filter(mark => mark === 100).length} right the first time`];
  };

  if (state.role === "Incident Commander") {
    const decision = { "targeted containment": [100, "You blocked the attack and kept the portal online"], "full isolation": [60, "You stopped the attack by taking the portal offline"], "block source IP only": [25, "The attacker could return from another address"], "continue monitoring": [0, "The attack went on"] }[state.commandDecision] || [0, "No decision made"];
    return [
      ["Taking command", !state.commanderAccepted ? 0 : state.commanderSlaBreached ? 50 : 100, !state.commanderAccepted ? "Command not accepted" : state.commanderSlaBreached ? "Your decision came after the deadline" : "You decided before the deadline"],
      ["Containment decision", Math.max(0, decision[0] - 15 * wrong("command")), `${decision[1]}${wrong("command") ? `, after ${wrong("command")} weaker ${wrong("command") === 1 ? "decision" : "decisions"}` : ""}`],
      replies(),
      ["Recovery", (state.patchDeployed ? 60 : 0) + (state.recoveryAuthorized ? 40 : 0), `Patch ${state.patchDeployed ? "approved" : "not approved"}, recovery ${state.recoveryAuthorized ? "authorized" : "not authorized"}`],
      reporting
    ];
  }
  if (state.role === "AppSec Engineer") {
    return [
      ["Reproduction", !state.appsecExploitReproduced ? 0 : state.baselineFirst ? 100 : 70, !state.appsecExploitReproduced ? "Not reproduced" : state.baselineFirst ? "You ran the normal request first, so you had something to compare" : "Reproduced without running the normal request first"],
      ["Root cause", quality(state.appsecRootCauseConfirmed, "root"), state.appsecRootCauseConfirmed ? `Line 43, ${tries(wrong("root"))}` : "Not confirmed"],
      ["Fix", quality(state.appsecPatchApplied, "patch"), state.appsecPatchApplied ? `Parameterized query, ${tries(wrong("patch"))}` : "No fix applied"],
      ["Testing", state.patchTested ? 100 : 0, state.patchTested ? "4 of 4 tests passed" : "Tests not run"],
      ["Delivery", state.patchDeployed ? 100 : state.appsecDeploymentRequested ? 70 : 0, state.patchDeployed ? "Live in production" : state.appsecDeploymentRequested ? "Waiting for approval" : "Deployment not requested"],
      reporting
    ];
  }
  if (state.role === "Legal/Compliance") {
    return [
      ["Data types", quality(state.legalExposureSaved, "data"), state.legalExposureSaved ? `Matches the evidence, ${tries(wrong("data"))}` : "Assessment not saved"],
      ["Notification decision", quality(state.legalDecisionRecorded, "decision"), state.legalDecisionRecorded ? `Recorded, ${tries(wrong("decision"))}` : "Not recorded"],
      replies(),
      reporting
    ];
  }

  const key = ["E-003", "E-004", "E-005", "E-006"];
  const found = key.filter(id => state.collectedEvidence[id]).length + (state.collectedEvidence["E-007"] || state.collectedEvidence["E-008"] ? 1 : 0);
  const status = state.inboxStatuses.waf;
  const handled = ["INVESTIGATING", "ESCALATED"].includes(status) || state.incidentClock.escalatedAt !== null;
  const tagged = collectedIds().filter(tagIsRight).length;
  const theories = Object.keys(lesson.hypotheses);
  const right = theories.filter(verdictIsRight).length;
  const closed = Object.keys(lesson.falseAlarms).filter(id => FALSE_ALARM_CLOSED.includes(state.inboxStatuses[id])).length;
  const answers = state.history.filter(Boolean);
  const points = { good: 100, warn: 50, bad: 0 };
  return [
    ["Detection", Math.max(0, (handled ? 100 : status === "ASSIGNED" ? 50 : 0) - 40 * wrong("dismissed")), wrong("dismissed") ? "You dismissed the real alert" : handled ? "You worked on the real alert" : "The real alert was not investigated"],
    ["False alarms", Math.max(0, share(closed, 3) - 15 * wrong("falseAlarm")), `${closed} of 3 closed as false alarms${wrong("falseAlarm") ? `, ${wrong("falseAlarm")} escalated by mistake` : ""}`],
    ["Evidence", share(found, 5), `${found} of 5 key records collected`],
    ["Preservation", state.snapshotFirst === null ? 0 : state.snapshotFirst ? 100 : 60, state.snapshotFirst === null ? "No database snapshot" : state.snapshotFirst ? "Snapshot taken before containment" : "Snapshot taken after containment changed the system"],
    ["ATT&CK mapping", share(tagged, Math.max(5, collectedIds().length)), `${tagged} of ${Math.max(5, collectedIds().length)} records matched to the right technique`],
    ["Analysis", share(right, theories.length), `${right} of ${theories.length} verdicts supported by the evidence`],
    ["Escalation", Math.max(0, (state.incidentClock.escalatedAt !== null ? 100 : 0) - 15 * wrong("escalate")), state.incidentClock.escalatedAt === null ? "Not escalated" : wrong("escalate") ? "Escalated after trying without enough evidence" : "Escalated with the evidence attached"],
    ["Containment", state.appliedRecs.contain ? 100 : state.terminalLines.some(line => line.includes("blocked at the edge")) ? 40 : 0, state.appliedRecs.contain ? "The payload is blocked from any address" : "The payload can still get through"],
    ...(answers.length ? [["Decisions", Math.round(answers.reduce((sum, item) => sum + (points[item.tone] ?? 0), 0) / answers.length), `${answers.filter(item => item.tone === "good").length} of ${answers.length} WAF questions answered well`]] : []),
    reporting
  ];
}

// Everything the debrief shows, as plain data, so it can be saved with the report.
function buildDebrief() {
  return {
    // On Beginner the attacker does not try to stay.
    timeline: lesson.timeline.filter(item => item[3] !== "unlogged" || state.difficulty !== "Beginner").map(([time, text, technique, evidence]) => ({
      time, text, technique: technique ? techniqueName(technique) : "",
      found: !evidence || evidence === "unlogged" ? null : Boolean(state.collectedEvidence[evidence] || (evidence === "E-008" && state.collectedEvidence["E-007"])),
      evidence
    })),
    verdicts: scenarioRuntime.evaluateHypotheses(state.collectedEvidence).filter(item => lesson.hypotheses[item.id]).map(item => ({
      title: item.title, yours: state.hypothesisOverrides[item.id] || "", right: verdictIsRight(item.id),
      answer: lesson.hypotheses[item.id][0], why: lesson.hypotheses[item.id][1]
    })),
    tags: collectedIds().filter(id => lesson.tags[id]).sort().map(id => ({
      id, yours: techniqueName(state.attackTags[id]), right: tagIsRight(id), answer: techniqueName(lesson.tags[id][0]), why: lesson.tags[id][1]
    })),
    mistakes: state.mistakes.slice()
  };
}

function debriefHTML(debrief) {
  if (!debrief) return `<p>The debrief opens when the incident is closed, because it contains the answers. The guide shows what is left to do.</p>`;
  const row = (title, text, word, tone) => `<li><div class="line-text"><b>${escapeHtml(title)}</b><span>${escapeHtml(text)}</span></div>${word ? `<span class="report-effect ${tone}">${word}</span>` : ""}</li>`;
  const mark = item => item.right ? ["Correct", "is-good"] : item.yours && item.yours !== "Not tagged" ? ["Incorrect", "is-weak"] : ["Not answered", "is-fair"];
  const orList = items => items.map(item => `"${item.toLowerCase()}"`).join(items.length > 2 ? ", " : " or ").replace(/, ([^,]*)$/, " or $1");
  return `<h3>What really happened</h3>
    <ol class="line-list">${debrief.timeline.map(item => row(`${item.time} ${item.text}`, item.technique ? `ATT&CK: ${item.technique}` : item.evidence === "unlogged" ? "No log confirms it, so the correct finding is that persistence is unknown" : "Impact on customers", item.evidence === "unlogged" ? "Not in the logs" : item.found === null ? "In the SIEM" : item.found ? "You found it" : `You missed ${item.evidence}`, item.found === null ? "" : item.found ? "is-good" : "is-weak")).join("")}</ol>
    <h3>Your verdicts</h3>
    <ul class="line-list">${debrief.verdicts.map(item => row(item.title, `${item.yours ? `You said "${item.yours.toLowerCase()}".` : "You gave no verdict."} The evidence supports ${orList(item.answer)}. ${item.why}`, ...mark(item))).join("")}</ul>
    <h3>Your ATT&amp;CK mapping</h3>
    ${debrief.tags.length ? `<ul class="line-list">${debrief.tags.map(item => row(`${item.id}: ${item.answer}`, `${item.right ? "" : item.yours === "Not tagged" ? "You did not choose a technique. " : `You chose ${item.yours}. `}${item.why}`, ...mark(item))).join("")}</ul>` : `<p>You collected no records to map.</p>`}
    <h3>What went wrong along the way</h3>
    ${debrief.mistakes.length ? `<ul class="line-list">${debrief.mistakes.map(item => row(item.what, item.why, item.role, "")).join("")}</ul>` : `<p>No wrong attempts in any role.</p>`}
    <div class="actions"><button class="btn primary" type="button" data-open-real-case>Compare with a real case: MOVEit</button></div>`;
}

function realCaseHTML() {
  const real = lesson.realCase;
  const link = ([label, url]) => `<li><a href="${url}" target="_blank" rel="noopener noreferrer">${label}<span class="sr-only"> (opens in a new tab)</span></a></li>`;
  return `<p>${real.intro}</p>
    <h3>How it unfolded</h3>
    <dl class="kv is-prose">${real.timeline.map(([date, text]) => `<div><dt>${date}</dt><dd>${text}</dd></div>`).join("")}</dl>
    <h3>Your exercise next to MOVEit</h3>
    <div class="table-scroll" tabindex="0" role="region" aria-label="Comparison table"><table class="data-table compare-table"><thead><tr><th scope="col"><span class="sr-only">Topic</span></th><th scope="col">Your exercise</th><th scope="col">MOVEit, 2023</th></tr></thead>
      <tbody>${real.compare.map(([topic, here, there]) => `<tr><th scope="row">${topic}</th><td>${here}</td><td>${there}</td></tr>`).join("")}</tbody></table></div>
    <h3>What defenders learned</h3>
    <dl class="kv is-prose">${real.lessons.map(([title, text]) => `<div><dt>${title}</dt><dd>${text}</dd></div>`).join("")}</dl>
    <h3>Techniques and sources</h3>
    <ul class="source-list">${real.techniques.map(id => link([`ATT&amp;CK ${techniqueName(id)}`, `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`])).join("")}${real.sources.map(link).join("")}</ul>`;
}
