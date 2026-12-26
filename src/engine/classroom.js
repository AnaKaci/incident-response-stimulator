// Classes: a teacher makes a class and hands out its code, students join with the code, and the
// teacher sees where each of them is. Loaded after src/app.js. The Firestore calls are in
// src/services/auth.js, and who may read what is decided by firestore.rules.
(function setupClassroom() {
  const STUCK_SECONDS = 300;
  const HERE_MS = 5 * 60 * 1000;
  const NOT_SWITCHED_ON = "Classes aren't switched on for this site yet. The site owner has to publish the latest firestore.rules in Firebase.";
  const TRY_AGAIN = "That didn't work. Check your connection and try again.";

  const api = () => window.SimAuth?.user && window.SimAuth.classes ? window.SimAuth.classes : null;
  const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;
  const problem = error => error?.code === "permission-denied" ? NOT_SWITCHED_ON : TRY_AGAIN;

  let membership = null; // the class this account joined: { code, name, ownerName }
  let taught = null;     // the classes this account made, or null until they are loaded
  let open = null;       // the class on screen: { code, name, members, loaded, error }
  let stopWatching = null;
  let confirming = "";   // the button that waits for a second click
  let account = null;

  // ----- What a student's class gets to see -----
  // Counts, scores and texts the app wrote itself. Nothing a student typed is in here.
  function roleProgress(role) {
    state.role = role;
    const { objectives, index, next, allDone } = missionPosition();
    const steps = objectives.flatMap(objective => objective.steps);
    const skills = roleSkills();
    return {
      role,
      objective: index + 1,
      step: allDone || !next ? "" : next.label,
      waiting: Boolean(next && (next.owner || next.blocked)),
      seconds: state.stepClock[role]?.seconds || 0,
      done: steps.filter(step => step.done).length,
      total: steps.length,
      hints: steps.filter(step => step.hint && state.hints[`${role}:${step.hint}`]).map(step => ({ step: step.label, count: state.hints[`${role}:${step.hint}`] })),
      skills: skills.map(([name, value]) => ({ name, value: Math.round(value) })),
      score: Math.max(0, Math.round(skills.reduce((sum, item) => sum + item[1], 0) / skills.length) - HINT_COST * hintsUsed(role))
    };
  }

  function progressSummary() {
    const playing = state.role;
    const roles = [...new Set([...Object.keys(state.stepClock), playing])];
    const mistakes = new Map();
    state.mistakes.forEach(({ role, what, why }) => {
      const entry = mistakes.get(what) || { role, what, why: String(why).slice(0, 400), count: 0 };
      entry.count += 1;
      mistakes.set(what, entry);
    });
    try {
      return {
        playing,
        difficulty: state.difficulty,
        closed: state.incidentClock.closedAt !== null,
        roles: roles.map(roleProgress),
        mistakes: [...mistakes.values()],
        at: Date.now()
      };
    } finally {
      state.role = playing;
    }
  }

  // Called with every save to the account, about once a minute.
  async function share() {
    const classes = api();
    if (!classes || !membership || !state.scenarioStarted) return;
    const { code } = membership;
    const summary = progressSummary();
    try {
      await classes.share(code, state.scenarioId, summary);
    } catch (error) {
      if (error?.code !== "permission-denied") return;
      // Refused: the teacher closed the class or removed this student.
      const still = await classes.isMember(code).catch(() => true);
      if (still || membership?.code !== code) return;
      membership = null;
      window.SimAuth.saveProfile({ classCode: "" }).catch(() => {});
      toast("You're no longer in the class", "Your teacher closed it or removed you. Your own progress is still saved.");
      render();
    }
  }

  // Seconds spent on the current step, counted only while that role is being played.
  function tick(seconds) {
    const label = missionPosition().next?.label || "";
    const clock = state.stepClock[state.role];
    if (!clock || clock.label !== label) state.stepClock[state.role] = { label, seconds: 0 };
    else clock.seconds += seconds;
  }

  // ----- Reading what students sent -----
  // Their browsers wrote these documents, so every value is checked before it is used.
  const text = (value, max = 200) => typeof value === "string" ? value.slice(0, max) : "";
  const number = (value, max = 1e6) => Number.isFinite(value) ? clamp(Math.round(value), 0, max) : 0;
  const list = value => Array.isArray(value) ? value.slice(0, 60).filter(item => item && typeof item === "object") : [];

  function readRun(raw) {
    if (!raw || typeof raw !== "object") return null;
    return {
      playing: text(raw.playing),
      closed: raw.closed === true,
      at: Number.isFinite(raw.at) ? raw.at : 0,
      roles: list(raw.roles).map(item => ({
        role: text(item.role), objective: number(item.objective, 99), step: text(item.step), waiting: item.waiting === true,
        seconds: number(item.seconds), done: number(item.done, 999), total: number(item.total, 999), score: number(item.score, 100),
        hints: list(item.hints).map(hint => ({ step: text(hint.step), count: number(hint.count, 99) })),
        skills: list(item.skills).map(skill => ({ name: text(skill.name), value: number(skill.value, 100) }))
      })),
      mistakes: list(raw.mistakes).map(item => ({ role: text(item.role), what: text(item.what), why: text(item.why, 400), count: number(item.count, 999) }))
    };
  }

  function studentsIn(scenarioId) {
    return open.members.map(member => {
      const run = readRun(member.runs?.[scenarioId]);
      const result = readRun(member.results?.[scenarioId]);
      return { uid: member.uid, name: text(member.name, 80) || "No name", run, result, now: run?.roles.find(item => item.role === run.playing) || null };
    }).sort((a, b) => a.name.localeCompare(b.name));
  }

  const playable = () => scenarioCatalog.filter(item => item.referenceImplementation);
  const playersOf = id => open.members.filter(member => member.runs?.[id] || member.results?.[id]).length;

  function ago(at) {
    const minutes = Math.floor((Date.now() - at) / 60000);
    if (!at) return "Never";
    if (minutes < 2) return "Just now";
    if (minutes < 60) return `${minutes} min ago`;
    if (minutes < 48 * 60) return `${plural(Math.max(1, Math.round(minutes / 60)), "hour")} ago`;
    return `${Math.round(minutes / 1440)} days ago`;
  }

  const names = students => {
    const shown = students.slice(0, 6).map(item => escapeHtml(item.name)).join(", ");
    return students.length > 6 ? `${shown} and ${students.length - 6} more` : shown;
  };
  const row = (title, lines, side, tone = "") => `<li><div class="line-text"><b>${title}</b>${lines.filter(Boolean).map(line => `<span>${line}</span>`).join("")}</div><span class="class-side ${tone}">${side}</span></li>`;
  const empty = message => `<p class="empty">${message}</p>`;
  const rows = items => `<ul class="line-list">${items.join("")}</ul>`;

  // ----- The four tabs of a class -----
  function stepsHTML(students) {
    const groups = new Map();
    students.filter(item => item.run && !item.run.closed && item.now?.step).forEach(item => {
      const key = `${item.now.role}|${item.now.step}`;
      const group = groups.get(key) || { role: item.now.role, step: item.now.step, objective: item.now.objective, waiting: item.now.waiting, students: [], stuck: [] };
      group.students.push(item);
      if (item.now.seconds >= STUCK_SECONDS && !item.now.waiting) group.stuck.push(item);
      groups.set(key, group);
    });
    const sorted = [...groups.values()].sort((a, b) => b.stuck.length - a.stuck.length || b.students.length - a.students.length);
    const hints = new Map();
    students.forEach(item => (item.run || item.result)?.roles.forEach(role => role.hints.forEach(hint => {
      const key = `${role.role}|${hint.step}`;
      const entry = hints.get(key) || { role: role.role, step: hint.step, students: [], count: 0 };
      entry.students.push(item);
      entry.count += hint.count;
      hints.set(key, entry);
    })));
    const asked = [...hints.values()].sort((a, b) => b.students.length - a.students.length || b.count - a.count).slice(0, 8);
    return `<h3>Steps students are on</h3>
      ${sorted.length ? rows(sorted.map(group => row(escapeHtml(group.step), [
        `${escapeHtml(group.role)}, objective ${group.objective}${group.waiting ? ", waiting for another role" : ""}`,
        names(group.students)
      ], group.stuck.length ? `${group.stuck.length} of ${group.students.length} here over 5 min` : plural(group.students.length, "student"), group.stuck.length ? "is-stuck" : ""))) : empty("Nobody is in the middle of this exercise.")}
      <h3>Steps where they took hints</h3>
      ${asked.length ? rows(asked.map(entry => row(escapeHtml(entry.step), [escapeHtml(entry.role), names(entry.students)], plural(entry.count, "hint")))) : empty("No hints taken yet.")}`;
  }

  function mistakesHTML(students) {
    const all = new Map();
    students.forEach(item => {
      // A student who restarted has an old result and a new run. The same mistake counts once.
      const own = new Map();
      [item.result, item.run].forEach(run => run?.mistakes.forEach(mistake => own.set(mistake.what, mistake)));
      own.forEach(mistake => {
        const entry = all.get(mistake.what) || { ...mistake, students: [] };
        entry.students.push(item);
        all.set(mistake.what, entry);
      });
    });
    const sorted = [...all.values()].sort((a, b) => b.students.length - a.students.length).slice(0, 15);
    return sorted.length
      ? rows(sorted.map(entry => row(escapeHtml(entry.what.replace(/^You /, "").replace(/^Your /, "").replace(/^./, first => first.toUpperCase())), [escapeHtml(entry.why), `${escapeHtml(entry.role)}: ${names(entry.students)}`], plural(entry.students.length, "student"))))
      : empty("No wrong answers yet.");
  }

  function scoresHTML(students) {
    const byRole = new Map();
    students.forEach(item => item.result?.roles.forEach(role => {
      const entry = byRole.get(role.role) || { scores: [], skills: new Map() };
      entry.scores.push(role.score);
      role.skills.forEach(skill => entry.skills.set(skill.name, [...(entry.skills.get(skill.name) || []), skill.value]));
      byRole.set(role.role, entry);
    }));
    const average = values => Math.round(values.reduce((sum, value) => sum + value, 0) / values.length);
    if (!byRole.size) return empty("Scores appear once a student closes the incident.");
    return [...byRole].map(([role, { scores, skills }]) => `<h3>${escapeHtml(role)}: ${average(scores)} out of 100 on average, ${plural(scores.length, "student")}</h3>
      <ul class="score-list">${[...skills].map(([name, values]) => [name, average(values)]).sort((a, b) => a[1] - b[1]).map(([name, value]) => `<li class="score-row class-score ${value >= 75 ? "is-good" : value >= 60 ? "is-fair" : "is-weak"}"><span>${escapeHtml(name)}</span><span class="score-bar" aria-hidden="true"><span style="width:${value}%"></span></span><b>${value}</b></li>`).join("")}</ul>`).join("");
  }

  function studentsHTML(students) {
    if (!students.length) return empty(`Nobody has joined yet. Give your students the code ${showCode(open.code)}.`);
    const cells = item => {
      const last = item.run || item.result;
      const step = !last ? "Not started" : last.closed || !item.now ? "Finished" : item.now.step ? escapeHtml(item.now.step) : "All steps done";
      const minutes = Math.floor((item.now?.seconds || 0) / 60);
      const under = last && !last.closed && item.now ? `${escapeHtml(item.now.role)}, ${item.now.done} of ${item.now.total} steps${item.now.step && minutes ? `, ${minutes} min on this one` : ""}` : "";
      const hints = last ? last.roles.reduce((sum, role) => sum + role.hints.reduce((all, hint) => all + hint.count, 0), 0) : 0;
      const wrong = last ? last.mistakes.reduce((sum, mistake) => sum + mistake.count, 0) : 0;
      const asking = confirming === `remove:${item.uid}`;
      return `<tr><th scope="row">${escapeHtml(item.name)}</th><td>${step}${under ? `<span class="class-under">${under}</span>` : ""}</td><td>${hints}</td><td>${wrong}</td><td>${last ? ago(last.at) : "Never"}</td>
        <td><button class="btn ghost" type="button" data-class-remove="${escapeHtml(item.uid)}" aria-label="${asking ? "Confirm: remove" : "Remove"} ${escapeHtml(item.name)}">${asking ? "Confirm" : "Remove"}</button></td></tr>`;
    };
    return `<div class="table-scroll" tabindex="0" role="region" aria-label="Students"><table class="data-table class-table"><thead><tr><th scope="col">Student</th><th scope="col">Now</th><th scope="col">Hints</th><th scope="col">Wrong answers</th><th scope="col">Last active</th><th scope="col"><span class="sr-only">Remove</span></th></tr></thead><tbody>${students.map(cells).join("")}</tbody></table></div>`;
  }

  // ----- The page -----
  const showCode = code => `${code.slice(0, 4)}-${code.slice(4)}`;
  const readCode = value => value.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const say = (id, message) => setText($(id), message);

  // The view is rebuilt as students work, so the button in use gets the keyboard back.
  function keepFocus(run) {
    const held = document.activeElement?.closest?.("[data-class-remove]")?.dataset.classRemove;
    run();
    if (held && !document.activeElement?.closest?.("[data-class-remove]")) [...document.querySelectorAll("[data-class-remove]")].find(button => button.dataset.classRemove === held)?.focus({ preventScroll: true });
  }

  function render() {
    if (document.body.dataset.activePage !== "classes") return;
    $("classJoinForm").hidden = Boolean(membership);
    $("classJoined").hidden = !membership;
    if (membership) {
      setText($("classJoinedName"), membership.name);
      setText($("classJoinedText"), membership.ownerName ? `Taught by ${membership.ownerName}. Your progress is shared about once a minute while you play.` : "Your progress is shared about once a minute while you play.");
      setText($("classLeaveBtn"), confirming === "leave" ? "Confirm: leave and delete what they see" : "Leave class");
    }
    if (setHTML($("classList"), taught === null ? `<li class="empty">Loading your classes.</li>` : !taught.length ? `<li class="empty">You have no classes yet.</li>` : taught.map(item => `<li><div class="line-text"><b>${escapeHtml(item.name)}</b><span>Code ${showCode(item.code)}</span></div><button class="btn ${open?.code === item.code ? "" : "primary"}" type="button" data-class-open="${item.code}" ${open?.code === item.code ? "disabled" : ""}>${open?.code === item.code ? "Shown above" : "Open"}<span class="sr-only"> ${escapeHtml(item.name)}</span></button></li>`).join(""))) {
      $("classList").querySelectorAll("[data-class-open]").forEach(button => button.addEventListener("click", () => openClass(button.dataset.classOpen)));
    }
    $("classView").hidden = !open;
    if (open) keepFocus(renderClass);
  }

  function renderClass() {
    setText($("classViewTitle"), open.name);
    setText($("classCode"), showCode(open.code));
    setText($("classDeleteBtn"), confirming === "delete" ? "Confirm: delete class and its records" : "Delete class");
    const select = $("classScenario");
    const options = playable();
    if (setHTML(select, options.map(item => `<option value="${item.id}">${escapeHtml(item.title)} (${playersOf(item.id)})</option>`).join("")) && open.scenario) select.value = open.scenario;
    // Opens on the exercise most of the class has played, and stays on what the teacher picks.
    if (!open.picked) {
      open.scenario = options.slice().sort((a, b) => playersOf(b.id) - playersOf(a.id))[0]?.id || "";
      select.value = open.scenario;
    }
    const students = studentsIn(open.scenario);
    const playing = students.filter(item => item.run && !item.run.closed);
    const here = playing.filter(item => Date.now() - item.run.at < HERE_MS).length;
    setText($("classSummary"), open.error || (!open.loaded ? "Loading students." : `${plural(students.length, "student")} in the class. ${playing.length} in this exercise, ${here} active in the last 5 minutes, ${students.filter(item => item.result).length} finished.`));
    setHTML($("classSteps"), stepsHTML(students));
    setHTML($("classMistakes"), mistakesHTML(students));
    setHTML($("classScores"), scoresHTML(students));
    if (setHTML($("classStudents"), studentsHTML(students))) {
      $("classStudents").querySelectorAll("[data-class-remove]").forEach(button => button.addEventListener("click", () => removeStudent(button.dataset.classRemove)));
    }
    window.PageViews.mark("class", "students", { count: students.length });
  }

  // Deleting asks for a second click on the same button.
  function confirmed(key) {
    if (confirming === key) {
      confirming = "";
      return true;
    }
    confirming = key;
    render();
    return false;
  }

  function closeClass() {
    if (stopWatching) stopWatching();
    stopWatching = null;
    open = null;
  }

  function openClass(code) {
    const item = taught?.find(entry => entry.code === code);
    if (!item || !api()) return;
    closeClass();
    confirming = "";
    open = { ...item, members: [], loaded: false, error: "", scenario: "", picked: false };
    say("classViewNote", "");
    watch();
    render();
    $("classViewTitle").focus();
  }

  function watch() {
    const current = open;
    stopWatching = api().watch(current.code, members => {
      if (open !== current) return;
      Object.assign(current, { members, loaded: true, error: "" });
      render();
    }, error => {
      if (open !== current) return;
      current.error = problem(error);
      render();
    });
  }

  async function removeStudent(uid) {
    if (!confirmed(`remove:${uid}`)) return;
    try {
      await api().remove(open.code, uid);
      say("classViewNote", "Student removed. Anyone who still has the code can join again.");
    } catch (error) {
      say("classViewNote", problem(error));
    }
    render();
  }

  async function loadTaught() {
    const classes = api();
    if (!classes) return;
    const who = account;
    try {
      const found = await classes.mine();
      if (who !== account) return;
      taught = found.sort((a, b) => a.name.localeCompare(b.name));
      say("classCreateNote", "");
    } catch (error) {
      if (who !== account) return;
      taught = taught || [];
      say("classCreateNote", problem(error));
    }
    render();
  }

  // Runs one request at a time per form; its button is off until the answer is there.
  async function submit(event, noteId, work) {
    event.preventDefault();
    const button = event.target.querySelector("button");
    if (button.disabled) return;
    if (!api()) return say(noteId, "Sign in first.");
    button.disabled = true;
    say(noteId, "");
    try {
      await work();
    } catch (error) {
      say(noteId, problem(error));
    } finally {
      button.disabled = false;
      if ($(noteId).textContent) event.target.querySelector("input").focus();
    }
  }

  $("classJoinForm").addEventListener("submit", event => submit(event, "classJoinNote", async () => {
    const code = readCode($("classCodeInput").value);
    if (code.length !== 8) return say("classJoinNote", "A class code has eight letters and numbers, like K7QM-3XPA.");
    const found = await api().find(code);
    if (!found) return say("classJoinNote", "No class has this code. Check it with your teacher.");
    if (found.owner === window.SimAuth.user.uid) return say("classJoinNote", "This is your own class. Open it below.");
    await api().join(code);
    await window.SimAuth.saveProfile({ classCode: code });
    membership = found;
    $("classCodeInput").value = "";
    render();
    $("classJoinedName").focus();
    share();
  }));

  $("classCreateForm").addEventListener("submit", event => submit(event, "classCreateNote", async () => {
    const name = $("classNameInput").value.trim();
    if (!name) return say("classCreateNote", "Enter a name for the class.");
    const code = await api().create(name);
    taught = [...(taught || []), { code, name }].sort((a, b) => a.name.localeCompare(b.name));
    $("classNameInput").value = "";
    openClass(code);
  }));

  $("classLeaveBtn").addEventListener("click", async () => {
    if (!membership || !confirmed("leave")) return;
    try {
      await api().leave(membership.code);
      await window.SimAuth.saveProfile({ classCode: "" });
      membership = null;
      say("classJoinNote", "You left the class. Your teacher can't see your progress any more.");
    } catch (error) {
      say("classJoinNote", problem(error));
    }
    render();
  });

  $("classDeleteBtn").addEventListener("click", async () => {
    if (!open || !confirmed("delete")) return;
    const { code, name } = open;
    try {
      await api().close(code);
      closeClass();
      taught = taught.filter(item => item.code !== code);
      say("classCreateNote", `${name} is deleted.`);
    } catch (error) {
      say("classViewNote", problem(error));
    }
    render();
  });

  $("classCopyBtn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(showCode(open.code));
      say("classViewNote", "Code copied.");
    } catch (error) {
      say("classViewNote", "Copying didn't work. Select the code and copy it by hand.");
    }
  });

  $("classScenario").addEventListener("change", event => {
    open.scenario = event.target.value;
    open.picked = true;
    render();
  });

  // Students are followed live only while the page is on screen.
  function showing(page) {
    if (page !== "classes") {
      if (stopWatching) stopWatching();
      stopWatching = null;
      confirming = "";
      return;
    }
    if (taught === null) loadTaught();
    if (open && !stopWatching && api()) watch();
    render();
  }
  window.setInterval(() => { if (open && stopWatching) render(); }, 30000);

  window.addEventListener("simauth:change", async () => {
    const uid = window.SimAuth?.user?.uid || null;
    if (uid === account) return;
    account = uid;
    closeClass();
    membership = null;
    taught = null;
    confirming = "";
    ["classJoinNote", "classCreateNote", "classViewNote"].forEach(id => say(id, ""));
    if (!uid || !api()) return;
    if (document.body.dataset.activePage === "classes") loadTaught();
    try {
      const code = (await window.SimAuth.loadProfile())?.classCode;
      const found = code ? await api().find(code) : null;
      if (account !== uid || !code || membership) return;
      if (found) membership = found;
      else window.SimAuth.saveProfile({ classCode: "" }).catch(() => {});
      render();
    } catch (error) { /* looked up again at the next sign-in */ }
  });
  if (window.SimAuth?.ready) window.dispatchEvent(new CustomEvent("simauth:change"));

  window.Classroom = { share, tick, showing };
})();
