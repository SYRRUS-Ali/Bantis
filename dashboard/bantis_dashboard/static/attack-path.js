"use strict";

// The cursor moves over observations. Only a complete server snapshot can extend the path.
function attackPath(panel, runs, onCancel) {
  const names = {
    queued: "Launch accepted", running: "Dispatch intent", cancellation_requested: "Cancellation requested",
    cancelled: "Cancellation confirmed", unknown: "Outcome uncertain", blocked: "Dispatch blocked",
    completed: "Scenario returned", failed: "Execution failed"
  };
  const root = node("section", undefined, "attack-path");
  root.setAttribute("aria-label", "Attack Path");
  panel.append(root);
  const picker = node("select");
  picker.setAttribute("aria-label", "Recorded exercise");
  for (const run of runs) picker.add(new Option(`${timelineTime(run.created_at)} · ${run.scenario_id} · ${run.run_id}`, run.run_id));
  picker.add(new Option("Fixture preview · interrupted worker", "preview"));
  if (!runs.length) picker.add(new Option("Choose a preview", "", true, true), 0);
  const params = new URLSearchParams(location.hash.slice(1));
  if (runs.some(run => run.run_id === params.get("run"))) picker.value = params.get("run");
  const path = node("div");
  root.append(node("h2", "Attack Path"), picker, path);
  let dispose = () => {};

  function select() {
    dispose();
    path.replaceChildren();
    if (!picker.value) return;
    const preview = picker.value === "preview";
    let run = preview ? fixture() : runs.find(item => item.run_id === picker.value);
    let index = run.steps.length - 1;
    const requested = run.run_id === params.get("run") ? run.steps.findIndex(step => step.step_id === params.get("step")) : -1;
    if (requested >= 0) index = requested;
    let following = activeExercise(run) && requested < 0;
    let timer, poll, stopped = false, stale = false;
    const controller = new AbortController();
    dispose = () => {
      stopped = true;
      clearTimeout(timer);
      clearTimeout(poll);
      controller.abort();
    };
    const status = node("p", undefined, "path-status");
    status.setAttribute("role", "status");
    const context = node("p", `${run.target_name} · ${run.target_id} · Approved revision ${run.scope_revision}`);
    const summary = node("p");
    const controls = node("div", undefined, "path-controls");
    function button(title, action) {
      const el = node("button", title, "secondary");
      el.type = "button";
      el.addEventListener("click", action);
      return el;
    }
    const previous = button("Previous step", () => seek(index - 1));
    const next = button("Next step", () => seek(index + 1));
    const restart = button("Restart playback", () => seek(0));
    const play = button("Play", () => {
      if (timer) return seek(index);
      following = false;
      if (index === run.steps.length - 1) index = 0;
      schedule();
      draw();
    });
    const speed = node("select");
    speed.setAttribute("aria-label", "Playback speed");
    for (const rate of [0.5, 1, 2, 4]) speed.add(new Option(rate + "×", rate, false, rate === 1));
    speed.onchange = () => { if (timer) schedule(); };
    const latest = button("Follow latest", () => seek(run.steps.length - 1, true));
    controls.append(previous, play, next, restart, speed, latest);
    const graph = node("ol", undefined, "path-steps");
    graph.setAttribute("aria-label", "Recorded transitions");
    const evidence = node("article", undefined, "path-evidence");
    const cancel = button("Cancel exercise", () => onCancel(run, cancel));
    path.append(status, context, summary, controls, graph, evidence,
      node("p", "Scenario IDs are catalog references. No observed technique or incident is linked here. Control mapping applies to incidents and coverage reports.", "fine-print"));
    if (!preview && onCancel) path.append(cancel);

    function schedule() {
      clearTimeout(timer);
      timer = setTimeout(() => {
        index++;
        if (index < run.steps.length - 1) schedule();
        else timer = null;
        draw();
      }, 1600 / Number(speed.value));
    }
    function seek(position, follow = false) {
      clearTimeout(timer);
      timer = null;
      following = follow;
      index = position;
      draw();
    }
    function describe() {
      const mode = preview ? "Fixture preview · synthetic data" : following ? "Live observation" : "Archive replay";
      const label = `${mode} · Step ${index + 1} of ${run.steps.length}` +
        (stale ? " · Stale or incomplete snapshot. Retrying…" : "");
      if (status.textContent !== label) status.textContent = label;
      status.classList.toggle("path-warning", stale);
      summary.textContent = `Latest record: ${run.state} · Outcome: ${run.outcome || "not observed"} · Cleanup: ${run.cleanup} · Evidence: ${run.delivery} / ${run.transport.state}`;
      cancel.hidden = !activeExercise(run);
      latest.hidden = !activeExercise(run);
      previous.disabled = index === 0;
      next.disabled = index === run.steps.length - 1;
      play.disabled = run.steps.length < 2;
      play.textContent = timer ? "Pause" : "Play";
    }
    function draw() {
      describe();
      const focus = graph.contains(document.activeElement);
      graph.replaceChildren();
      const start = Math.max(0, Math.min(index - 3, run.steps.length - 7));
      run.steps.slice(start, start + 7).forEach((step, offset) => {
        const position = start + offset;
        const li = node("li");
        const el = button(`${step.sequence} · ${names[step.state] || step.state}`, () => seek(position));
        el.append(node("small", timelineTime(step.at)));
        if (position === index) el.setAttribute("aria-current", "step");
        li.append(el);
        graph.append(li);
        if (focus && position === index) el.focus({preventScroll:true});
      });
      const step = run.steps[index];
      evidence.replaceChildren(node("h3", names[step.state] || step.state),
        node("p", `${step.state} · ${step.code.replaceAll("_", " ")} · ${timelineTime(step.at)}`),
        node("p", `Run: ${run.run_id}`), node("p", `Attempt: ${step.attempt_id}`),
        node("p", `Observation: ${step.step_id}`));
      if (step.recorder) {
        const {service, version, revision} = step.recorder;
        evidence.append(node("p", `Recorded by ${service} ${version} · Revision ${revision || "unreported"}`));
      }
      evidence.classList.toggle("path-warning", ["blocked", "failed", "unknown"].includes(step.state));
      if (!activeExercise(run) && index === run.steps.length - 1) {
        evidence.append(node("p", `Terminal event ID: ${run.event_id} · Outcome: ${run.outcome || "not observed"}`));
      }
      const context = {
        queued: "Admission checked the approved target, scenario, time window and stop state.",
        running: "The worker rechecked scope and committed dispatch intent. Target effects cannot be inferred from intent.",
        blocked: "Dispatch did not proceed. Review the recorded reason before requesting another run.",
        unknown: "Worker ownership was lost. No automatic retry was authorized.",
        cancellation_requested: "The worker has not confirmed cancellation."
      }[step.state];
      if (context) evidence.append(node("p", context));
      if (preview) return;
      if (!activeExercise(run)) {
        const finding = node("a", "Review in Findings", "workbench-link");
        finding.href = `/findings#run=${run.run_id}&step=${step.step_id}`;
        evidence.append(finding);
      }
      const code = node("details");
      code.append(node("summary", "Code · current checkout"));
      code.ontoggle = async () => {
        if (!code.open || code.childElementCount > 1) return;
        const output = node("pre", "Loading source…");
        code.append(output);
        try {
          const data = await api(`/api/exercises/${run.run_id}/steps/${step.step_id}/code`, {signal:controller.signal});
          output.textContent = data.code ? `${data.path} · ${data.symbol} · lines ${data.start_line}–${data.end_line}\n${data.code}` : data.detail;
        } catch { output.textContent = "Source unavailable."; }
      };
      evidence.append(code);
    }
    async function sync() {
      try {
        const snapshot = await api(`/api/exercises/${run.run_id}`, {signal:AbortSignal.any([controller.signal, AbortSignal.timeout(8000)])});
        if (stopped) return;
        if (!consistent(run, snapshot)) throw new Error("Incomplete path");
        stale = false;
        const grew = snapshot.steps.length > run.steps.length;
        run = snapshot;
        runs[runs.findIndex(item => item.run_id === run.run_id)] = run;
        if (following) index = run.steps.length - 1;
        if (!activeExercise(run)) following = false;
        if (grew) draw();
        else describe();
      } catch {
        if (stopped) return;
        stale = true;
        describe();
      }
      if (activeExercise(run)) poll = setTimeout(sync, 2000);
    }
    if (!consistent(run, run)) {
      path.replaceChildren(node("p", "Incomplete history. Refresh context to resynchronize."));
      return;
    }
    draw();
    if (activeExercise(run)) poll = setTimeout(sync, 2000);
  }

  function consistent(before, after) {
    const ids = new Set();
    return ["run_id", "attempt_id", "engagement_id", "target_id", "scenario_id", "event_id", "scope_revision"]
      .every(key => before[key] === after[key]) &&
      after.steps.length >= before.steps.length && after.step_count === after.steps.length &&
      after.steps.at(-1)?.state === after.state && after.steps.every((step, i) => {
        if (!step.step_id || ids.has(step.step_id)) return false;
        ids.add(step.step_id);
        const old = before.steps[i];
        return step.sequence === i + 1 && step.attempt_id === after.attempt_id &&
          (!old || ["step_id", "at", "state", "code"].every(key => old[key] === step[key]));
      });
  }

  function fixture() {
    return {
      run_id:"preview", target_name:"Synthetic target", target_id:"fixture", scope_revision:1,
      state:"unknown", cleanup:"unknown", delivery:"simulated", transport:{state:"no delivery"},
      attempt_id:"preview-attempt", event_id:"preview-event", step_count:3,
      steps:["queued", "running", "unknown"].map((state, i) => ({
        state, sequence:i + 1, step_id:`preview-${i + 1}`, attempt_id:"preview-attempt",
        code:["launch_accepted", "dispatch_intent_committed", "worker_ownership_lost_no_retry"][i],
        at:`2026-01-01T00:00:0${i}.123456Z`
      }))
    };
  }
  picker.onchange = select;
  select();
  return () => dispose();
}