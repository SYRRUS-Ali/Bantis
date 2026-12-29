"use strict";

async function findingsWorkspace(content, engagement) {
  const base = `/api/engagements/${engagement.engagement_id}/findings`;
  const root = node("section", undefined, "findings");
  const notice = node("p");
  notice.setAttribute("role", "status");
  const list = node("div", undefined, "finding-list");
  const detail = node("article", undefined, "finding-detail");
  const filters = node("div", undefined, "path-controls");
  root.append(node("h2", "Review findings"), node("p", "Confirmation records operator review of the observation. It does not establish verified impact."), filters, notice, list, detail);
  content.append(root);
  let records, runs = [], editable, request = 0;
  const params = new URLSearchParams(location.hash.slice(1));
  const severity = ["informational", "low", "medium", "high", "critical"];
  const fields = {title:"Title", surface:"Affected surface", behavior:"Observed behavior",
    severity:"Severity", justification:"Severity justification", remediation:"Remediation"};

  function button(text, click) {
    const el = node("button", text, "secondary");
    el.type = "button";
    el.onclick = click;
    return el;
  }
  function select(label, values) {
    const el = node("select");
    el.setAttribute("aria-label", label);
    for (const value of values) el.add(new Option(value, value));
    return el;
  }
  const status = select("Filter by state", ["All states", "candidate", "confirmed", "dismissed", "remediation", "inconclusive", "reproduced", "defended"]);
  const level = select("Filter by severity", ["All severities", ...severity]);
  filters.append(status, level);
  status.onchange = level.onchange = () => { request++; detail.replaceChildren(); renderList(); };

  function renderList() {
    list.replaceChildren();
    for (const row of records) {
      if ((status.selectedIndex && row.state !== status.value) || (level.selectedIndex && row.severity !== level.value)) continue;
      list.append(button(`${row.title} · ${row.severity} · ${row.state} · v${row.revision}`, () => show(row.finding_id)));
    }
    if (!list.childElementCount) list.append(node("p", records.length ? "No matching findings." : "No findings recorded."));
  }

  function field(form, key, label, input) {
    const wrap = node("label", label);
    input.name = key;
    input.required = true;
    wrap.append(input);
    form.append(wrap);
    return input;
  }

  function submit(form, text, path, extra = {}, method = "POST") {
    const save = node("button", text, "primary");
    form.append(save);
    form.onsubmit = async (event) => {
      event.preventDefault();
      save.disabled = true;
      const id = ++request;
      try {
        const body = {...Object.fromEntries(new FormData(form)), ...extra};
        const saved = await api(base + path, {method, headers:{"Content-Type":"application/json"}, body:JSON.stringify(body)});
        if (!root.isConnected || id !== request) return;
        records = [saved, ...records.filter(row => row.finding_id !== saved.finding_id)];
        status.selectedIndex = level.selectedIndex = 0;
        renderList();
        await show(saved.finding_id);
      } catch (error) {
        if (id === request) notice.textContent = error.message;
        save.disabled = false;
      }
    };
  }

  function chooseRun(form, options, selected) {
    const input = field(form, "run_id", "Recorded run", select("Recorded run", []));
    input.add(new Option("Choose a terminal run", ""));
    for (const run of options) input.add(new Option(`${timelineTime(run.created_at)} · ${run.scenario_id} · ${run.target_name} · ${run.state} · ${run.run_id}`, run.run_id));
    input.value = selected || "";
    return input;
  }

  function editor(record) {
    request++;
    const form = node("form");
    detail.replaceChildren(node("h3", record ? "Edit and return to candidate" : "New candidate"), form);
    if (!record) {
      const run = chooseRun(form, runs, params.get("run"));
      const step = field(form, "step_id", "Observation", select("Observation", []));
      run.onchange = () => {
        step.replaceChildren();
        const observations = runs.find(item => item.run_id === run.value)?.steps || [];
        for (const item of observations) step.add(new Option(`${item.sequence} · ${item.code} · ${timelineTime(item.at)}`, item.step_id));
        if (run.value === params.get("run") && params.has("step")) step.value = params.get("step");
        else step.selectedIndex = observations.length - 1;
      };
      run.onchange();
    }
    for (const [key, label] of Object.entries(fields)) {
      const input = key === "severity" ? select(label, severity) : node(["title", "surface"].includes(key) ? "input" : "textarea");
      if (key !== "severity") input.maxLength = {title:140, surface:200}[key] || 1000;
      if (record) input.value = record[key];
      field(form, key, label, input);
    }
    form.append(node("small", "Use concise observations. Omit credentials and raw output. Sensitive fields may be redacted."));
    if (record) submit(form, "Save changes", "/" + record.finding_id, {revision:record.revision}, "PUT");
    else submit(form, "Save candidate", "");
  }

  function reference(source, label) {
    const link = node("a", label, "workbench-link");
    link.href = `/exercises#run=${source.run_id}&step=${source.step.step_id}`;
    detail.append(link, node("p", `${source.scenario_id} · ${source.step.code} · ${timelineTime(source.step.at)} · Scope revision ${source.scope_revision}`),
      node("p", `Run: ${source.run_id} · Attempt: ${source.attempt_id} · Step: ${source.step.step_id}`),
      node("p", `Terminal event: ${source.event_id} · ${source.state} · ${source.outcome || "No outcome"} · Delivery unverified`));
  }

  async function show(identity) {
    const id = ++request;
    detail.replaceChildren();
    notice.textContent = "Loading finding…";
    try {
      const record = await api(base + "/" + identity);
      if (id !== request || !root.isConnected) return;
      notice.textContent = "";
      const download = node("a", "Export redacted JSON", "workbench-link");
      download.href = base + "/" + identity + "/export";
      detail.append(node("h3", record.title), node("p", `${record.state} · Revision ${record.revision} · ${record.target_id}`), download);
      for (const [key, label] of Object.entries(fields)) {
        if (key !== "title") detail.append(node("h4", label), node("p", record[key]));
      }
      reference(record.evidence, "Inspect original observation");
      detail.append(node("p", "Technique and control mappings require linked incident evidence. No incident is assigned.", "fine-print"), node("h3", "Review history"));
      for (const version of record.history) {
        detail.append(node("p", `v${version.revision} · ${timelineTime(version.at)} · ${version.actor} · ${version.operation} · ${version.state} · ${version.reason || version.title}`));
        if (version.retest) reference(version.retest, "Inspect retest");
      }
      if (!editable) return;
      detail.append(button("Edit finding", () => editor(record)));
      const decisions = {candidate:["confirmed", "dismissed"], confirmed:["remediation"], reproduced:["remediation"]}[record.state];
      const retest = ["remediation", "inconclusive"].includes(record.state);
      if (!decisions && !retest) return;
      const form = node("form");
      detail.append(node("h3", retest ? "Retest evidence" : "Operator review"), form);
      if (retest) {
        const eligible = runs.filter(run => run.target_id === record.target_id &&
          run.scenario_id === record.evidence.scenario_id && run.created_at > record.at);
        if (!eligible.length) {
          form.append(node("p", "No newer matching run is available. Refresh context after recording a new exercise."));
          return;
        }
        form.append(node("p", "Choose a matching run started after this decision. No-op results are always inconclusive."));
        chooseRun(form, eligible);
      } else field(form, "decision", "Decision", select("Decision", decisions));
      field(form, "reason", "Reason", node("textarea")).maxLength = 1000;
      submit(form, retest ? "Record retest" : "Save review", "/" + identity + (retest ? "/retest" : "/review"), {revision:record.revision});
    } catch (error) { if (id === request) notice.textContent = error.message; }
  }

  try {
    const data = await api(base);
    records = data.items;
    editable = data.edit;
    renderList();
    if (!editable) {
      notice.textContent = "Read only. Finding changes are disabled by the host.";
      return;
    }
    const capability = await api("/api/exercises/capabilities");
    if (capability.read) {
      const history = await api("/api/exercises?engagement_id=" + engagement.engagement_id);
      const requested = params.get("run");
      if (requested && /^run_[a-f0-9]{32}$/.test(requested) && !history.some(run => run.run_id === requested)) {
        const archived = await api("/api/exercises/" + requested);
        if (archived.engagement_id !== engagement.engagement_id) throw new Error("Run outside selected engagement.");
        history.push(archived);
      }
      runs = history.filter(run => !["queued", "running", "cancellation_requested"].includes(run.state));
    }
    if (!runs.length) notice.textContent = "No terminal runs available. Record an exercise before creating a candidate.";
    else {
      filters.append(button("New candidate", () => editor()));
      if (params.has("run") && !request) editor();
    }
  } catch (error) { notice.textContent = error.message; }
}