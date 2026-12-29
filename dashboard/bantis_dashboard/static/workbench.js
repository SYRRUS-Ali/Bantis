"use strict";

function activeExercise(run) {
  return ["queued", "running", "cancellation_requested"].includes(run.state);
}

async function exerciseHistory(engagementId) {
  const runs = await api("/api/exercises?engagement_id=" + encodeURIComponent(engagementId));
  const requested = new URLSearchParams(location.hash.slice(1)).get("run");
  if (!requested || runs.some(run => run.run_id === requested)) return runs;
  if (!/^run_[a-f0-9]{32}$/.test(requested)) throw new Error("Invalid run reference.");
  const archived = await api("/api/exercises/" + requested);
  if (archived.engagement_id !== engagementId) throw new Error("Run outside selected engagement.");
  return [...runs, archived];
}

const Workbench = (() => {
  const get = (id) => document.getElementById(id);
  let closePath;
  let generation = 0;
  let selected = "";
  let launchKey = null;
  try { selected = sessionStorage.getItem("bantis-engagement") || ""; } catch {}
  function clearObservation() {
    if (["/exercises", "/findings"].includes(location.pathname) && location.hash) {
      history.replaceState(null, "", location.pathname);
    }
  }
  function reset() {
    closePath?.();
    generation++; launchKey = null;
    get("workspace-context-refresh").disabled = false;
    selected = "";
    try { sessionStorage.removeItem("bantis-engagement"); } catch {}
    get("workspace-engagement").replaceChildren(new Option("No engagement selected", ""));
    get("workspace-context-status").textContent = "No scope loaded.";
    get("workbench-content").replaceChildren(); get("workbench-cards").replaceChildren();
  }
  function link(text, href) { const a = node("a", text, "workbench-link"); a.href = href; return a; }
  function render(item, observed) {
    const content = get("workbench-content"); content.replaceChildren();
    const cards = get("workbench-cards"); cards.replaceChildren();
    const page = location.pathname.slice(1);
    const title = { targets: "Approved target scope.", exercises: "Exercises / Attack Path.", findings: "Findings / Retests.", evidence: "Evidence workspace." };
    get("workbench-title").textContent = title[page] || "Workspace.";
    get("workbench-description").textContent = "Recorded scope and evidence. Navigation never starts an exercise.";
    if (!item) { content.append(node("p", "Select an engagement to inspect its scope."), link("Browse engagements", "/engagements")); return; }
    const windowOpen = Date.now() >= Date.parse(item.starts_at) && Date.now() < Date.parse(item.ends_at);
    for (const [label, value] of [["Registered targets", item.targets.length], ["Scope revision", item.revision], ["Approved window", windowOpen ? "Within window" : "Outside window"]]) {
      const card = node("article", undefined, "stat-card"); card.append(node("h2", label), node("p", String(value)), node("small", `Observed ${time(observed)}`)); cards.append(card);
    }
    content.append(link("Review engagement and authorization", `/engagements/${item.engagement_id}`));
    if (page === "targets") {
      if (!item.targets.length) content.append(node("p", "No targets registered. Review scope before adding a local lab target."));
      for (const target of item.targets) {
        const card = node("article", undefined, "evidence-entry");
        card.append(node("h2", target.name), node("p", target.url), node("p", `Pinned addresses: ${target.addresses.join(", ")}`), node("p", target.target_id, "fine-print")); content.append(card);
      }
    } else if (page === "exercises") {
      content.append(node("h2", "Controlled exercises"), node("p", "Only the registered no-op adapter is supported. Other catalog scenarios cannot be launched here."));
      loadRuns(item, generation);
    } else if (page === "findings") {
      findingsWorkspace(content, item);
    } else if (page === "evidence") {
      content.append(node("h2", "Unassigned historical evidence"), node("p", "Existing incident and archive records have no engagement assignment. The links below browse environment-wide evidence."), link("Detection incidents", "/incidents"), link("Retained event archive", "/live-feed#archive-title"));
    }
    content.append(link("Controller audit context", "/audit-log"));
  }
  async function loadRuns(item, request) {
    const content = get("workbench-content");
    const panel = node("section"); content.append(panel);
    try {
      const capability = await api("/api/exercises/capabilities");
      if (request !== generation || !state.active) return;
      if (!capability.launch) panel.append(node("p", "Execution unavailable: disabled by host operator."));
      if (!capability.read) return;
      const targets = document.createElement("select"); targets.setAttribute("aria-label", "Exercise target");
      for (const target of item.targets) targets.add(new Option(target.name, target.target_id));
      const launch = node("button", "Start no-op exercise", "primary"); launch.type = "button";
      launch.disabled = !item.targets.length || !item.scenario_ids.includes("noop");
      const notice = node("p"); notice.setAttribute("role", "status");
      launch.addEventListener("click", async () => {
        launch.disabled = true;
        launchKey = launchKey || crypto.randomUUID();
        try {
          await api(`/api/engagements/${item.engagement_id}/runs`, {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({target_id:targets.value, scenario_id:"noop", revision:item.revision, idempotency_key:launchKey})});
          if (request !== generation || !state.active) return;
          clearObservation();
          launchKey = null; open();
        } catch (error) { if (request === generation && state.active) { notice.textContent = error.message; launch.disabled = false; } }
      });
      if (capability.launch) panel.append(targets, launch, notice, node("p", "Active runs refresh automatically. Refresh context for transport updates. Closing this page never restarts a run."));
      const runs = await exerciseHistory(item.engagement_id);
      if (request !== generation || !state.active) return;
      if (!runs.length) panel.append(node("p", "No recorded exercises."));
      closePath = attackPath(panel, runs, capability.launch ? async (run, cancel) => {
        cancel.disabled = true;
        try {
          await api(`/api/exercises/${run.run_id}/cancel`, {method:"POST"});
          if (request === generation && state.active) open();
        } catch (error) {
          if (request === generation && state.active) {
            notice.textContent = error.message;
            cancel.disabled = false;
          }
        }
      } : null);
    } catch (error) { if (request === generation && state.active) panel.append(node("p", error.message)); }
  }
  async function open() {
    closePath?.();
    get("workbench-content").replaceChildren();
    const request = ++generation;
    get("workspace-context-status").textContent = "Refreshing engagement context…";
    get("workspace-context-refresh").disabled = true;
    try {
      const identity = location.pathname.startsWith("/engagements/") ? location.pathname.split("/")[2] : selected;
      const page = await api("/api/engagements?limit=100");
      for (let offset = 100; offset < page.total && offset < 500; offset += 100) {
        const next = await api(`/api/engagements?limit=100&offset=${offset}`);
        if (request !== generation || !state.active) return;
        page.items.push(...next.items);
      }
      if (request !== generation || !state.active) return;
      const selector = get("workspace-engagement");
      selector.replaceChildren(new Option("No engagement selected", ""), ...page.items.map((item) => new Option(item.name, item.engagement_id)));
      selected = identity;
      try { if (selected) sessionStorage.setItem("bantis-engagement", selected); else sessionStorage.removeItem("bantis-engagement"); } catch {}
      let item = null;
      if (selected) {
        item = await api(`/api/engagements/${encodeURIComponent(selected)}`);
        if (request !== generation || !state.active) return;
        if (![...selector.options].some((o) => o.value === selected)) selector.add(new Option(item.name, selected));
        selector.value = selected;
      }
      const observed = new Date().toISOString();
      get("workspace-context-status").textContent = item ? `${item.name} · ${item.status} · Revision ${item.revision} · ${item.targets.length} targets · Observed ${time(observed)}` : "No engagement selected. Choose a recorded scope; evidence remains unassigned.";
      render(item, observed);
    } catch (error) {
      if (request === generation && state.active) get("workspace-context-status").textContent = `${error.message} Context unavailable or stale. Refresh context to retry.`;
    } finally { if (request === generation && state.active) get("workspace-context-refresh").disabled = false; }
  }
  get("workspace-engagement").addEventListener("change", () => { selected = get("workspace-engagement").value;
    clearObservation();
    if (location.pathname.startsWith("/engagements/")) location.assign(selected ? `/engagements/${selected}` : "/engagements");
    else open(); });
  get("workspace-context-refresh").addEventListener("click", open);
  return { open, reset };
})();