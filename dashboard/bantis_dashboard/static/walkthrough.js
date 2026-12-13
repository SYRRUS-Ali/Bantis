"use strict";

const walkthrough = { id: null, stage: "events", data: null, request: 0, controller: null, busy: false };

function resetWalkthrough() {
  walkthrough.request++;
  walkthrough.controller?.abort();
  walkthrough.id = null; walkthrough.data = null; walkthrough.busy = false;
  $("walkthrough-view").hidden = true;
  $("walkthrough-content").replaceChildren();
  $("walkthrough-content").removeAttribute("aria-busy");
  $("walkthrough-notice").textContent = "";
  $("walkthrough-refresh").disabled = false;
}

function openWalkthrough(id) {
  walkthrough.id = id; walkthrough.stage = "events";
  $("walkthrough-view").hidden = false;
  selectWalkthroughStage("events", false);
  $("walkthrough-notice").textContent = "Select a stage to load its read-only evidence.";
}

function selectWalkthroughStage(stage, load = true) {
  walkthrough.stage = stage;
  for (const tab of document.querySelectorAll("#walkthrough-tabs [role=tab]")) {
    const selected = tab.dataset.stage === stage;
    tab.setAttribute("aria-selected", String(selected)); tab.tabIndex = selected ? 0 : -1;
  }
  $("walkthrough-content").setAttribute("aria-labelledby", `stage-${stage}`);
  renderWalkthrough();
  if (load && !walkthrough.data && !walkthrough.busy) loadWalkthrough();
}

async function loadWalkthrough() {
  if (!walkthrough.id || walkthrough.busy) return;
  const id = walkthrough.id, request = ++walkthrough.request;
  walkthrough.controller?.abort(); walkthrough.controller = new AbortController();
  walkthrough.busy = true;
  $("walkthrough-refresh").disabled = true;
  $("walkthrough-content").setAttribute("aria-busy", "true");
  $("walkthrough-notice").textContent = "Loading the five evidence stages…";
  const current = () => state.active && walkthrough.id === id && walkthrough.request === request;
  try {
    const data = await api(`/api/incidents/${encodeURIComponent(id)}/walkthrough`, { signal: walkthrough.controller.signal });
    if (!current()) return;
    if (data.incident_id !== id || data.schema_version !== 1 || !data.stages) throw new Error("Unexpected walkthrough response.");
    walkthrough.data = data;
    $("walkthrough-notice").textContent = `Loaded ${time(data.observed_at)}. Each source retains its own observation time.`;
    renderWalkthrough();
  } catch (error) {
    if (!current() || error.name === "AbortError") return;
    $("walkthrough-notice").textContent = `${error.message}${walkthrough.data ? " Showing stale stage data; refresh to retry." : " No stage data loaded. Refresh to retry."}`;
  } finally {
    if (current()) {
      walkthrough.busy = false; $("walkthrough-refresh").disabled = false;
      $("walkthrough-content").removeAttribute("aria-busy");
    }
  }
}

function walkthroughSource(title, source, render) {
  const section = node("section", undefined, "walkthrough-source");
  section.append(node("h4", title));
  if (!source) { section.append(node("p", "Source unavailable.")); return section; }
  const labels = { available: "Available", unconfigured: "Not configured", unavailable: "Unavailable", stale: "Stale" };
  section.append(node("p", labels[source.status] || "Unavailable", "pill neutral"));
  if (source.observed_at) section.append(node("p", `Read ${time(source.observed_at)}`, "fine-print"));
  if (source.error) section.append(node("p", source.error.detail));
  if (source.data != null) render(section, source.data);
  else section.append(node("p", source.status === "unconfigured" ? "This optional source is not configured on this dashboard." : "No data available from this source."));
  return section;
}

function walkthroughFacts(section, values) {
  const facts = node("dl");
  for (const [label, value] of values) facts.append(node("dt", label), node("dd", String(value ?? "Unavailable")));
  section.append(facts);
}

function walkthroughEvents(section, data) {
  section.append(node("p", `${data.items.length} matching events returned. Missing IDs: ${data.missing_event_ids?.join(", ") || "None"}.`));
  if (data.last_success_at) section.append(node("p", `Source last succeeded ${time(data.last_success_at)}`));
  if (data.gap_possible) section.append(node("p", "The live window may have missed events between polls."));
  for (const event of data.items) {
    const item = node("article", undefined, "evidence-entry");
    item.append(node("p", `${time(event.timestamp)} · ${event.source} · ${event.event_type}`),
      node("p", `Event ${event.event_id}`), node("pre", JSON.stringify(event.details, null, 2)));
    section.append(item);
  }
  if (!data.items.length) section.append(node("p", "No matching events returned. This does not establish a detection gap."));
}

function renderWalkthrough() {
  const content = $("walkthrough-content"); content.replaceChildren();
  if (!walkthrough.data) { content.append(node("p", "Select a stage or refresh to load evidence.")); return; }
  const stages = walkthrough.data.stages;
  const source = (title, result, render) => content.append(walkthroughSource(title, result, render));
  switch (walkthrough.stage) {
    case "events":
      content.append(node("p", "The live feed is a bounded window. Missing events are listed separately from persisted incident evidence."));
      source("Live event window", stages.events.live, walkthroughEvents);
      source("Persisted incident evidence", stages.events.evidence, walkthroughEvents);
      break;
    case "incident":
      source("Detected incident", stages.incident, (section, incident) => {
        section.append(node("p", incident.summary));
        walkthroughFacts(section, [["Incident ID", incident.incident_id], ["Pattern", incident.pattern],
          ["Severity", incident.severity], ["Created", time(incident.created_at)],
          ["Detection confidence", `${Math.round(incident.confidence * 100)}%`],
          ["MITRE techniques", incident.mitre_techniques.join(", ") || "Unclassified"]]);
      });
      break;
    case "analysis":
      source("Recorded analysis", stages.analysis.record, (section, record) => {
        const labels = { not_recorded: "No analysis recorded", skipped: "Analysis skipped", failed: "Stored analysis failed", analyzed: "Analysis recorded" };
        section.append(node("p", labels[record.status] || record.status));
        if (record.recorded_at) section.append(node("p", `Recorded ${time(record.recorded_at)}`));
        if (record.note) section.append(node("p", record.note));
        if (record.analysis) section.append(node("p", record.analysis.reasoning),
          node("p", `AI confidence: ${Math.round(record.analysis.confidence * 100)}% · separate from detection confidence`),
          node("p", record.analysis.proposed_action.description));
      });
      source("Recorded questions", stages.analysis.questions, (section, records) => section.append(node("p", `${records.length} recorded replies. Use the analysis tools below for the conversation and explicit follow-up questions.`)));
      break;
    case "response":
      source("Pending controller proposals", stages.response.proposals, (section, data) => {
        section.append(node("p", data.dry_run ? "Dry run: approvals record plans." : "Live mode: explicit approval may execute an action."));
        section.append(node("p", `${data.items.length} pending proposals. Use the response review controls below to review and decide.`));
        for (const item of data.items) section.append(node("p", `${item.action_id} · ${item.type}`));
      });
      source("Audit evidence", stages.response.audit, (section, data) => {
        section.append(node("p", `${data.items.length} of ${data.total} matching audit entries. Approval alone is not proof of execution.`));
        for (const item of data.items) section.append(node("p", `${time(item.at)} · ${item.action_id} · ${item.event} · ${item.status || "No execution status"}`));
        if (!data.items.length) section.append(node("p", "No matching audit entries returned."));
        section.append(node("a", "Open Audit log for filtering and pagination", "incident-link"));
        section.lastChild.href = "/audit-log";
      });
      break;
    case "compliance":
      source("Incident mapping", stages.compliance.mapping, (section, data) => {
        for (const control of data.nist_csf_controls) section.append(node("p", `${control.mitre_technique} → ${control.csf_subcategory || "Unclassified"}: ${control.outcome_summary}`));
        if (!data.nist_csf_controls.length) section.append(node("p", "Unclassified: no mapped outcome."));
        if (data.unmapped_mitre_techniques.length) section.append(node("p", `Unclassified techniques: ${data.unmapped_mitre_techniques.join(", ")}`));
        if (data.iso27001_controls.length) {
          const overlay = node("details"); overlay.append(node("summary", "Optional ISO 27001 references"));
          for (const control of data.iso27001_controls) overlay.append(node("p", `${control.csf_subcategory} → ${control.annex_a_control}: ${control.title}`));
          section.append(overlay);
        }
      });
      source("Saved report coverage", stages.compliance.coverage, (section, data) => {
        section.append(node("p", data.coverage_percentage === null ? "Coverage unavailable: mapping incomplete or no mapped outcomes." : `${data.coverage_percentage}% mapped detection coverage (${data.covered_controls}/${data.total_controls} outcomes)`),
          node("p", `Report observed ${time(data.observed_at)}`), node("p", data.limitation));
      });
      content.append(node("p", "Mappings are project-authored relationships. Report coverage is exercise-wide, not an incident score or proof of compliance."));
      break;
  }
}

document.getElementById("walkthrough-refresh").addEventListener("click", loadWalkthrough);
const walkthroughTabs = [...document.querySelectorAll("#walkthrough-tabs [role=tab]")];
for (const tab of walkthroughTabs) {
  tab.addEventListener("click", () => selectWalkthroughStage(tab.dataset.stage));
  tab.addEventListener("keydown", (event) => {
    let index = walkthroughTabs.indexOf(tab);
    if (event.key === "ArrowRight") index = (index + 1) % walkthroughTabs.length;
    else if (event.key === "ArrowLeft") index = (index + walkthroughTabs.length - 1) % walkthroughTabs.length;
    else if (event.key === "Home") index = 0;
    else if (event.key === "End") index = walkthroughTabs.length - 1;
    else return;
    event.preventDefault(); walkthroughTabs[index].focus(); selectWalkthroughStage(walkthroughTabs[index].dataset.stage);
  });
}