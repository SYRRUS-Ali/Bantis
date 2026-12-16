"use strict";

const analysisStatusLabels = Object.freeze({
  analyzed: "Analysis recorded", skipped: "Analysis skipped",
  failed: "Stored analysis failed", not_recorded: "No analysis recorded",
});

const walkthrough = { id: null, stage: "events", view: "description", data: null, request: 0, controller: null, busy: false,
  notice: "", code: {}, codeRequest: 0, codeController: null, codeBusy: false, m8Open: false };

function cancelWalkthroughCode() {
  walkthrough.codeRequest++; walkthrough.codeController?.abort(); walkthrough.codeBusy = false;
}

function walkthroughRefreshState() {
  $("walkthrough-refresh").textContent = walkthrough.view === "code" ? "Refresh code" : "Refresh stages";
  $("walkthrough-refresh").disabled = walkthrough.view === "code" ? walkthrough.codeBusy : walkthrough.busy;
  if ($("walkthrough-refresh").disabled) $("walkthrough-content").setAttribute("aria-busy", "true");
  else $("walkthrough-content").removeAttribute("aria-busy");
  $("walkthrough-m8-refresh").disabled = walkthrough.busy;
  $("walkthrough-m8").setAttribute("aria-busy", String(walkthrough.busy));
}

function walkthroughNotice(message) {
  walkthrough.notice = message;
  if (walkthrough.view !== "code") $("walkthrough-notice").textContent = message;
  $("walkthrough-m8-notice").textContent = message;
}

function resetWalkthrough() {
  walkthrough.m8Open = false;
  $("walkthrough-m8").hidden = true;
  $("walkthrough-m8").removeAttribute("aria-busy");
  $("walkthrough-m8-toggle").setAttribute("aria-expanded", "false");
  $("walkthrough-m8-body").replaceChildren(); $("walkthrough-m8-notice").textContent = "";
  $("walkthrough-m8-stage").textContent = ""; $("walkthrough-m8-refresh").disabled = false;
  cancelWalkthroughCode(); walkthrough.code = {}; walkthrough.notice = "";
  walkthrough.request++;
  walkthrough.controller?.abort();
  walkthrough.id = null; walkthrough.data = null; walkthrough.busy = false;
  $("walkthrough-view").hidden = true;
  $("walkthrough-body").replaceChildren();
  $("walkthrough-content").removeAttribute("aria-busy");
  $("walkthrough-notice").textContent = "";
  $("walkthrough-refresh").disabled = false;
}

function openWalkthrough(id) {
  walkthrough.id = id; walkthrough.stage = "events";
  selectWalkthroughView("description", false);
  $("walkthrough-view").hidden = false;
  selectWalkthroughStage("events", false);
  walkthroughNotice("Select a stage to load its read-only evidence.");
}

function selectWalkthroughView(view, load = true) {
  if (view !== "code") cancelWalkthroughCode();
  walkthrough.view = view;
  for (const tab of document.querySelectorAll("#walkthrough-view-tabs [role=tab]")) {
    const selected = tab.dataset.view === view;
    tab.setAttribute("aria-selected", String(selected)); tab.tabIndex = selected ? 0 : -1;
  }
  $("walkthrough-body").setAttribute("aria-labelledby", `walkthrough-${view}-tab`);
  renderWalkthrough();
  walkthroughRefreshState();
  if (load && view === "code") loadWalkthroughCode();
  else if (load && !walkthrough.data && !walkthrough.busy) loadWalkthrough();
}

function selectWalkthroughStage(stage, load = true) {
  if (stage !== walkthrough.stage) cancelWalkthroughCode();
  walkthrough.stage = stage;
  $("walkthrough-m8-stage").textContent = `${$("stage-" + stage).textContent} · Incident ${walkthrough.id}`;
  for (const tab of document.querySelectorAll("#walkthrough-tabs [role=tab]")) {
    const selected = tab.dataset.stage === stage;
    tab.setAttribute("aria-selected", String(selected)); tab.tabIndex = selected ? 0 : -1;
  }
  $("walkthrough-content").setAttribute("aria-labelledby", `stage-${stage}`);
  renderWalkthrough();
  walkthroughRefreshState();
  if (load && walkthrough.view === "code") loadWalkthroughCode();
  else if (load && !walkthrough.data && !walkthrough.busy) loadWalkthrough();
}

async function loadWalkthrough() {
  if (!walkthrough.id || walkthrough.busy) return;
  const id = walkthrough.id, request = ++walkthrough.request;
  walkthrough.controller?.abort(); walkthrough.controller = new AbortController();
  walkthrough.busy = true;
  walkthroughRefreshState();
  walkthroughNotice("Loading the five evidence stages…");
  const current = () => state.active && walkthrough.id === id && walkthrough.request === request;
  try {
    const data = await api(`/api/incidents/${encodeURIComponent(id)}/walkthrough`, { signal: walkthrough.controller.signal });
    if (!current()) return;
    if (data.incident_id !== id || data.schema_version !== 1 || !data.stages) throw new Error("Unexpected walkthrough response.");
    walkthrough.data = data;
    renderWalkthroughM8();
    walkthroughNotice(`Loaded ${time(data.observed_at)}. Each source retains its own observation time.`);
    renderWalkthrough();
  } catch (error) {
    if (!current() || error.name === "AbortError") return;
    walkthroughNotice(`${error.message}${walkthrough.data ? " Showing stale stage data; refresh to retry." : " No stage data loaded. Refresh to retry."}`);
  } finally {
    if (current()) {
      walkthrough.busy = false; walkthroughRefreshState();
    }
  }
}

function toggleWalkthroughM8() {
  walkthrough.m8Open = !walkthrough.m8Open;
  $("walkthrough-m8").hidden = !walkthrough.m8Open;
  $("walkthrough-m8-toggle").setAttribute("aria-expanded", String(walkthrough.m8Open));
  if (!walkthrough.m8Open) return;
  renderWalkthroughM8();
  if (!walkthrough.data && !walkthrough.busy) loadWalkthrough();
}

function renderWalkthroughM8() {
  if (!walkthrough.m8Open) return;
  const content = $("walkthrough-m8-body"); content.replaceChildren();
  if (!walkthrough.data) {
    content.append(node("p", "No M8 mapping data loaded. Refresh M8 mapping to retry if the incident source is unavailable."));
    return;
  }
  renderWalkthroughCompliance(content, walkthrough.data.stages.compliance);
}

async function loadWalkthroughCode(force = false) {
  const stage = walkthrough.stage, id = walkthrough.id;
  if (!id || walkthrough.codeBusy || (walkthrough.code[stage] && !force)) return;
  const request = ++walkthrough.codeRequest;
  walkthrough.codeController?.abort(); walkthrough.codeController = new AbortController();
  walkthrough.codeBusy = true; walkthroughRefreshState(); renderWalkthrough();
  const current = () => state.active && walkthrough.id === id && walkthrough.stage === stage && walkthrough.codeRequest === request;
  try {
    const data = await api(`/api/walkthrough/code/${stage}`, { signal: walkthrough.codeController.signal });
    if (!current()) return;
    if (data.schema_version !== 1 || data.stage !== stage || !Array.isArray(data.snippets)) throw new Error("Unexpected source response.");
    walkthrough.code[stage] = { data, error: "" };
  } catch (error) {
    if (!current() || error.name === "AbortError") return;
    walkthrough.code[stage] = { ...walkthrough.code[stage], error: error.message };
  } finally {
    if (current()) {
      walkthrough.codeBusy = false; walkthroughRefreshState(); renderWalkthrough();
    }
  }
}

function renderWalkthroughCode(content) {
  const entry = walkthrough.code[walkthrough.stage];
  $("walkthrough-notice").textContent = walkthrough.codeBusy ? "Loading source excerpts…" : entry?.error
    ? `${entry.error}${entry.data ? " Showing stale source excerpts." : " No source excerpts loaded."} Refresh code to retry.`
    : entry?.data ? `Source read ${time(entry.data.observed_at)}` : "Select Code or refresh to load source excerpts.";
  content.append(node("p", "Local implementation references, not an execution trace. This checkout may differ from the version that produced the incident."));
  if (!entry?.data) return;
  for (const snippet of entry.data.snippets) {
    const section = node("section", undefined, "walkthrough-source");
    section.append(node("h4", snippet.symbol), node("p", snippet.purpose), node("p", snippet.path, "analysis-text"));
    if (snippet.status === "available") {
      section.append(node("p", `Lines ${snippet.start_line}–${snippet.end_line}${snippet.truncated ? " · excerpt truncated" : ""}`));
      const pre = node("pre", undefined, "source-code");
      pre.append(node("code", snippet.code)); section.append(pre);
      section.append(node("p", `File SHA-256: ${snippet.source_sha256}`, "fine-print"));
    } else section.append(node("p", snippet.detail || "Source excerpt unavailable."));
    content.append(section);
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
    item.dataset.eventId = event.event_id;
    item.append(node("p", `${timelineTime(event.timestamp)} · ${event.source} · ${event.event_type}`),
      node("p", `Event ${event.event_id}`), node("pre", JSON.stringify(event.details, null, 2)));
    section.append(item);
  }
  if (!data.items.length) section.append(node("p", "No matching events returned. This does not establish a detection gap."));
}

function walkthroughCount(count, noun, plural = `${noun}s`) {
  return `${count} ${count === 1 ? noun : plural}`;
}

function renderWalkthroughDescription(content, stages) {
  const source = (title, result, render) => content.append(walkthroughSource(title, result, render));
  switch (walkthrough.stage) {
    case "events":
      source("Live event window", stages.events.live, (section, data) => {
        const sources = [...new Set(data.items.map((event) => event.source))];
        section.append(node("p", `The bounded live window contains ${walkthroughCount(data.items.length, "event")} linked to incident ${walkthrough.id}${sources.length ? ` from ${sources.join(", ")}` : ""}. Missing correlated event IDs in this window: ${data.missing_event_ids.length}.`));
        if (data.last_success_at) section.append(node("p", `The last successful source observation was ${time(data.last_success_at)}.`));
        if (data.gap_possible) section.append(node("p", "Polling indicates a possible gap in the live window."));
        section.append(node("p", "Window absence does not establish a detection gap."));
      });
      source("Persisted incident evidence", stages.events.evidence, (section, data) => {
        section.append(node("p", `M3 returned ${walkthroughCount(data.items.length, "persisted evidence event")} for this incident. Missing correlated event IDs: ${data.missing_event_ids.length}${data.missing_event_ids.length ? ` (${data.missing_event_ids.join(", ")})` : ""}.`));
        if (data.items.length) section.append(node("p", `Returned event types: ${[...new Set(data.items.map((event) => event.event_type))].join(", ")}.`));
      });
      break;
    case "incident":
      source("Detected incident", stages.incident, (section, incident) => {
        section.append(node("p", incident.summary), node("p", `Incident ${incident.incident_id} was recorded at ${time(incident.created_at)} with ${incident.severity} severity. Its ${incident.pattern} rule correlated ${incident.correlated_event_ids.length} event IDs in a ${incident.window_seconds}-second window, with ${Math.round(incident.confidence * 100)}% detection confidence.`),
          node("p", `Recorded MITRE techniques: ${incident.mitre_techniques.join(", ") || "None"}.`));
      });
      break;
    case "analysis":
      source("Recorded analysis", stages.analysis.record, (section, record) => {
        const labels = { not_recorded: "No analysis is recorded", skipped: "Recorded analysis was skipped", failed: "Recorded analysis failed", analyzed: "Analysis is recorded" };
        section.append(node("p", `${labels[record.status] || record.status} for incident ${walkthrough.id}${record.recorded_at ? ` at ${time(record.recorded_at)}` : ""}.`));
        if (record.note) section.append(node("p", record.note, "analysis-text"));
        if (record.analysis) {
          section.append(node("p", record.analysis.reasoning, "analysis-text"),
            node("p", `The recorded model ${record.analysis.model} reported ${Math.round(record.analysis.confidence * 100)}% AI confidence, separate from detection confidence.`),
            node("p", `Recorded recommendation (${record.analysis.proposed_action.type}): ${record.analysis.proposed_action.description}`, "analysis-text"));
        }
        section.append(node("p", "Reading this record does not generate new analysis or execute a recommendation."));
      });
      source("Recorded questions", stages.analysis.questions, (section, records) => {
        section.append(node("p", `Recorded follow-up replies for this incident: ${records.length}.`));
        if (records.length) section.append(node("p", `The latest recorded reply is dated ${time(records[records.length - 1].asked_at)}.`));
      });
      break;
    case "response":
      source("Pending controller proposals", stages.response.proposals, (section, data) => {
        section.append(node("p", `The controller returned ${walkthroughCount(data.items.length, "pending proposal")} for incident ${walkthrough.id}. ${data.dry_run ? "It is configured for dry run; approvals record plans." : "It is configured for live mode; explicit approval may execute an action."}`));
        for (const proposal of data.items) section.append(node("p", `${proposal.action_id} proposes ${proposal.type}${proposal.expires_at ? ` and expires at ${time(proposal.expires_at)}` : ""}.`));
      });
      source("Audit evidence", stages.response.audit, (section, data) => {
        section.append(node("p", `The audit page returned ${data.items.length} of ${data.total} matching entries for this incident, through sequence ${data.through_sequence}.`));
        for (const item of data.items) section.append(node("p", `At ${time(item.at)}, action ${item.action_id} recorded ${item.event}${item.status ? ` with status ${item.status}` : " without an execution status"}${item.attempt_id ? ` (attempt ${item.attempt_id})` : ""}.`));
      });
      content.append(node("p", "An empty queue or an approval record alone does not prove that a response executed or succeeded."));
      break;
    case "compliance":
      source("Incident mapping", stages.compliance.mapping, (section, data) => {
        section.append(node("p", `This incident has ${walkthroughCount(data.nist_csf_controls.filter((control) => control.csf_subcategory).length, "mapped technique-to-CSF relationship")} and ${walkthroughCount(data.unmapped_mitre_techniques.length, "Unclassified technique")}.`));
        for (const control of data.nist_csf_controls) section.append(node("p", `${control.mitre_technique} → ${control.csf_subcategory || "Unclassified"}: ${control.outcome_summary}`), node("p", control.rationale));
        if (data.unmapped_mitre_techniques.length) section.append(node("p", `Unclassified techniques: ${data.unmapped_mitre_techniques.join(", ")}.`));
        section.append(node("p", `Optional ISO 27001 relationships available in Evidence: ${data.iso27001_controls.length}.`));
      });
      source("Saved report coverage", stages.compliance.coverage, (section, data) => {
        const coverage = data.coverage_percentage === null ? "No coverage percentage is available" : `Mapped detection coverage is ${data.coverage_percentage}%`;
        section.append(node("p", `${coverage}; ${data.covered_controls} of ${data.total_controls} report outcomes have timely detection evidence. Mapping is ${data.mapping_complete ? "complete" : "incomplete"}.`),
          node("p", `This exercise-wide report was observed at ${time(data.observed_at)}. It is not a score for the selected incident.`), node("p", data.limitation));
      });
      content.append(node("p", "These project-authored relationships do not establish control implementation or organizational compliance."));
      break;
  }
}

function renderWalkthroughCompliance(content, compliance) {
  content.append(walkthroughSource("Incident mapping", compliance.mapping, (section, data) => {
    for (const control of data.nist_csf_controls) {
      const entry = node("article", undefined, "evidence-entry");
      entry.append(node("h4", `${control.mitre_technique} → ${control.csf_subcategory || "Unclassified"}`),
        node("p", control.outcome_summary), node("p", control.rationale),
        node("p", `Mapping scope: ${control.scope}. ${control.limitation}`));
      section.append(entry);
    }
    if (!data.nist_csf_controls.length) section.append(node("p", "Unclassified: no mapped outcome."));
    if (data.unmapped_mitre_techniques.length) section.append(node("p", `Unclassified techniques: ${data.unmapped_mitre_techniques.join(", ")}`));
    if (data.iso27001_controls.length) {
      const overlay = node("details"); overlay.append(node("summary", "Optional ISO 27001 references"));
      for (const control of data.iso27001_controls) overlay.append(node("p", `${control.csf_subcategory} → ${control.annex_a_control}: ${control.title}`), node("p", control.rationale));
      section.append(overlay);
    }
  }));
  content.append(walkthroughSource("Saved report coverage", compliance.coverage, (section, data) => {
    section.append(node("p", data.coverage_percentage === null ? "Coverage unavailable: mapping incomplete or no mapped outcomes." : `${data.coverage_percentage}% mapped detection coverage (${data.covered_controls}/${data.total_controls} outcomes)`),
      node("p", `Report observed ${time(data.observed_at)}`), node("p", data.limitation));
  }));
  content.append(node("p", "Mappings are project-authored relationships. Report coverage is exercise-wide, not an incident score or proof of compliance."));
}

function renderWalkthrough() {
  const content = $("walkthrough-body"); content.replaceChildren();
  if (walkthrough.view === "code") { renderWalkthroughCode(content); return; }
  $("walkthrough-notice").textContent = walkthrough.notice;
  if (!walkthrough.data) { content.append(node("p", "Select a stage or refresh to load evidence.")); return; }
  const stages = walkthrough.data.stages;
  if (walkthrough.view === "description") { renderWalkthroughDescription(content, stages); return; }
  const source = (title, result, render) => content.append(walkthroughSource(title, result, render));
  switch (walkthrough.stage) {
    case "events":
      content.append(node("p", "The live feed is a bounded window. Missing events are listed separately from persisted incident evidence."));
      source("Live event window", stages.events.live, walkthroughEvents);
      source("Persisted incident evidence", stages.events.evidence, walkthroughEvents);
      if (stages.events.evidence.status === "unavailable") {
        const link = node("a", "Browse paged incident evidence", "secondary");
        link.href = `/live-feed?incident=${encodeURIComponent(walkthrough.id)}#archive-title`;
        content.append(link);
      }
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
        section.append(node("p", analysisStatusLabels[record.status] || record.status));
        if (record.recorded_at) section.append(node("p", `Recorded ${time(record.recorded_at)}`));
        if (record.note) section.append(node("p", record.note, "analysis-text"));
        if (record.analysis) section.append(node("p", record.analysis.reasoning, "analysis-text"),
          node("p", `AI confidence: ${Math.round(record.analysis.confidence * 100)}% · separate from detection confidence`),
          node("p", record.analysis.proposed_action.description, "analysis-text"));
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
      renderWalkthroughCompliance(content, stages.compliance);
      break;
  }
}

document.getElementById("walkthrough-refresh").addEventListener("click", () => walkthrough.view === "code" ? loadWalkthroughCode(true) : loadWalkthrough());
document.getElementById("walkthrough-m8-toggle").addEventListener("click", toggleWalkthroughM8);
document.getElementById("walkthrough-m8-refresh").addEventListener("click", loadWalkthrough);
function bindWalkthroughTabs(selector, key, select) {
  const tabs = [...document.querySelectorAll(selector)];
  for (const tab of tabs) {
    tab.addEventListener("click", () => select(tab.dataset[key]));
    tab.addEventListener("keydown", (event) => {
      let index = tabs.indexOf(tab);
      if (event.key === "ArrowRight") index = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") index = (index + tabs.length - 1) % tabs.length;
      else if (event.key === "Home") index = 0;
      else if (event.key === "End") index = tabs.length - 1;
      else return;
      event.preventDefault(); tabs[index].focus(); select(tabs[index].dataset[key]);
    });
  }
}
bindWalkthroughTabs("#walkthrough-tabs [role=tab]", "stage", selectWalkthroughStage);
bindWalkthroughTabs("#walkthrough-view-tabs [role=tab]", "view", selectWalkthroughView);