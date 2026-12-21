"use strict";

const EngagementWorkspace = (() => {
  const el = (id) => document.getElementById(id);
  const view = { request: 0, edit: false, current: null, target: null, busy: false, offset: 0 };
  const headers = { "Content-Type": "application/json" };
  const message = (text, error = false) => {
    el("engagements-notice").textContent = text;
    el("engagements-notice").className = error ? "notice error" : "notice";
  };
  function controls() {
    el("engagement-fields").disabled = !view.edit || view.busy;
    el("target-fields").disabled = !view.edit || view.busy || !view.current || view.current.status === "closed";
    el("engagement-new").disabled = !view.edit || view.busy;
    el("engagement-delete").disabled = !view.edit || view.busy;
    el("engagements-refresh").disabled = view.busy;
    el("engagement-export").disabled = !view.current || view.busy;
  }
  function reset() {
    view.request++; view.current = null; view.target = null; view.busy = false; view.edit = false;
    el("engagement-form").reset(); el("target-form").reset();
    for (const id of ["engagement-list", "engagement-targets", "engagement-export-output", "engagement-identity", "engagements-notice"]) el(id).replaceChildren();
    el("engagement-editor").hidden = true; el("engagement-targets-panel").hidden = true;
    controls();
  }
  function fill(item) {
    view.current = item; view.target = null;
    el("engagement-list-view").hidden = true; el("engagement-editor").hidden = false;
    el("engagement-targets-panel").hidden = false;
    el("engagement-identity").textContent = `${item.engagement_id} · Scope revision ${item.revision} · ${item.status}`;
    const fields = { name: "name", status: "status", owner: "owner", "authorized-by": "authorized_by", "authorization-reference": "authorization_reference", duration: "max_duration_seconds", requests: "max_requests", concurrency: "max_concurrency", memory: "memory_limit_mib", retention: "retention_days", cleanup: "cleanup_requirements" };
    for (const [id, key] of Object.entries(fields)) el(`e-${id}`).value = item[key];
    el("e-starts").value = item.starts_at.slice(0, 16); el("e-ends").value = item.ends_at.slice(0, 16);
    el("e-confirmed").checked = item.authorization_confirmed;
    for (const option of el("engagement-scenarios").querySelectorAll("input")) option.checked = item.scenario_ids.includes(option.value);
    el("engagement-delete").hidden = !view.edit;
    el("engagement-export-output").textContent = "";
    el("target-form").reset(); el("target-editor-title").textContent = "Register a local lab target";
    const targets = item.targets.map((target) => {
      const card = node("article", undefined, "evidence-entry");
      card.append(node("h3", target.name), node("p", target.url), node("p", `Pinned: ${target.addresses.join(", ")}`), node("p", target.target_id, "fine-print"));
      if (view.edit && item.status !== "closed") {
        const edit = node("button", "Edit target", "secondary"); edit.type = "button";
        edit.addEventListener("click", () => {
          if (view.busy) return;
          view.target = target.target_id; el("target-name").value = target.name; el("target-url").value = target.url;
          el("target-addresses").value = target.addresses.join(", "); el("target-editor-title").textContent = "Edit approved target identity"; el("target-name").focus();
        });
        const remove = node("button", "Delete target", "secondary"); remove.type = "button";
        remove.addEventListener("click", () => {
          if (!view.busy && confirm("Delete this target record? Existing IDs will not be reused.")) mutate(`/api/engagements/${item.engagement_id}/targets/${target.target_id}?revision=${item.revision}`, "DELETE");
        });
        card.append(edit, remove);
      }
      return card;
    });
    el("engagement-targets").replaceChildren(...(targets.length ? targets : [node("p", "No targets registered. Scope is not ready for a future exercise.")]));
    controls();
  }
  async function open() {
    const generation = ++view.request;
    message("Loading engagement scope…");
    view.edit = false; view.busy = true; controls();
    try {
      const capabilities = await api("/api/engagements/capabilities");
      if (generation !== view.request || !state.active) return;
      view.edit = capabilities.edit_scope;
      el("engagements-capability").textContent = capabilities.configured ? `${view.edit ? "Scope editing enabled" : "Scope viewing only; editing disabled by host"}. Scope editing never starts an exercise. Loopback lab targets only.` : "Engagement storage is not configured. Set a private DASHBOARD_STATE_DIR on the host.";
      el("engagement-scenarios").replaceChildren(node("legend", "Allowed catalog scenarios"));
      for (const id of capabilities.scenario_ids) {
        const label = node("label", undefined, "permission-option");
        const input = document.createElement("input"); input.type = "checkbox"; input.value = id;
        label.append(input, document.createTextNode(id)); el("engagement-scenarios").append(label);
      }
      if (!capabilities.configured) { message("No engagement data loaded. Private storage is required."); return; }
      const identity = location.pathname.split("/")[2];
      if (identity) {
        const item = await api(`/api/engagements/${encodeURIComponent(identity)}`);
        if (generation !== view.request || !state.active) return;
        fill(item); message("Scope loaded. Refresh before editing if another operator changed it.");
      } else {
        const page = await api(`/api/engagements?limit=50&offset=${view.offset}`);
        if (generation !== view.request || !state.active) return;
        el("engagement-list-view").hidden = false; el("engagement-editor").hidden = true; el("engagement-targets-panel").hidden = true;
        el("engagement-list").replaceChildren(...page.items.map((item) => {
          const card = node("article", undefined, "evidence-entry"); const link = node("a", item.name);
          link.href = `/engagements/${item.engagement_id}`;
          card.append(link, node("p", `${item.status} · Revision ${item.revision} · ${item.target_count} targets`), node("p", `${time(item.starts_at)} → ${time(item.ends_at)}`));
          return card;
        }));
        el("engagement-list-count").textContent = `${page.total} engagements · showing ${page.items.length}`;
        el("engagement-list-previous").disabled = view.offset === 0;
        el("engagement-list-next").disabled = view.offset + page.items.length >= page.total;
        message(page.total ? "Engagement scope records loaded." : "No engagements yet. Register an authorized local lab scope to begin.");
      }
    } catch (error) {
      if (generation === view.request && state.active) message(`${error.message} Displayed scope may be stale; no change was applied by this read.`, true);
    } finally { if (generation === view.request && state.active) { view.busy = false; controls(); } }
  }
  async function mutate(path, method, body) {
    if (view.busy || !view.edit) return;
    view.busy = true; const generation = ++view.request; controls(); message("Saving scope…");
    try {
      const result = await api(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
      if (generation !== view.request || !state.active) return;
      if (result.deleted) { location.assign("/engagements"); return; }
      if (!view.current) { location.assign(`/engagements/${result.engagement_id}`); return; }
      fill(result); message(`Scope saved at revision ${result.revision}. No exercise was started.`);
    } catch (error) {
      if (generation === view.request && state.active) message(`${error.message} Refresh and review before retrying; your form has been retained.`, true);
    } finally { if (generation === view.request && state.active) { view.busy = false; controls(); } }
  }
  el("engagements-refresh").addEventListener("click", open);
  el("engagement-new").addEventListener("click", () => {
    view.current = null; el("engagement-form").reset(); el("engagement-editor").hidden = false;
    el("engagement-targets-panel").hidden = true; el("engagement-delete").hidden = true;
    el("engagement-identity").textContent = "New scope record · not yet saved";
    el("e-starts").value = new Date().toISOString().slice(0, 16);
    el("e-ends").value = new Date(Date.now() + 3600000).toISOString().slice(0, 16);
    controls(); el("e-name").focus();
  });
  el("engagement-list-previous").addEventListener("click", () => { view.offset = Math.max(0, view.offset - 50); open(); });
  el("engagement-list-next").addEventListener("click", () => { view.offset += 50; open(); });
  el("engagement-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const body = { name: el("e-name").value, status: el("e-status").value, owner: el("e-owner").value,
      authorized_by: el("e-authorized-by").value, authorization_reference: el("e-authorization-reference").value,
      authorization_confirmed: el("e-confirmed").checked, starts_at: new Date(`${el("e-starts").value}Z`).toISOString(), ends_at: new Date(`${el("e-ends").value}Z`).toISOString(),
      scenario_ids: [...el("engagement-scenarios").querySelectorAll("input:checked")].map((input) => input.value),
      max_duration_seconds: Number(el("e-duration").value), max_requests: Number(el("e-requests").value),
      max_concurrency: Number(el("e-concurrency").value), memory_limit_mib: Number(el("e-memory").value),
      cleanup_requirements: el("e-cleanup").value, retention_days: Number(el("e-retention").value) };
    if (view.current) body.revision = view.current.revision;
    mutate(`/api/engagements${view.current ? `/${view.current.engagement_id}` : ""}`, view.current ? "PUT" : "POST", body);
  });
  el("target-form").addEventListener("submit", (event) => {
    event.preventDefault(); if (!view.current) return;
    mutate(`/api/engagements/${view.current.engagement_id}/targets${view.target ? `/${view.target}` : ""}`, view.target ? "PUT" : "POST",
      { revision: view.current.revision, name: el("target-name").value, url: el("target-url").value, addresses: el("target-addresses").value.split(",").map((s) => s.trim()) });
  });
  el("target-cancel").addEventListener("click", () => { view.target = null; el("target-form").reset(); el("target-editor-title").textContent = "Register a local lab target"; });
  el("engagement-delete").addEventListener("click", () => {
    if (view.current && !view.busy && confirm("Delete this engagement record? Retained IDs and revision history will not be reused.")) mutate(`/api/engagements/${view.current.engagement_id}?revision=${view.current.revision}`, "DELETE");
  });
  el("engagement-export").addEventListener("click", async () => {
    if (!view.current) return;
    const generation = ++view.request;
    try {
      const result = await api(`/api/engagements/${view.current.engagement_id}/export`);
      if (generation === view.request && state.active) el("engagement-export-output").textContent = JSON.stringify(result, null, 2);
    } catch (error) { if (generation === view.request && state.active) message(error.message, true); }
  });
  return { open, reset };
})();