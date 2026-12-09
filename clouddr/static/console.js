"use strict";

const byId = (id) => document.getElementById(id);
const page = document.body.dataset.page;
const csrfToken = document.querySelector('meta[name="csrf-token"]').content;
const busyForms = new Set();
const maxUploadSize = 1000 * 1024;
const istDateTime = new Intl.DateTimeFormat("en-GB", {
  timeZone: "Asia/Kolkata", year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const isoTimestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
let currentState;
let approvalClockOffset = 0;
let approvalTimer;

function syncApprovalClock(serverAt) {
  const serverTime = Date.parse(serverAt);
  approvalClockOffset = Number.isFinite(serverTime) ? serverTime - Date.now() : 0;
}

function approvalNow() {
  return Date.now() + approvalClockOffset;
}

function planDisplayState(plan) {
  if (plan.state !== "APPROVED") return plan.state;
  const expires = Date.parse(plan.approval?.expires_at);
  return Number.isFinite(expires) && expires > approvalNow() ? "APPROVED" : "APPROVAL_EXPIRED";
}

function watchApprovalExpiry(plans, render) {
  clearTimeout(approvalTimer);
  const next = Math.min(...plans.filter((plan) => planDisplayState(plan) === "APPROVED")
    .map((plan) => Date.parse(plan.approval.expires_at)));
  if (Number.isFinite(next)) {
    approvalTimer = setTimeout(() => {
      render();
      watchApprovalExpiry(plans, render);
    }, Math.max(0, next - approvalNow()));
  }
}

const roleNames = [
  "Monitoring Agent",
  "Threat Detection Agent",
  "Recovery Assessment Agent",
  "Recovery Point Selection Agent",
  "Recovery Execution Agent",
  "Recovery Verification Agent",
];
const incidentKinds = {
  cyber: "Cyber incident",
  accidental_loss: "Accidental loss",
  corruption: "Corruption",
  dependency_failure: "Dependency failure",
  environment_failure: "Recovery environment failure",
  natural_disaster: "Natural disaster",
};
const detectorLabels = {
  isolation_forest: "Isolation Forest",
  deterministic: "Deterministic rules",
  hybrid: "Hybrid",
  phase2_isolation_forest: "Phase 2 Isolation Forest on this dataset",
};
const recoveryPolicyLabels = {
  latest_backup: "Latest backup",
  safety_only: "Safety-only recovery",
  intelligent: "Safety-constrained ranking",
};
const backupActionLabels = {
  CREATE_NORMAL_BACKUP: "Create verified backup",
  DEFER_BACKUP: "Defer backup",
  REQUEST_REVIEW: "Request review",
  RETAIN_SUSPICIOUS_BACKUP: "Retain separately for investigation",
};

function make(tag, content, className) {
  const element = document.createElement(tag);
  if (content !== undefined && content !== null) element.textContent = String(content);
  if (className) element.className = className;
  return element;
}

function formatValue(value) {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) return value.length ? value.map(formatValue).join(", ") : "—";
  if (typeof value === "object") return Object.entries(value).map(
    ([key, entry]) => `${readable(key)} ${formatValue(entry)}`,
  ).join(", ") || "—";
  if (typeof value === "string" && isoTimestamp.test(value)) return formatDate(value);
  return String(value);
}

function readable(value) {
  if (!value) return "—";
  const words = String(value).replace(/[_-]/g, " ").toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function istInputValue(value) {
  if (value == null || value === "") return "";
  const time = new Date(value);
  if (Number.isNaN(time.getTime())) return "";
  const parts = Object.fromEntries(istDateTime.formatToParts(time).map(({type, value}) => [type, value]));
  const { year, month, day, hour, minute, second } = parts;
  return `${year.padStart(4, "0")}-${month}-${day}T${hour}:${minute}:${second}`;
}

function formatDate(value) {
  const formatted = istInputValue(value);
  return formatted ? `${formatted.replace("T", " ")} IST` : "—";
}

function formatNumber(value, unit) {
  if (typeof value !== "number" || !Number.isFinite(value)) return "—";
  const maximumFractionDigits = { USD: 9, s: 3, ms: 4 }[unit] ?? 2;
  return `${new Intl.NumberFormat(undefined, { maximumFractionDigits }).format(value)} ${unit}`;
}

function formatFraction(value) {
  return typeof value === "number" ? formatNumber(value * 100, "%") : "—";
}

function inform(message, error = false) {
  const notice = byId("notice");
  notice.textContent = message;
  notice.classList.toggle("notice-error", error);
  notice.setAttribute("role", error ? "alert" : "status");
  notice.hidden = !message;
}

function show(id, node) {
  const container = byId(id);
  if (container) container.replaceChildren(node);
}

function pairs(values) {
  const list = make("dl", null, "detail-grid");
  for (const [label, value] of values) {
    const item = make("div");
    item.append(make("dt", label), make("dd", formatValue(value)));
    list.append(item);
  }
  return list;
}

function objectPairs(object) {
  return pairs(Object.entries(object ?? {}).map(([key, value]) => [readable(key), value]));
}

function costPairs(components) {
  return pairs(Object.entries(components).map(([component, cost]) => [readable(component), formatNumber(cost, "USD")]));
}

function records(items, render, emptyMessage) {
  if (!items?.length) return make("p", emptyMessage, "empty");
  const list = make("ul", null, "entry-list");
  items.forEach((record) => {
    const item = make("li", null, "entry");
    item.append(render(record));
    list.append(item);
  });
  return list;
}

function statusPill(state, label) {
  const normalized = String(state ?? "").toUpperCase();
  const success = ["READY", "VERIFIED", "RESTORED", "SUCCESS", "COMPLETE", "COMPLETED", "SAFE_TO_RECOVER", "AVAILABLE", "PUBLISHED"];
  const blocked = ["BLOCKED", "FAILED", "REJECTED", "QUARANTINED", "APPROVAL_EXPIRED", "NO_SAFE_RECOVERY_POINT", "EMERGENCY_CONTAINMENT", "SYSTEM_NOT_RECOVERY_READY"];
  const style = success.includes(normalized) ? "ok" : blocked.includes(normalized) ? "blocked" : "pending";
  return make("span", label ?? readable(state), `pill ${style}`);
}

function recordHeading(title, state, statusLabel) {
  const header = make("div", null, "entry-heading");
  header.append(make("h3", title), statusPill(state, statusLabel));
  return header;
}

function metricGrid(values) {
  const group = document.createDocumentFragment();
  for (const [label, value] of values) {
    const card = make("div", null, "metric");
    card.append(make("p", label), make("p", value));
    group.append(card);
  }
  return group;
}

function idempotencyKey() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (part) => part.toString(16).padStart(2, "0")).join("");
}

async function request(url, method = "GET", payload, key, signal) {
  const init = { method, headers: { Accept: "application/json" }, cache: "no-store", signal };
  if (method !== "GET") {
    init.headers["X-CSRF-Token"] = csrfToken;
    init.headers["Idempotency-Key"] = key ?? idempotencyKey();
    if (payload instanceof FormData) {
      init.body = payload;
    } else {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(payload ?? {});
    }
  }
  const response = await fetch(url, init);
  if (response.status === 401) {
    window.location.assign("/login?session=ended");
    throw new Error("Your session expired. Sign in again.");
  }
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof result.error === "string" ? result.error : "The request did not complete.");
  return result;
}

function appendTelemetry(parent, reading) {
  parent.append(pairs([
    ["Branch", readable(reading.branch)],
    ["Source", reading.source],
    ["Observed", formatDate(reading.observed_at)],
    ...(reading.observed_status ? [["Observation freshness", readable(reading.observed_status)]] : []),
  ]));
  const details = reading.details;
  if (!details) return;
  parent.append(pairs([
    ["Risk", readable(details.risk_level)],
    ["Risk score", details.risk_score],
    ["Backup advice", currentState.backup_advice?.[reading.branch]?.reason ?? details.backup_advice?.reason],
  ]));
  for (const [label, value] of [["System readings", details.system], ["Weather evidence", details.weather], ["Cyber evidence", details.cyber]]) {
    if (value && Object.keys(value).length) parent.append(detailSection(label, objectPairs(value)));
  }
  if (details.files) parent.append(detailSection("File anomaly assessment", fileEvidenceRecord(details.files)));
}

function telemetryRecord(reading) {
  const card = document.createDocumentFragment();
  card.append(make("h3", readable(reading.branch)));
  appendTelemetry(card, reading);
  return card;
}

function incidentRecord(incident) {
  const card = document.createDocumentFragment();
  card.append(recordHeading(`${readable(incident.branch)} · ${incidentKinds[incident.kind] ?? readable(incident.kind)}`, incident.status));
  card.append(pairs([
    ["Earliest likely start", formatDate(incident.earliest_at)],
    ["Latest likely start", formatDate(incident.latest_at)],
    ["Incident", incident.id],
    ["Revision", incident.revision],
    ["Recorded", formatDate(incident.opened_at)],
    ["Source", incident.simulated ? "Simulated exercise" : "Operator record"],
  ]));
  if (incident.status === "OPEN" && writeRoles.has(currentState.user.role)) appendIncidentActions(card, incident);
  return card;
}

function datetimeField(name, label, stored) {
  const field = make("input");
  field.type = "datetime-local";
  field.step = 1;
  field.name = name;
  field.required = true;
  field.value = istInputValue(stored);
  const wrapper = make("label", `${label} (IST)`);
  wrapper.append(field);
  return { wrapper, field, initial: field.value, stored };
}

function appendIncidentActions(card, incident) {
  const revision = make("form", null, "form-stack");
  const earliest = datetimeField("earliest_at", "Earliest likely start", incident.earliest_at);
  const latest = datetimeField("latest_at", "Latest likely start", incident.latest_at);
  const revise = make("button", "Save revised start window");
  revise.type = "submit";
  revision.append(earliest.wrapper, latest.wrapper, make("p", "Editing the window invalidates existing approvals for this incident.", "hint"), revise);
  const root = `/api/incidents/${encodeURIComponent(incident.id)}`;
  revision.addEventListener("submit", async (event) => {
    event.preventDefault();
    revise.disabled = true;
    try {
      await request(`${root}/revise`, "POST", Object.fromEntries([earliest, latest].map(
        (entry) => [entry.field.name, entry.field.value === entry.initial ? entry.stored : inputTime(entry.field.value)],
      )));
      await refreshState();
      inform("Incident window revised. Reassess recovery before seeking a new approval.");
    } catch (error) {
      inform(error.message, true);
    } finally {
      revise.disabled = false;
    }
  });
  const close = makeButton("Close incident", async () => {
    if (!window.confirm(`Close this incident for ${readable(incident.branch)}? Pending recovery plans will be invalidated.`)) return;
    close.disabled = true;
    try {
      await request(`${root}/close`, "POST");
      await refreshState();
      inform("Incident closed.");
    } catch (error) {
      inform(error.message, true);
    } finally {
      close.disabled = false;
    }
  });
  card.append(detailSection("Revise incident start window", revision));
  const actions = make("div", null, "entry-actions");
  actions.append(close);
  card.append(actions);
}

function backupRecord(backup) {
  const card = document.createDocumentFragment();
  card.append(recordHeading(readable(backup.branch), backup.status));
  card.append(pairs([
    ["Backup", backup.id],
    ["Captured", formatDate(backup.captured_at)],
    ["Size", formatNumber(backup.size, "bytes")],
    ["Storage", backup.provider],
  ]));
  return card;
}

function backupDecisionRecord(record) {
  const card = document.createDocumentFragment();
  const decision = record.decision ?? {};
  const label = backupActionLabels[record.action] ?? readable(record.action);
  card.append(recordHeading(`${readable(record.branch)} · ${label}`, record.outcome));
  if (decision.reason) card.append(make("p", decision.reason, "reason"));
  card.append(pairs([
    ["Recorded", formatDate(record.created_at)],
    ["Actor", record.actor],
    ["Backup", record.backup_id],
    ["Policy version", decision.version],
  ]));
  const evidence = make("div");
  if (Array.isArray(decision.reasons) && decision.reasons.length > 0) evidence.append(textList(decision.reasons));
  if (decision.evidence) evidence.append(objectPairs(decision.evidence));
  if (decision.provenance) evidence.append(detailSection("Input provenance", objectPairs(decision.provenance)));
  if (evidence.hasChildNodes()) card.append(detailSection("Backup decision evidence", evidence));
  return card;
}

function auditRecord(event) {
  const card = document.createDocumentFragment();
  card.append(make("h3", readable(event.action)), pairs([
    ["Time", formatDate(event.ts)],
    ["Actor", event.actor],
    ["Subject", event.subject],
  ]));
  if (event.detail) card.append(make("p", formatValue(event.detail), "reason"));
  return card;
}

function agentRecord(agent) {
  const card = document.createDocumentFragment();
  const details = typeof agent === "string" ? { label: agent } : agent;
  card.append(make("h3", details.label ?? details.name ?? readable(details.role)));
  if (details.status || details.reason) card.append(pairs([["Status", details.status],
    ["Attested trust score / 100", details.score], ["Evidence", details.reason]]));
  return card;
}

function makeButton(label, onClick, primary = false) {
  const button = make("button", label, primary ? "primary" : null);
  button.type = "button";
  button.addEventListener("click", onClick);
  return button;
}

function detailSection(label, content) {
  const section = make("details");
  section.append(make("summary", label), content);
  return section;
}

function textList(values) {
  const list = make("ul", null, "text-list");
  values.forEach((value) => list.append(make("li", formatValue(value))));
  return list;
}

function candidateRows(planDetails) {
  const candidates = planDetails?.candidates ?? [];
  if (!Array.isArray(candidates) || !candidates.length) return null;
  return records(candidates, (candidate) => {
    const entry = document.createDocumentFragment();
    const eligibility = candidate.eligible === true ? "Eligible" : candidate.eligible === false ? "Rejected" : candidate.status;
    entry.append(recordHeading(candidate.backup_id ?? candidate.id ?? "Backup", candidate.eligible ? "READY" : "BLOCKED", eligibility));
    entry.append(pairs([
      ["Captured", formatDate(candidate.captured_at)],
      ["Reason", candidate.reasons],
      ["Advisory readiness", candidate.readiness ? `${candidate.readiness.score} / 100 · ${readable(candidate.readiness.band)}` : null],
      ...(candidate.eligible ? [
        ["Rank among eligible points", candidate.rank],
        ["Estimated recovery time", formatNumber(candidate.estimated_rto_seconds, "s")],
        ["Estimated data loss", formatNumber(candidate.estimated_rpo_minutes, "min")],
        ["Upper estimate of data loss", formatNumber(candidate.estimated_rpo_upper_minutes, "min")],
        ["Estimated cost", formatNumber(candidate.estimated_cost_usd, "USD")],
        ["Ranking score (lower is preferred)", candidate.ranking_score],
      ] : []),
    ]));
    if (candidate.estimated_cost_components_usd) {
      entry.append(detailSection("Estimated cost components", costPairs(candidate.estimated_cost_components_usd)));
    }
    if (candidate.ranking_score_components) {
      entry.append(detailSection("Weighted score components", objectPairs(candidate.ranking_score_components)));
    }
    return entry;
  }, "No candidate evidence recorded.");
}

function renderPlanDetails(resultPane, plan) {
  const fragment = document.createDocumentFragment();
  if (plan.details) {
    const details = plan.details;
    const candidateList = candidateRows(details);
    const policy = make("div");
    policy.append(pairs([
      ["Conservative cutoff", formatDate(details.cutoff_at)],
      ["Latest-backup policy (shadow)", details.latest_backup_baseline_id],
      ["Safety-only policy (shadow)", details.safety_only_backup_id],
      ["Ranking preference", details.ranking_assumptions?.profile && readable(details.ranking_assumptions.profile)],
      ["Execution role", details.execution_role],
      ["Verified fallback", details.uses_verified_fallback],
      ["Approval required", details.requires_approval],
    ]));
    if (details.ranking_explanation) policy.append(make("p", formatValue(details.ranking_explanation), "reason"));
    if (details.ranking_assumptions) {
      policy.append(detailSection("Illustrative ranking assumptions", objectPairs(details.ranking_assumptions)));
    }
    if (details.agent_states) policy.append(detailSection("Logical agent trust", objectPairs(details.agent_states)));
    if (details.incident_context) {
      const incident = details.incident_context;
      policy.append(detailSection("Incident window used by the plan", pairs([
        ["Branch", readable(incident.branch)],
        ["Type", incidentKinds[incident.kind] ?? readable(incident.kind)],
        ["Earliest likely start", formatDate(incident.earliest_at)],
        ["Latest likely start", formatDate(incident.latest_at)],
        ["Revision", incident.revision],
        ["Source", incident.simulated ? "Simulated exercise" : "Operator record"],
      ])));
    }
    if (details.detection_evidence) {
      policy.append(detailSection("Advisory anomaly evidence", objectPairs(details.detection_evidence)));
    }
    fragment.append(detailSection("Policy evidence", policy));
    if (candidateList) fragment.append(detailSection("Candidate evidence", candidateList));
  }
  if (plan.approval) {
    const fields = Object.entries(plan.approval).map(([key, value]) => [readable(key), value]);
    if (plan.state === "APPROVED") {
      fields.unshift(["Approval status", readable(planDisplayState(plan))]);
    }
    fragment.append(detailSection("Approval record", pairs(fields)));
  }
  if (plan.report && page !== "results") fragment.append(detailSection("Recovery report", renderRecoveryReport(plan.report)));
  if (!fragment.childNodes.length) fragment.append(make("p", "No additional evidence recorded.", "empty"));
  resultPane.replaceChildren(fragment);
}

function attachPlanDetails(container, plan) {
  const details = make("details");
  const data = make("div");
  details.append(make("summary", "Plan evidence and reports"), data);
  let loaded = false;
  details.addEventListener("toggle", async () => {
    if (!details.open || loaded) return;
    loaded = true;
    data.replaceChildren(make("p", "Loading plan…", "empty"));
    try {
      const response = await request(`/api/plans/${encodeURIComponent(plan.id)}`);
      renderPlanDetails(data, response.plan);
    } catch (error) {
      data.replaceChildren(make("p", error.message, "notice notice-error"));
      loaded = false;
    }
  });
  container.append(details);
}

const writeRoles = new Set(["operator", "admin"]);
const approveRoles = new Set(["approver", "admin"]);

function approvalRenewalHint(role, actor, plan) {
  if (approveRoles.has(role) && plan.stage_actor !== actor) {
    return "Review the selected backup and target, then choose Renew approval. The Operator can restore after refreshing the plan.";
  }
  return "Ask a separate Approver to review and renew this exact plan. Then refresh here and restore before the new approval expires.";
}

function possibleActions(plan) {
  const state = planDisplayState(plan);
  if (Array.isArray(plan.actions) && state !== "APPROVAL_EXPIRED") return plan.actions;
  const { role, username } = currentState.user;
  if (writeRoles.has(role) && plan.selected_backup_id && state === "PLANNED") return ["stage"];
  if (approveRoles.has(role) && ["STAGED", "APPROVAL_EXPIRED"].includes(state) && plan.stage_actor !== username) return ["approve"];
  if (writeRoles.has(role) && state === "APPROVED" && plan.approval?.actor !== username) return ["restore"];
  return [];
}

function appendPlanActions(card, plan) {
  const actions = possibleActions(plan).filter((action) => ["stage", "approve", "restore"].includes(action));
  if (!actions.length) return;
  const buttons = make("div", null, "entry-actions");
  const labels = { stage: "Stage and verify", restore: "Restore approved plan",
    approve: planDisplayState(plan) === "APPROVAL_EXPIRED" ? "Renew approval" : "Approve this plan" };
  for (const action of actions) {
    const button = makeButton(labels[action], async () => {
      if ((action === "approve" || action === "restore") &&
          !window.confirm(`${labels[action]} for ${readable(plan.branch)}?\nBackup ${plan.selected_backup_id ?? "—"}.\nTarget ${plan.target ?? "—"}.\nPlan ${plan.id}.`)) return;
      button.disabled = true;
      const key = button.dataset.idempotencyKey ?? idempotencyKey();
      button.dataset.idempotencyKey = key;
      inform("");
      try {
        await request(`/api/plans/${encodeURIComponent(plan.id)}/${action}`, "POST", {}, key);
        await refreshState();
        inform("Plan updated. See the recorded state and evidence below.");
      } catch (error) {
        await refreshState().catch(() => {});
        inform(error.message, true);
      } finally {
        button.disabled = false;
      }
    }, action === "stage");
    buttons.append(button);
  }
  card.append(buttons);
}

function planRecord(plan, actions = false) {
  const card = document.createDocumentFragment();
  const state = planDisplayState(plan);
  card.append(recordHeading(readable(plan.branch), state), make("p", readable(plan.decision), "decision"));
  if (plan.reason) card.append(make("p", plan.reason, "reason"));
  card.append(pairs([
    ["Plan", plan.id],
    ["Incident", plan.incident_id],
    ["Selected backup", plan.selected_backup_id],
    ["Restore target", plan.target],
    ["Staged by", plan.stage_actor],
    ["Approved by", plan.approval?.actor],
    ["Approval expires", formatDate(plan.approval?.expires_at)],
    ["Policy", plan.policy_version],
    ["Created", formatDate(plan.created_at)],
  ]));
  if (state === "APPROVAL_EXPIRED") {
    const { role, username } = currentState.user;
    card.append(make("p", approvalRenewalHint(role, username, plan), "hint"));
  }
  if (actions) appendPlanActions(card, plan);
  if (page === "results" && plan.report) card.append(renderRecoveryReport(plan.report));
  attachPlanDetails(card, plan);
  return card;
}

function renderDashboard(state) {
  const latestPlan = state.plans?.[0];
  const alerts = state.alerts ?? state.audit?.filter((event) => event.action === "RISK_OBSERVED") ?? [];
  show("overview-metrics", metricGrid([
    ["Branches", state.branches?.length ?? "—"],
    ["Backups shown", state.backups?.length ?? "—"],
    ["Latest decision", latestPlan ? readable(latestPlan.decision) : "No decisions"],
    ["Latest telemetry", state.telemetry?.[0]?.source ?? "Not collected"],
  ]));
  renderOverviewCharts(state);
  show("recent-decisions", records(state.plans?.slice(0, 4), planRecord, "No recovery plans recorded."));
  show("dashboard-telemetry", records(state.telemetry, telemetryRecord, "No telemetry has been collected."));
  show("dashboard-decisions", records(state.plans, planRecord, "No recovery plans recorded."));
  const assessedRoles = latestPlan?.details?.agent_states;
  const agents = state.agents ?? roleNames.map((label) => ({ label, status: assessedRoles?.[label] }));
  show("dashboard-agents", records(agents, agentRecord, "No roles recorded."));
  show("dashboard-backup-decisions", records(state.backup_decisions?.slice(0, 5), backupDecisionRecord, "No backup decisions recorded."));
  const blocked = state.plans?.filter((plan) => plan.state === "BLOCKED") ?? [];
  renderAlerts(alerts, blocked);
  show("dashboard-audit", records(state.audit, auditRecord, "No audit events are available."));
}

function renderAlerts(alerts, blocked) {
  const alertList = document.createDocumentFragment();
  if (alerts.length) alertList.append(records(alerts, auditRecord));
  if (blocked.length) alertList.append(records(blocked, planRecord));
  if (!alertList.childNodes.length) alertList.append(make("p", "No recorded alerts or blocked plans.", "empty"));
  show("dashboard-alerts", alertList);

  const latestAlert = alerts[0];
  const latestBlock = blocked[0];
  const summary = byId("alert-summary");
  if (latestAlert || latestBlock) {
    const summaryText = latestAlert && (!latestBlock || new Date(latestAlert.ts) > new Date(latestBlock.created_at))
      ? `Latest recorded risk: ${readable(latestAlert.detail?.risk_level ?? latestAlert.action)} · ${formatDate(latestAlert.ts)}`
      : `Latest blocked plan: ${readable(latestBlock.branch)} · ${formatDate(latestBlock.created_at)}`;
    const target = byId("alert-summary-text");
    if (target.textContent !== summaryText) target.textContent = summaryText;
  }
  summary.hidden = !latestAlert && !latestBlock;
}

function configureAlertUpdates() {
  if (page !== "dashboard") return;
  const interval = 10_000;
  let timeout;
  let inFlight;
  async function update() {
    if (document.hidden || inFlight) return;
    const controller = new AbortController();
    inFlight = controller;
    try {
      const response = await request("/api/alerts", "GET", undefined, undefined, controller.signal);
      if (!document.hidden && inFlight === controller) renderAlerts(response.alerts, response.blocked_plans);
    } catch (error) {
      if (error.name !== "AbortError" && !document.hidden) {
        byId("alert-summary-text").textContent = "Live alert refresh is unavailable. The last recorded feed remains visible.";
        byId("alert-summary").hidden = false;
      }
    } finally {
      if (inFlight === controller) {
        inFlight = undefined;
        if (!document.hidden) timeout = window.setTimeout(update, interval);
      }
    }
  }
  document.addEventListener("visibilitychange", () => {
    window.clearTimeout(timeout);
    if (document.hidden) {
      inFlight?.abort();
      inFlight = undefined;
    } else {
      update();
    }
  });
  byId("show-alerts").addEventListener("click", () => {
    const tab = byId("tab-5");
    tab.click();
    tab.focus();
  });
  if (!document.hidden) timeout = window.setTimeout(update, interval);
}

function renderRisk(state) {
  const latestByBranch = new Map();
  for (const reading of state.telemetry ?? []) {
    if (!latestByBranch.has(reading.branch)) latestByBranch.set(reading.branch, reading);
  }
  show("risk-telemetry", records([...latestByBranch.values()], telemetryRecord, "No telemetry has been collected."));
  show("risk-incidents", records(state.incidents, incidentRecord, "No incidents recorded."));
}

function fileEvidenceRecord(files) {
  if (!files.version && !files.features) return objectPairs(files);
  const fragment = document.createDocumentFragment();
  fragment.append(pairs([
    ["Status", readable(files.status)],
    ["Advisory severity", readable(files.severity)],
    ["Observation version", files.version],
    ["File observation provenance", files.input_provenance],
  ]));
  if (Array.isArray(files.explanations) && files.explanations.length) {
    fragment.append(textList(files.explanations));
  }
  for (const [label, section] of [
    ["Measured file features", files.features],
    ["Deterministic indicators", files.rules],
    ["Model evidence", files.model],
    ["Input provenance", files.provenance],
  ]) {
    if (section && typeof section === "object") fragment.append(detailSection(label, objectPairs(section)));
  }
  return fragment;
}

function detectorScoreRecord({ method, metrics, confusion, latency_ms }) {
  const card = document.createDocumentFragment();
  card.append(make("h3", detectorLabels[method] ?? readable(method)));
  card.append(pairs([
    ["Accuracy", formatFraction(metrics?.accuracy)],
    ["Precision", formatFraction(metrics?.precision)],
    ["Recall", formatFraction(metrics?.recall)],
    ["F1-score", formatFraction(metrics?.f1)],
    ["False-positive rate", formatFraction(metrics?.false_positive_rate)],
    ["Median prediction latency", formatNumber(latency_ms?.p50 ?? latency_ms?.median, "ms")],
    ["95th-percentile prediction latency", formatNumber(latency_ms?.p95, "ms")],
  ]));
  if (confusion) {
    card.append(detailSection("Held-out prediction counts", pairs([
      ["True positives", confusion.tp ?? confusion.true_positives],
      ["True negatives", confusion.tn ?? confusion.true_negatives],
      ["False positives", confusion.fp ?? confusion.false_positives],
      ["False negatives", confusion.fn ?? confusion.false_negatives],
    ])));
  }
  return card;
}

function phaseThreeEvaluation(evaluation) {
  const evidence = make("div");
  evidence.append(pairs([
    ["Dataset version", evaluation.dataset_version],
    ["Evaluation data", evaluation.provenance ?? evaluation.dataset],
  ]));
  if (evaluation.partitions) evidence.append(detailSection("Training, calibration and held-out partitions", objectPairs(evaluation.partitions)));
  if (evaluation.criteria) evidence.append(detailSection("Prespecified evaluation criteria", objectPairs(evaluation.criteria)));
  const scores = Object.entries(evaluation.scores ?? {}).map(([method, result]) => ({ method, ...result }));
  evidence.append(records(scores, detectorScoreRecord, "No detector results available."));
  const groups = Object.entries(evaluation.groups ?? {});
  if (groups.length) evidence.append(detailSection("Flags by held-out workload", records(groups, ([group, result]) => {
    const entry = document.createDocumentFragment();
    entry.append(make("h3", readable(group)), pairs([
      ["Fixture label", readable(result.label)],
      ["Windows", result.count],
      ...Object.entries(result.flagged ?? {}).map(([method, count]) => [detectorLabels[method] ?? readable(method), count]),
    ]));
    return entry;
  })));
  return evidence;
}

function historicalEvaluation(evaluation) {
  const evidence = make("div");
  evidence.append(pairs([
    ["Dataset", evaluation.dataset],
    ["Held-out windows", evaluation.heldout_windows],
    ["Calibration threshold", evaluation.threshold],
    ["Accuracy", formatNumber(evaluation.accuracy_percent, "%")],
    ["Precision", formatNumber(evaluation.precision_percent, "%")],
    ["Recall", formatNumber(evaluation.recall_percent, "%")],
    ["F1-score", formatNumber(evaluation.f1_percent, "%")],
    ["False-positive rate", formatNumber(evaluation.false_positive_rate_percent, "%")],
  ]));
  if (evaluation.confusion) evidence.append(detailSection("Held-out prediction counts", objectPairs(evaluation.confusion)));
  return evidence;
}

function renderAI(state) {
  const readings = (state.telemetry ?? []).filter((reading) => reading.details?.files);
  show("ai-evidence", records(readings, (reading) => {
    const card = document.createDocumentFragment();
    card.append(make("h3", readable(reading.branch)), pairs([
      ["Source", reading.source],
      ["Observed", formatDate(reading.observed_at)],
      ...(reading.observed_status ? [["Observation freshness", readable(reading.observed_status)]] : []),
    ]), fileEvidenceRecord(reading.details.files));
    return card;
  }, "No file activity evidence has been recorded."));
  const historical = state.evaluation ?? state.model_evaluation;
  if (state.evaluation_phase3) {
    const evaluation = phaseThreeEvaluation(state.evaluation_phase3);
    if (historical) evaluation.append(detailSection("Phase 2 results on a separate dataset", historicalEvaluation(historical)));
    show("ai-evaluation", evaluation);
    return;
  }
  show("ai-evaluation", historical ? historicalEvaluation(historical)
    : make("p", "No model evaluation has been published to this console.", "empty"));
}

function renderRecovery(state) {
  show("recovery-backups", records(state.backups, backupRecord, "No backups in the catalog."));
  show("recovery-backup-decisions", records(state.backup_decisions, backupDecisionRecord, "No backup decisions recorded."));
  show("recovery-plans", records(state.plans, (plan) => planRecord(plan, true), "Assess an incident to create a plan."));
  renderBackupAdvice();
}

function renderBackupAdvice() {
  const form = byId("backup-form");
  if (!form || !currentState) return;
  const branch = form.elements.branch.value;
  const advice = currentState.backup_advice?.[branch];
  const location = byId("backup-branch-advice");
  location.textContent = advice?.reason ? `Scheduled backup advice: ${advice.reason}` : "";
  location.hidden = !location.textContent;
}

function renderRecoveryReport(report) {
  const card = document.createDocumentFragment();
  card.append(pairs([
    ["Result", readable(report.status)],
    ["Failure reason", report.reason],
    ["Files", report.files],
    ["Bytes", report.bytes],
    ["SHA-256 verified", report.hash_verified],
    ["Measured staging time", formatNumber(report.stage_seconds, "s")],
    ["Measured restore time", formatNumber(report.restore_seconds, "s")],
    ...(report.estimated_rto_seconds !== undefined ? [["Estimated recovery time", formatNumber(report.estimated_rto_seconds, "s")]] : []),
    ["Incident to completion", formatNumber(report.incident_elapsed_seconds, "s")],
    ["Recovery time objective", formatNumber(report.rto_target_seconds, "s")],
    ["Estimated data loss", formatNumber(report.rpo_minutes, "min")],
    ["Upper estimate of data loss", formatNumber(report.rpo_upper_minutes, "min")],
    ["Recovery point objective", formatNumber(report.rpo_target_minutes, "min")],
    ...(report.estimated_cost_usd !== undefined ? [["Estimated cost", formatNumber(report.estimated_cost_usd, "USD")]] : []),
    ...(report.ranking_profile ? [["Ranking preference", readable(report.ranking_profile)]] : []),
    ["Completed", formatDate(report.completed_at)],
    ...(report.crash_reconciled ? [["Verification", "Verified after restart"]] : []),
  ]));
  if (report.estimated_cost_components_usd) {
    card.append(detailSection("Estimated cost components", costPairs(report.estimated_cost_components_usd)));
  }
  return card;
}

function renderResults(state) {
  const finished = state.plans?.filter((plan) => [
    "RESTORED", "RESTORE_FAILED", "FAILED", "COMPLETED", "SUCCEEDED",
  ].includes(String(plan.state).toUpperCase()) || plan.report);
  show("recovery-results", records(finished, planRecord, "No completed or failed restorations have been recorded."));
  if (state.recovery_evaluation) renderRecoveryComparison(state.recovery_evaluation);
}

function renderRecoveryComparison(evaluation) {
  const card = document.createDocumentFragment();
  card.append(pairs([["Experiment version", evaluation.experiment_version]]));
  if (evaluation.protocol) card.append(detailSection("Evaluation protocol", objectPairs(evaluation.protocol)));
  const entries = Object.entries(evaluation.policies ?? {});
  card.append(records(entries, ([policy, metrics]) => {
    const score = document.createDocumentFragment();
    score.append(make("h3", recoveryPolicyLabels[policy] ?? readable(policy)), pairs([
      ["Cases", metrics.cases],
      ["Correct decisions", metrics.correct],
      ["Selection accuracy", formatFraction(metrics.selection_accuracy)],
      ["Unsafe proposals", metrics.unsafe_proposals],
      ["Cases with gate evidence", metrics.gate_evidence_explained_cases],
      ["Cases with objective breakdown", metrics.objective_breakdown_explained_cases],
      ["Eligible proposals in the estimates", metrics.eligible_estimate_sample_count],
      ["Mean estimated recovery time", formatNumber(metrics.estimated_duration_seconds, "s")],
      ["Mean estimated data loss", formatNumber(metrics.estimated_data_loss_minutes, "min")],
      ["Mean estimated cost", formatNumber(metrics.estimated_cost_usd, "USD")],
    ]));
    return score;
  }, "No policy comparison has been published."));
  const matched = evaluation.matched_eligible_selection_comparison;
  if (matched?.scenario_ids?.length) {
    const content = make("div");
    content.append(pairs([["Shared eligible cases", matched.scenario_ids]]), records(
      entries.filter(([policy]) => matched[policy]),
      ([policy]) => {
        const estimate = matched[policy];
        const point = document.createDocumentFragment();
        point.append(make("h3", recoveryPolicyLabels[policy] ?? readable(policy)), pairs([
          ["Mean estimated recovery time", formatNumber(estimate.estimated_duration_seconds, "s")],
          ["Mean estimated data loss", formatNumber(estimate.estimated_data_loss_minutes, "min")],
          ["Mean estimated cost", formatNumber(estimate.estimated_cost_usd, "USD")],
        ]));
        return point;
      },
    ));
    card.append(detailSection("Estimates for the same eligible cases", content));
  }
  show("recovery-comparison", card);
  byId("recovery-comparison-panel").hidden = false;
}

function replaceOptions(select, options, placeholder, allowEmpty = false) {
  const previous = select.value;
  const empty = make("option", placeholder);
  empty.value = "";
  empty.disabled = !allowEmpty;
  const children = [empty, ...options.map(([value, label]) => {
    const option = make("option", label);
    option.value = value;
    return option;
  })];
  select.replaceChildren(...children);
  if (options.some(([value]) => value === previous)) select.value = previous;
  else if (!allowEmpty && options.length === 1) select.value = options[0][0];
  else select.value = "";
}

function updateForms(state) {
  const role = state.user?.role ?? document.body.dataset.role;
  const canWrite = writeRoles.has(role);
  document.querySelectorAll("[data-branch-select]").forEach((select) => {
    const optional = select.hasAttribute("data-branch-optional");
    replaceOptions(select, (state.branches ?? []).map((branch) => [branch, readable(branch)]),
      optional ? "Analyze without a branch" : "Select a branch", optional);
  });
  const incidentSelect = byId("assessment-incident");
  if (incidentSelect) {
    replaceOptions(incidentSelect, (state.incidents ?? []).filter((incident) => {
      return !["closed", "resolved"].includes(String(incident.status).toLowerCase());
    }).map((incident) => [
      incident.id,
      `${readable(incident.branch)} · ${incidentKinds[incident.kind] ?? readable(incident.kind)} · ${formatDate(incident.earliest_at)}`,
    ]), "Select an incident");
  }
  const profileSelect = byId("ranking-profile");
  if (profileSelect) {
    const profiles = Object.entries(state.ranking_profiles ?? {}).map(([key, profile]) => {
      const name = typeof profile === "string" ? profile : profile.label ?? profile.name ?? key;
      const value = Array.isArray(state.ranking_profiles) ? name : key;
      return [value, readable(name)];
    });
    replaceOptions(profileSelect, profiles, "Select a ranking preference");
    if (!profileSelect.value && profiles.length) profileSelect.value = state.default_ranking_profile ?? profiles[0][0];
    profileSelect.disabled = !profiles.length;
    profileSelect.closest("label").hidden = profileSelect.disabled;
  }
  for (const id of ["collect", "backup", "incident", "assess", "csv"]) {
    const form = byId(`${id}-form`);
    if (form) {
      form.hidden = !canWrite;
      const unavailable = byId(`${id}-unavailable`);
      if (unavailable) unavailable.hidden = canWrite;
    }
  }
}

async function refreshState() {
  currentState = await request(page === "dashboard" ? "/api/state?view=overview" : "/api/state");
  syncApprovalClock(currentState.server_at);
  byId("demo-notice").hidden = !currentState.demo_mode;
  updateForms(currentState);
  const renderers = { dashboard: renderDashboard, risk: renderRisk, ai: renderAI, recovery: renderRecovery, results: renderResults };
  renderers[page]?.(currentState);
  if (["dashboard", "recovery"].includes(page)) {
    watchApprovalExpiry(currentState.plans ?? [], () => renderers[page](currentState));
  }
}

function bindWriteForm(id, endpoint, payload, successText) {
  const form = byId(id);
  if (!form) return;
  let idempotency;
  form.addEventListener("input", () => { if (!busyForms.has(id)) idempotency = null; });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busyForms.has(id)) return;
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    busyForms.add(id);
    idempotency ??= idempotencyKey();
    inform("");
    try {
      const body = payload(Object.fromEntries(new FormData(form)));
      const result = await request(endpoint, "POST", body, idempotency);
      idempotency = null;
      form.reset();
      await refreshState();
      inform(typeof successText === "function" ? successText(result) : successText);
    } catch (error) {
      if (id === "backup-form") await refreshState().catch(() => {});
      inform(error.message, true);
    } finally {
      busyForms.delete(id);
      button.disabled = false;
    }
  });
}

function bindCsvAnalysis() {
  const form = byId("csv-form");
  if (!form) return;
  const button = form.querySelector("button[type=submit]");
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (button.disabled) return;
    inform("");
    const upload = new FormData(form);
    const file = upload.get("cyber_csv");
    if (!(file instanceof File) || !file.size || file.size > maxUploadSize) {
      inform("Choose a non-empty CSV no larger than 1,000 KiB.", true);
      return;
    }
    button.disabled = true;
    try {
      const result = await request("/api/risk/csv", "POST", upload);
      show("csv-analysis", objectPairs(result.analysis));
      form.reset();
    } catch (error) {
      inform(error.message, true);
    } finally {
      button.disabled = false;
    }
  });
}

function inputTime(value) {
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})(:\d{2})?(\.\d{1,3})?$/.exec(value);
  if (!match) throw new Error("Enter a valid incident start time in IST.");
  const [, minute, seconds = ":00", fraction = ""] = match;
  const wall = minute + seconds;
  const time = new Date(wall + fraction + "+05:30");
  if (istInputValue(time) !== wall) throw new Error("Enter a valid incident start time in IST.");
  return time.toISOString();
}

function configureTabs() {
  const tabs = [...document.querySelectorAll("[role=tab]")];
  function choose(tab) {
    tabs.forEach((button) => {
      const selected = button === tab;
      button.setAttribute("aria-selected", String(selected));
      button.tabIndex = selected ? 0 : -1;
      byId(button.getAttribute("aria-controls")).hidden = !selected;
    });
  }
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => choose(tab));
    tab.addEventListener("keydown", (event) => {
      const moves = { ArrowLeft: index - 1, ArrowRight: index + 1, Home: 0, End: tabs.length - 1 };
      if (!(event.key in moves)) return;
      event.preventDefault();
      const next = tabs[(moves[event.key] + tabs.length) % tabs.length];
      choose(next);
      next.focus();
    });
  });
}

const kinds = byId("incident-kinds");
if (kinds) replaceOptions(kinds, Object.entries(incidentKinds), "Select an incident type");
bindWriteForm("collect-form", "/api/monitor", (data) => ({ branch: data.branch }), "Telemetry recorded.");
bindWriteForm("backup-form", "/api/backups", (data) => ({ branch: data.branch }), (result) => {
  if (result.backup) return "Backup catalog updated.";
  if (result.decision?.action === "RETAIN_SUSPICIOUS_BACKUP") {
    return "Capture retained separately for investigation. It is ineligible for recovery.";
  }
  return "Backup decision recorded.";
});
byId("backup-form")?.elements.branch.addEventListener("change", renderBackupAdvice);
bindWriteForm("incident-form", "/api/incidents", (data) => ({
  branch: data.branch,
  kind: data.kind,
  earliest_at: inputTime(data.earliest_at),
  latest_at: inputTime(data.latest_at || data.earliest_at),
}), "Incident recorded.");
bindWriteForm("assess-form", "/api/plans", (data) => ({
  incident_id: data.incident_id,
  branch: currentState.incidents.find((incident) => incident.id === data.incident_id)?.branch,
  ...(data.profile ? { profile: data.profile } : {}),
}), "Recovery assessment recorded.");
configureTabs();
configureAlertUpdates();
bindCsvAnalysis();
const refresh = document.querySelector("[data-refresh]");
if (page !== "practice") {
  refresh.addEventListener("click", async () => {
    refresh.disabled = true;
    inform("");
    try {
      await refreshState();
      inform("Status refreshed.");
    } catch (error) {
      inform(error.message, true);
    } finally {
      refresh.disabled = false;
    }
  });
  refreshState().catch((error) => inform(error.message, true));
}
