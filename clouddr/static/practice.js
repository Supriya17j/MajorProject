"use strict";

const labBase = "/api/practice";
const labOperator = writeRoles.has(document.body.dataset.role);
const labApprover = approveRoles.has(document.body.dataset.role);
const labActor = byId("practice-runs").dataset.actor;
const runSelect = byId("practice-run-select");
const sourceSelect = byId("practice-file-select");
const manifestSelect = byId("practice-manifest-select");
const editForm = byId("practice-edit");
const compareForm = byId("practice-compare");
let runState;
let labBusy = false;
let manifestRequest = 0;

function labUrl(suffix = "") {
  return `${labBase}/${encodeURIComponent(runSelect.value)}${suffix}`;
}

function changeAction(buttonLabel, operation, payload = {}, confirmation) {
  return makeButton(buttonLabel, async () => {
    if (confirmation && !window.confirm(confirmation)) return;
    await labWork(async () => {
      try {
        await request(labUrl(`/${operation}`), "POST", payload);
        inform(`${buttonLabel} completed. See the recorded evidence below.`);
      } finally {
        await loadState();
      }
    });
  }, true);
}

async function labWork(task) {
  if (labBusy) return;
  labBusy = true;
  const workspace = byId("practice-workspace");
  workspace.setAttribute("aria-busy", "true");
  runSelect.disabled = true;
  manifestSelect.disabled = true;
  try {
    await task();
  } catch (error) {
    inform(error.message, true);
  } finally {
    workspace.removeAttribute("aria-busy");
    runSelect.disabled = false;
    manifestSelect.disabled = false;
    labBusy = false;
  }
}

async function loadRuns(preferred = runSelect.value) {
  const { runs } = await request(labBase);
  replaceOptions(runSelect, runs.map((run) => [run.id, `${formatDate(run.created_at)} · ${run.actor}`]), "Select a run");
  runSelect.value = runs.some((run) => run.id === preferred) ? preferred : runs[0]?.id ?? "";
  await loadState(true);
}

async function loadState(reset = false) {
  const workspace = byId("practice-workspace");
  if (!runSelect.value) {
    clearTimeout(approvalTimer);
    workspace.hidden = true;
    return;
  }
  const state = await request(labUrl());
  if (state.run.id !== runSelect.value) return;
  if (reset) {
    sourceSelect.replaceChildren();
    manifestSelect.replaceChildren();
    editForm.reset();
    editForm.dataset.ownedName = "";
    show("practice-comparison", document.createDocumentFragment());
  }
  runState = state;
  syncApprovalClock(state.server_at);
  workspace.hidden = false;
  renderNext();
  renderFiles();
  renderEvidence();
  renderBackups();
  renderPracticePlan();
  watchApprovalExpiry(state.plans, () => {
    renderNext();
    renderPracticePlan();
    refreshComparePlanLabels();
  });
  await loadManifest();
}

function renderNext() {
  const { backups, onset, pattern_done: done, detection, incident, plans, next_backup_at: ready,
    newer_expires_at: expires, server_at: now } = runState;
  const plan = plans[0];
  const postChange = Boolean(onset && detection);
  const readSoon = Boolean(detection && new Date(now) - new Date(detection.observed_at) <= 300000);
  const actions = document.createDocumentFragment();
  let next;
  if (plan?.state === "RESTORED") {
    next = "Recovery finished. Compare a changed practice note with the original S3 version and the restored copy.";
  } else if (plan && planDisplayState(plan) === "APPROVAL_EXPIRED") {
    next = "Approval expired. " + approvalRenewalHint(document.body.dataset.role, labActor, plan);
  } else if (plan && ["STAGED", "APPROVED", "PLANNED", "RESTORING"].includes(plan.state)) {
    next = ({ PLANNED: "Read the rejected candidate and the cutoff below, then stage the verified earlier point.",
      STAGED: "A different person must inspect and approve the exact plan in the Approver profile.",
      APPROVED: "Refresh in the Operator profile and restore the approved plan before approval expires.",
      RESTORING: "The restore is in progress. Refresh status to see the verified result." })[plan.state];
  } else if (incident) {
    next = "Assess the incident. The recovery policy verifies each candidate and excludes copies inside the ten-minute safety window.";
    if (labOperator) actions.append(changeAction("Assess recovery points", "assess"));
  } else if (postChange) {
    next = "Read the observed changes below. Ask the Backup Agent what it would do, then record the incident at the captured change time.";
    if (labOperator) actions.append(changeAction("Ask Backup Agent", "backup"), changeAction("Record practice incident", "incident"));
  } else if (done) {
    next = "The files changed. Collect telemetry to compare them with the baseline. This is a real scan of the practice files.";
    if (labOperator) actions.append(changeAction("Collect telemetry", "collect"));
  } else if (onset) {
    next = "The pattern was interrupted. Finish it before collecting telemetry.";
    if (labOperator) actions.append(changeAction("Finish harmless change pattern", "pattern"));
  } else if (!readSoon || !detection.files.features) {
    next = "Collect a fresh baseline. Take a second reading with the files unchanged so CloudDR has two snapshots to compare.";
    if (labOperator) actions.append(changeAction("Collect telemetry", "collect"));
  } else if (!backups.length) {
    next = "The baseline is ready. Create the first verified backup of these synthetic files.";
    if (labOperator) actions.append(changeAction("Create earlier backup", "backup"), changeAction("Collect telemetry", "collect"));
  } else if (new Date(now) < new Date(ready)) {
    next = `The earlier backup needs to age naturally. Refresh after ${formatDate(ready)} to prepare the newer point.`;
  } else if (!expires || new Date(now) >= new Date(expires)) {
    next = "Create a newer backup. The earlier point will remain outside the safety window when you record the incident.";
    if (labOperator) actions.append(changeAction("Create newer backup", "backup"), changeAction("Collect telemetry", "collect"));
  } else {
    next = `Both backups are ready. Apply the harmless change pattern before ${formatDate(expires)}. CloudDR records its actual start time.`;
    if (labOperator) actions.append(changeAction("Apply harmless change pattern", "pattern", {},
      "Make harmless edits and renames to this run’s generated practice text files?"), changeAction("Collect telemetry", "collect"));
  }
  byId("practice-next").textContent = next;
  show("practice-actions", actions);
}

function renderFiles() {
  const old = sourceSelect.value;
  replaceOptions(sourceSelect, runState.files.map((file) => [file.name, file.name]), "Select a source file");
  sourceSelect.value = runState.files.some((file) => file.name === old) ? old : runState.files[0]?.name ?? "";
  editForm.hidden = !labOperator || Boolean(runState.onset);
  showSource();
}

function showSource() {
  const file = runState.files.find((item) => item.name === sourceSelect.value);
  show("practice-file", file ? previewCard(file) : make("p", "Choose a practice file.", "empty"));
}

function previewCard(file, checkTime = true) {
  const area = document.createDocumentFragment();
  area.append(pairs([["Size", `${file.size} bytes`], ["SHA-256", file.sha256],
    ...(checkTime ? [["Modified", formatDate(file.modified_at)]] : []),
    ...(file.version ? [["Object version", file.version], ["Matches manifest", file.verified]] : [])]),
  make("pre", file.content));
  return area;
}

function renderEvidence() {
  const { detection, decisions, alert } = runState;
  const result = document.createDocumentFragment();
  if (detection) {
    const observed = detection.files;
    const model = observed.model;
    result.append(pairs([["Scan time", formatDate(detection.observed_at)], ["Risk", readable(detection.risk_level)],
      ["Isolation Forest score", model?.score], ["Threshold", model?.threshold], ["Model flagged", model?.flagged]]),
    fileEvidenceRecord(observed));
    if (detection.changes) {
      const { edited, renamed, removed, added } = detection.changes;
      result.append(detailSection("Observed file names", pairs([["Content changed", edited],
        ["Renamed", renamed.map(([from, to]) => `${from} → ${to}`)], ["Added", added], ["Removed", removed]])));
    }
    if (alert && alert.ts >= detection.observed_at) {
      result.append(make("p", "CloudDR recorded a risk alert for this practice scan. Check the measured changes and model evidence before deciding what caused it.", "notice"));
    }
  } else {
    result.append(make("p", "No scan recorded for this practice run.", "empty"));
  }
  if (decisions[0]) {
    result.append(make("h3", "Latest Backup Agent decision"), backupDecisionRecord(decisions[0]));
  }
  show("practice-evidence", result);
}

function renderBackups() {
  const old = manifestSelect.value;
  replaceOptions(manifestSelect, runState.backups.map((backup, index) =>
    [backup.id, `${index ? "Later point" : "Earlier point"} · ${formatDate(backup.captured_at)}`]), "Select a backup");
  manifestSelect.value = runState.backups.some((item) => item.id === old) ? old : runState.backups[0]?.id ?? "";
  show("practice-backups", records(runState.backups, (backup) => pairs([
    ["Capture", backup.id === runState.backups[0].id ? "Earlier point" : "Later point"], ["Backup", backup.id],
    ["Captured", formatDate(backup.captured_at)], ["Provider", backup.provider], ["Status", readable(backup.status)],
  ]), "No backups recorded."));
}

function renderPracticePlan() {
  const { onset, incident, plans } = runState;
  const plan = plans[0];
  const result = document.createDocumentFragment();
  if (onset) result.append(pairs([["Actual practice change onset", formatDate(onset)], ["Recorded incident", incident?.id]]));
  if (!plan) {
    result.append(make("p", "No recovery assessment recorded.", "empty"));
  } else {
    const state = planDisplayState(plan);
    result.append(recordHeading("Practice recovery plan", state), make("p", plan.reason, "reason"), pairs([
      ["Plan", plan.id], ["Selected backup", plan.selected_backup_id], ["Isolated target", plan.target],
      ["Staged by", plan.stage_actor], ["Approved by", plan.approval?.actor], ["Restored by", plan.restore_actor],
      ["Approval expires", formatDate(plan.approval?.expires_at)],
    ]));
    const actions = make("div", null, "entry-actions");
    const scope = `Plan ${plan.id}\nBackup ${plan.selected_backup_id}\nTarget ${plan.target}`;
    if (labOperator && plan.state === "PLANNED" && plan.selected_backup_id) actions.append(changeAction("Stage and verify", "stage", { plan_id: plan.id }));
    if (labApprover && plan.stage_actor !== labActor && ["STAGED", "APPROVAL_EXPIRED"].includes(state)) {
      const label = state === "APPROVAL_EXPIRED" ? "Renew approval" : "Approve this plan";
      actions.append(changeAction(label, "approve", { plan_id: plan.id }, `${label} for this staged practice recovery?\n${scope}`));
    }
    if (labOperator && state === "APPROVED" && plan.approval.actor !== labActor) {
      actions.append(changeAction("Restore approved plan", "restore", { plan_id: plan.id }, `Restore this approved practice plan?\n${scope}`));
    }
    result.append(actions);
    const evidence = make("div");
    renderPlanDetails(evidence, plan);
    result.append(evidence);
  }
  show("practice-plan", result);
}

function comparePlanLabel(plan) {
  return `${readable(planDisplayState(plan))} · ${plan.id}`;
}

function refreshComparePlanLabels() {
  for (const option of compareForm.elements.plan.options) {
    const plan = runState.plans.find((item) => item.id === option.value);
    if (plan) option.textContent = comparePlanLabel(plan);
  }
}

async function loadManifest() {
  const serial = ++manifestRequest;
  const backupId = manifestSelect.value;
  const { file, plan } = compareForm.elements;
  const formerFile = file.value;
  const formerPlan = plan.value;
  if (!backupId) {
    show("practice-manifest", make("p", "Publish a backup to inspect its manifest.", "empty"));
    compareForm.hidden = true;
    return;
  }
  const info = await request(labUrl(`/manifest/${encodeURIComponent(backupId)}`));
  if (serial !== manifestRequest) return;
  const { manifest, version, object_prefix, manifest_key, verified_at_publication } = info;
  const evidence = document.createDocumentFragment();
  evidence.append(pairs([["Verified at publication and available", verified_at_publication],
    ["Manifest object version", version], ["Manifest object key", manifest_key], ["Backup object prefix", object_prefix],
    ["Files", manifest.files.length], ["Total size", `${manifest.size} bytes`]]));
  const table = make("table");
  const header = make("tr");
  for (const title of ["File", "Size", "SHA-256", "Object version"]) header.append(make("th", title));
  const head = make("thead");
  head.append(header);
  table.append(head);
  const body = make("tbody");
  for (const entry of manifest.files) {
    const row = make("tr");
    for (const value of [entry.path, entry.size, entry.sha256, entry.version]) row.append(make("td", value));
    body.append(row);
  }
  table.append(body);
  const wrapper = make("div", null, "table-wrap");
  wrapper.append(table);
  evidence.append(detailSection("Manifest file list and versions", wrapper));
  show("practice-manifest", evidence);
  compareForm.hidden = false;
  replaceOptions(file, manifest.files.map((item) => [item.path, item.path]), "Select a file");
  file.value = manifest.files.some((item) => item.path === formerFile) ? formerFile : manifest.files[0].path;
  const plans = runState.plans.filter((item) => item.selected_backup_id === backupId && ["STAGED", "APPROVED", "RESTORED"].includes(item.state));
  replaceOptions(plan, plans.map((item) => [item.id, comparePlanLabel(item)]), "Compare without a plan", true);
  plan.value = plans.some((item) => item.id === formerPlan) ? formerPlan : plans[0]?.id ?? "";
}

byId("practice-start").hidden = !labOperator;
byId("practice-start").addEventListener("click", () => labWork(async () => {
  const { run } = await request(labBase, "POST");
  await loadRuns(run.id);
}));
runSelect.addEventListener("change", () => labWork(() => loadState(true)));
sourceSelect.addEventListener("change", () => {
  showSource();
  const selected = runState.files.find((file) => file.name === sourceSelect.value);
  if (selected?.name.startsWith("student-")) {
    editForm.elements.name.value = selected.name;
    editForm.elements.content.value = selected.content;
    editForm.dataset.ownedName = selected.name;
    editForm.dataset.digest = selected.sha256;
  }
});
editForm.addEventListener("submit", (event) => {
  event.preventDefault();
  labWork(async () => {
    const { name, content } = Object.fromEntries(new FormData(editForm));
    const expected = name === editForm.dataset.ownedName ? editForm.dataset.digest : null;
    await request(labUrl("/edit"), "POST", { name, content, expected });
    await loadState();
    sourceSelect.value = name;
    sourceSelect.dispatchEvent(new Event("change"));
    inform("Practice file saved. Collect telemetry to measure the change.");
  });
});
manifestSelect.addEventListener("change", () => {
  show("practice-comparison", document.createDocumentFragment());
  loadManifest().catch((error) => inform(error.message, true));
});
compareForm.addEventListener("submit", (event) => {
  event.preventDefault();
  labWork(async () => {
    const { file, plan } = Object.fromEntries(new FormData(compareForm));
    const result = await request(labUrl("/compare"), "POST", { name: file, backup_id: manifestSelect.value, plan_id: plan || null });
    const comparison = make("div", null, "panel-grid");
    for (const [key, label] of [["source", "Current source"], ["backup", "Verified backup version"],
      ["stage", "Verified staged file"], ["restored", "Verified restored file"]]) {
      const section = make("section", null, "panel");
      section.append(make("h3", label), result[key] ? previewCard(result[key], key !== "backup") : make("p", "This file is not present in that copy.", "empty"));
      comparison.append(section);
    }
    const summary = result.backup && result.restored && result.backup.sha256 === result.restored.sha256
      ? "The restored bytes match the exact backup version." : "Review which copies match by comparing their SHA-256 values.";
    const area = document.createDocumentFragment();
    area.append(make("p", summary, "notice"), comparison);
    show("practice-comparison", area);
  });
});
refresh.addEventListener("click", () => labWork(() => loadRuns()));
labWork(() => loadRuns());
