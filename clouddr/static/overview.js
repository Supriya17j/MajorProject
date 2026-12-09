"use strict";

const overviewRiskColors = {
  LOW: "green", MEDIUM: "amber", HIGH: "red", CRITICAL: "red",
};
const overviewPlanColors = { RESTORED: "green", FAILED: "red", BLOCKED: "amber", APPROVAL_EXPIRED: "amber" };
const overviewSeries = [
  { key: "cpu_percent", label: "CPU", color: "#1b4caa", dash: [] },
  { key: "memory_percent", label: "Memory", color: "#11705d", dash: [6, 3] },
  { key: "disk_percent", label: "Disk", color: "#97450e", dash: [2, 3] },
];
let overviewTrendObserver;

function isRecordedPercent(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 100;
}

function overviewBars(rows, maximum, emptyText) {
  if (!rows.length) return make("p", emptyText, "empty");
  const list = make("ul", null, "overview-bars");
  for (const { label, value, amount, note, color = "blue" } of rows) {
    const item = make("li");
    const header = make("div", null, "overview-bar-heading");
    header.append(make("span", label), make("strong", value));
    item.append(header);
    if (amount !== undefined) {
      const track = make("div", null, "overview-track");
      track.setAttribute("aria-hidden", "true");
      const fill = make("div", null, `overview-fill ${color}`);
      fill.style.width = `${100 * amount / maximum}%`;
      track.append(fill);
      item.append(track);
    }
    if (note) item.append(make("p", note, "hint"));
    list.append(item);
  }
  return list;
}

function drawOverviewTrend(canvas, samples) {
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  if (!width || !height) return;
  const scale = Math.min(devicePixelRatio || 1, 2);
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  ctx.scale(scale, scale);
  const left = 36, right = width - 8, top = 12, bottom = height - 12;
  const y = (value) => bottom - (bottom - top) * value / 100;
  const first = samples[0].time;
  const span = samples.at(-1).time - first;
  const x = (sample) => span ? left + (right - left) * (sample.time - first) / span : (left + right) / 2;
  ctx.font = "11px system-ui";
  ctx.textBaseline = "middle";
  for (const mark of [0, 25, 50, 75, 100]) {
    ctx.fillStyle = "#4b5d75";
    ctx.fillText(`${mark}%`, 0, y(mark));
    ctx.strokeStyle = "#d8e0ec";
    ctx.beginPath();
    ctx.moveTo(left, y(mark));
    ctx.lineTo(right, y(mark));
    ctx.stroke();
  }
  for (const { key, color, dash } of overviewSeries) {
    ctx.strokeStyle = ctx.fillStyle = color;
    ctx.lineWidth = 1.7;
    ctx.setLineDash(dash);
    ctx.beginPath();
    let connected = false;
    for (const sample of samples) {
      if (!isRecordedPercent(sample[key])) {
        connected = false;
        continue;
      }
      if (connected) ctx.lineTo(x(sample), y(sample[key]));
      else ctx.moveTo(x(sample), y(sample[key]));
      connected = true;
    }
    ctx.stroke();
    for (const sample of samples) {
      if (!isRecordedPercent(sample[key])) continue;
      ctx.beginPath();
      ctx.arc(x(sample), y(sample[key]), 2.4, 0, Math.PI * 2);
      ctx.fill();
    }
  }
}

function renderOverviewTrend(history, branch) {
  overviewTrendObserver?.disconnect();
  const samples = (history[branch] ?? []).map((sample) => ({
    ...sample, time: Date.parse(sample.observed_at),
  })).filter((sample) => Number.isFinite(sample.time)).sort((a, b) => a.time - b.time);
  if (!samples.some((sample) => overviewSeries.some(({ key }) => isRecordedPercent(sample[key])))) {
    show("overview-trend", make("p", "No host readings recorded for this branch.", "empty"));
    return;
  }

  const figure = make("figure", null, "overview-trend");
  const caption = make("figcaption", null, "overview-legend");
  for (const { label, color, dash } of overviewSeries) {
    const item = make("span", label);
    item.style.setProperty("--series-color", color);
    item.style.setProperty("--series-line", dash.length ? (dash[0] === 2 ? "dotted" : "dashed") : "solid");
    caption.append(item);
  }
  const canvas = make("canvas");
  canvas.setAttribute("aria-hidden", "true");
  const range = make("p", null, "overview-time-range hint");
  range.append(make("span", formatDate(samples[0].observed_at)));
  if (samples.length > 1) range.append(make("span", formatDate(samples.at(-1).observed_at)));
  const table = make("table");
  const header = table.createTHead().insertRow();
  for (const label of ["Recorded (IST)", ...overviewSeries.map(({ label }) => label)]) {
    const cell = make("th", label);
    cell.scope = "col";
    header.append(cell);
  }
  const body = table.createTBody();
  for (const sample of samples) {
    const row = body.insertRow();
    row.append(make("td", formatDate(sample.observed_at)), ...overviewSeries.map(({ key }) =>
      make("td", isRecordedPercent(sample[key]) ? formatNumber(sample[key], "%") : "—")));
  }
  figure.append(caption, canvas, range, detailSection(`Recorded values (${samples.length})`, table));
  show("overview-trend", figure);
  drawOverviewTrend(canvas, samples);
  overviewTrendObserver = new ResizeObserver(() => drawOverviewTrend(canvas, samples));
  overviewTrendObserver.observe(canvas);
}

function renderOverviewCharts(state) {
  const branches = state.branches ?? [];
  const readings = new Map((state.telemetry ?? []).map((row) => [row.branch, row]));
  const risk = branches.map((branch) => {
    const label = readable(branch);
    const reading = readings.get(branch);
    if (!reading) return { label, value: "No reading" };
    const score = reading.details?.risk_score;
    const level = reading.details?.risk_level;
    const freshness = reading.observed_status === "STALE" ? "Stale"
      : reading.observed_status === "OBSERVED" ? "Fresh at refresh" : "Age unclassified";
    return {
      label, value: isRecordedPercent(score) ? `${readable(level)} · ${score}/100` : "Score unavailable",
      amount: isRecordedPercent(score) ? score : undefined,
      note: `${freshness} · ${formatDate(reading.observed_at)}`, color: overviewRiskColors[level],
    };
  });
  show("overview-risk", overviewBars(risk, 100, "No branches configured."));

  const counts = state.overview?.backup_counts;
  const backups = counts ? branches.map((branch) => ({
    label: readable(branch), value: counts[branch], amount: counts[branch],
  })) : [];
  show("overview-backups", overviewBars(backups, Math.max(1, ...Object.values(counts ?? {})), "Backup totals unavailable."));

  const plans = state.plans ?? [];
  const statuses = new Map();
  for (const plan of plans) {
    const status = planDisplayState(plan);
    statuses.set(status, (statuses.get(status) ?? 0) + 1);
  }
  const outcomes = [...statuses].sort(([a], [b]) => {
    const priority = (status) => status === "RESTORED" ? 0 : status === "FAILED" ? 1 : 2;
    return priority(a) - priority(b) || a.localeCompare(b);
  }).map(([status, count]) => ({
    label: readable(status), value: count, amount: count, color: overviewPlanColors[status],
  }));
  show("overview-recovery", overviewBars(outcomes, plans.length, "No recovery plans recorded."));

  const history = state.overview?.telemetry ?? {};
  const selector = byId("overview-branch");
  replaceOptions(selector, branches.map((branch) => [branch, readable(branch)]), "Select a branch");
  if (!selector.value) selector.value = branches.find((branch) => history[branch]?.length) ?? branches[0] ?? "";
  selector.disabled = !branches.length;
  const limit = state.overview?.telemetry_limit;
  byId("overview-telemetry-note").textContent = limit
    ? `Up to ${limit} saved readings per branch, measured on the application host.`
    : "Saved host readings from branch collections.";
  selector.onchange = () => renderOverviewTrend(history, selector.value);
  renderOverviewTrend(history, selector.value);
}
