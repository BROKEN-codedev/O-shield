"use strict";

const DEFAULT_SCENARIO = "needs-attention";
const HARDENED_SCENARIO = "hardened";
const STATUS_LABELS = new Map([
  ["misconfiguration", "Misconfiguration"],
  ["potential_weakness", "Potential weakness"],
  ["passed", "Passed"],
  ["inconclusive", "Inconclusive"],
  ["informational", "Informational"],
  ["not_applicable", "Not applicable"],
]);
const SEVERITY_LABELS = new Map([
  ["critical", "Critical"],
  ["high", "High"],
  ["medium", "Medium"],
  ["low", "Low"],
  ["info", "Info"],
]);

const byId = (id) => document.getElementById(id);
const scenarioSelect = byId("scenario-select");
const scanButton = byId("scan-button");
const retryButton = byId("retry-button");
const compareButton = byId("compare-button");
const downloadButton = byId("download-button");
const statusFilter = byId("status-filter");
const feedback = byId("feedback");
const state = { scenarios: [], report: null, pending: false };

async function request(path, body) {
  const options = { headers: { Accept: "application/json" } };
  if (body !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (!response.ok) {
    throw new Error("Fixture API request failed.");
  }
  return response.json();
}

function notify(message, isError = false) {
  feedback.textContent = message;
  feedback.classList.toggle("feedback-error", isError);
}

function selectedScenario() {
  return state.scenarios.find((scenario) => scenario.id === scenarioSelect.value);
}

function updateControls() {
  const selected = selectedScenario();
  const current = state.report?.scenario;
  const hasHardened = state.scenarios.some((scenario) => scenario.id === HARDENED_SCENARIO);
  scenarioSelect.disabled = state.pending || state.scenarios.length === 0;
  scanButton.disabled = state.pending || !selected;
  scanButton.textContent = selected && selected.id === current?.id ? "Rescan" : "Run scan";
  retryButton.disabled = state.pending;
  downloadButton.disabled = !current;
  compareButton.hidden = !hasHardened || current?.id === HARDENED_SCENARIO;
  compareButton.disabled = state.pending || !current;
}

async function loadScenarios() {
  state.pending = true;
  retryButton.hidden = true;
  updateControls();
  notify("Loading fixture scenarios…");
  try {
    state.scenarios = await request("/api/scenarios");
    scenarioSelect.replaceChildren(...state.scenarios.map(({ title, id }) => new Option(title, id)));
    if (state.scenarios.some((scenario) => scenario.id === DEFAULT_SCENARIO)) {
      scenarioSelect.value = DEFAULT_SCENARIO;
    }
    byId("scenario-description").textContent = selectedScenario()?.description || "No scenarios are available.";
    notify("");
  } catch {
    state.scenarios = [];
    retryButton.hidden = false;
    byId("scenario-description").textContent = "Fixture scenarios could not be loaded.";
    notify("Retry loading to reconnect to the fixture API.", true);
  } finally {
    state.pending = false;
    updateControls();
  }
  if (selectedScenario()) {
    await runScan();
  }
}

async function runScan() {
  const scenario = selectedScenario();
  if (state.pending || !scenario) {
    return;
  }
  const restoreScanFocus = document.activeElement === scanButton;
  state.pending = true;
  updateControls();
  notify("Running fixture scan…");
  try {
    state.report = await request("/api/scans", { scenario_id: scenario.id });
    statusFilter.value = "";
    byId("comparison").hidden = true;
    renderReport();
    notify("Fixture scan complete.");
  } catch {
    notify("The fixture scan could not be completed. Try running it again.", true);
  } finally {
    state.pending = false;
    updateControls();
    if (restoreScanFocus && document.activeElement === document.body) {
      scanButton.focus();
    }
  }
}

function renderReport() {
  const { scenario, score, findings } = state.report;
  byId("report-title").textContent = scenario.title;
  byId("report-description").textContent = scenario.description;

  const scoreAvailable = score.value !== null;
  byId("score-value").textContent = scoreAvailable ? score.value : "—";
  byId("score-scale").hidden = !scoreAvailable;
  byId("score-meter").hidden = !scoreAvailable;
  byId("score-meter").value = scoreAvailable ? score.value : 0;
  byId("score-note").textContent = scoreAvailable
    ? "Passed checks as a share of applicable checks."
    : "No applicable checks were assessed.";

  const coverage = score.total > 0 ? score.coverage : null;
  byId("coverage-value").textContent = coverage === null ? "—" : `${coverage}%`;
  byId("coverage-meter").hidden = coverage === null;
  byId("coverage-meter").value = coverage ?? 0;
  byId("coverage-note").textContent = `${score.assessed} of ${score.total} applicable checks assessed.`;

  const misconfigurations = findings.filter(({ status }) => status === "misconfiguration").length;
  const weaknesses = findings.filter(({ status }) => status === "potential_weakness").length;
  byId("attention-value").textContent = misconfigurations + weaknesses;
  byId("attention-note").textContent = `${misconfigurations} misconfiguration${misconfigurations === 1 ? "" : "s"} · ${weaknesses} potential weakness${weaknesses === 1 ? "" : "es"}`;
  byId("report").hidden = false;
  byId("findings-section").hidden = false;
  renderFindings();
}

function createNode(tagName, text, className) {
  const node = document.createElement(tagName);
  if (text !== undefined) {
    node.textContent = text;
  }
  if (className) {
    node.className = className;
  }
  return node;
}

function makeBadge(labels, value, prefix) {
  const label = labels.get(value);
  const badge = createNode("span", undefined, label ? `badge ${value}` : "badge");
  badge.append(createNode("span", `${prefix} `, "sr-only"), label || "Unknown");
  return badge;
}

function makeDetail(label, value) {
  const detail = createNode("p");
  detail.append(createNode("strong", `${label} — `), value);
  return detail;
}

function getReference(value) {
  if (!value) {
    return null;
  }
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && !url.username && !url.password) {
      const link = createNode("a", "Reference");
      link.href = url.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      return link;
    }
  } catch {
    return null;
  }
  return null;
}

function makeFinding(finding) {
  const details = createNode("details", undefined, "finding");
  const summary = createNode("summary");
  const title = createNode("span", undefined, "finding-title");
  title.append(
    createNode("strong", finding.title),
    createNode("span", finding.category, "finding-category"),
  );
  summary.append(
    title,
    makeBadge(SEVERITY_LABELS, finding.severity, "Severity"),
    makeBadge(STATUS_LABELS, finding.status, "Status"),
  );

  const body = createNode("div", undefined, "finding-body");
  body.append(createNode("p", finding.description), makeDetail("Evidence", finding.evidence));
  if (finding.remediation) {
    body.append(makeDetail("Remediation", finding.remediation));
  }
  const reference = getReference(finding.reference);
  if (reference) {
    body.append(reference);
  }
  details.append(summary, body);
  return details;
}

function renderFindings() {
  const findings = state.report.findings;
  const selectedStatus = statusFilter.value;
  const matching = findings.filter((finding) => !selectedStatus || finding.status === selectedStatus);
  byId("findings").replaceChildren(...matching.map(makeFinding));
  byId("finding-count").textContent = `Showing ${matching.length} of ${findings.length} checks.`;
  byId("empty-findings").hidden = matching.length !== 0;
}

function scoreText({ score }) {
  return score.value === null ? "Score unavailable" : `${score.value} / 100`;
}

function comparisonStatus(value) {
  return value === null ? "Not in report" : STATUS_LABELS.get(value) || "Unknown";
}

function renderComparison({ before, after, changes }) {
  byId("before-name").textContent = before.scenario.title;
  byId("before-score").textContent = scoreText(before);
  byId("after-name").textContent = after.scenario.title;
  byId("after-score").textContent = scoreText(after);
  byId("comparison-summary").textContent = changes.length
    ? `${changes.length} finding status${changes.length === 1 ? " changed." : "es changed."}`
    : "No finding statuses changed.";
  const entries = changes.map((change) => {
    const item = createNode("li");
    const transition = `${comparisonStatus(change.before_status)} → ${comparisonStatus(change.after_status)}`;
    item.append(createNode("strong", change.title), createNode("span", transition));
    return item;
  });
  byId("comparison-changes").replaceChildren(...entries);
  byId("comparison").hidden = false;
  byId("comparison-title").focus();
}

async function compareScenarios() {
  if (state.pending || !state.report) {
    return;
  }
  state.pending = true;
  updateControls();
  notify("Comparing fixture scenarios…");
  try {
    const comparison = await request("/api/comparisons", {
      before_id: state.report.scenario.id,
      after_id: HARDENED_SCENARIO,
    });
    renderComparison(comparison);
    notify("Fixture comparison ready.");
  } catch {
    notify("The fixture comparison could not be completed. Try again.", true);
  } finally {
    state.pending = false;
    updateControls();
    if (document.activeElement === document.body) {
      compareButton.focus();
    }
  }
}

function downloadReport() {
  if (!state.report) {
    return;
  }
  const json = JSON.stringify(state.report, null, 2);
  const file = new Blob([json], { type: "application/json" });
  const url = URL.createObjectURL(file);
  const link = createNode("a");
  const scenario = state.report.scenario.id.replace(/[^a-z0-9-]/gi, "");
  link.download = `o-shield-${scenario}.json`;
  link.href = url;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

byId("scan-form").addEventListener("submit", (event) => {
  event.preventDefault();
  void runScan();
});
scenarioSelect.addEventListener("change", () => {
  byId("scenario-description").textContent = selectedScenario()?.description || "";
  updateControls();
});
retryButton.addEventListener("click", loadScenarios);
compareButton.addEventListener("click", compareScenarios);
downloadButton.addEventListener("click", downloadReport);
statusFilter.addEventListener("change", renderFindings);
byId("close-comparison").addEventListener("click", () => {
  byId("comparison").hidden = true;
  compareButton.focus();
});

void loadScenarios();
