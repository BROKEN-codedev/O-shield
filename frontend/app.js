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
const CHANGE_LABELS = new Map([
  ["fixed", "Fixed"],
  ["regressed", "Regressed"],
  ["newly_assessed", "Newly assessed"],
  ["no_longer_assessed", "No longer assessed"],
  ["other", "Other change"],
]);
const OBSERVATION_TIME = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "medium",
  timeZone: "UTC",
});

const byId = (id) => document.getElementById(id);
const scenarioSelect = byId("scenario-select");
const scanButton = byId("scan-button");
const retryButton = byId("retry-button");
const compareButton = byId("compare-button");
const downloadButton = byId("download-button");
const statusFilter = byId("status-filter");
const feedback = byId("feedback");
const state = { scenarios: [], report: null, reportStale: false, pending: false };

class FixtureRequestError extends Error {
  constructor(status, retryAfter = null) {
    super("Fixture API request failed.");
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

async function request(path, body) {
  const options = { headers: { Accept: "application/json" } };
  if (body !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  return withFixtureDeadline(async (signal) => {
    let response;
    try {
      response = await fetch(path, { ...options, signal });
    } catch {
      throw new FixtureRequestError(0);
    }
    if (!response.ok) {
      throw new FixtureRequestError(response.status, response.headers.get("Retry-After"));
    }
    return response.json();
  });
}

function retryDelay(header) {
  const value = header?.trim() || "";
  if (/^[0-9]+$/.test(value)) {
    const seconds = Number(value);
    return Number.isSafeInteger(seconds) ? seconds : null;
  }
  const deadline = value.includes(":") ? Date.parse(value) : NaN;
  return Number.isFinite(deadline) ? Math.max(0, Math.ceil((deadline - Date.now()) / 1000)) : null;
}

function fixtureErrorMessage(error, fallback) {
  if (error instanceof FixtureTimeoutError) {
    return error.message;
  }
  if (error instanceof FixtureRequestError) {
    if (error.status === 429) {
      const seconds = retryDelay(error.retryAfter);
      if (seconds === null) {
        return "Too many fixture requests. Wait a moment before trying again.";
      }
      if (seconds === 0) {
        return "Too many fixture requests. You can try again now.";
      }
      const unit = seconds === 1 ? "second" : "seconds";
      return `Too many fixture requests. Wait ${seconds} ${unit} before trying again.`;
    }
    if ([400, 404, 413, 415, 422].includes(error.status)) {
      return "The fixture request was invalid. Select a scenario and try again, or reload to refresh the list.";
    }
    if (error.status === 0) {
      return "Could not connect to the local fixture service. Make sure O-Shield is running, then try again.";
    }
  }
  return fallback;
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
  downloadButton.textContent = state.reportStale ? "Download last successful JSON" : "Download JSON";
  const freshness = byId("report-freshness");
  freshness.hidden = !state.reportStale;
  freshness.textContent = state.reportStale ? `Showing the last successful report for ${current.title}.` : "";
  compareButton.hidden = !hasHardened || current?.id === HARDENED_SCENARIO;
  compareButton.disabled = state.pending || !current;
}

function isFinding(finding) {
  if (!finding) {
    return false;
  }
  const fields = ["id", "title", "category", "description", "severity", "status", "evidence", "reference"];
  return fields.every((field) => typeof finding[field] === "string")
    && (finding.remediation === null || typeof finding.remediation === "string");
}

function isReportFor(report, scenarioId) {
  const score = report?.score;
  return report?.scenario?.id === scenarioId
    && typeof report.scenario.title === "string"
    && typeof report.scenario.description === "string"
    && report.observation_mode === "fixture"
    && report.schema_version === "1.0"
    && typeof report.observed_at === "string"
    && Number.isFinite(Date.parse(report.observed_at))
    && score
    && (score.value === null || Number.isFinite(score.value))
    && [score.assessed, score.total, score.coverage].every(Number.isFinite)
    && Array.isArray(report.findings)
    && report.findings.every(isFinding);
}

async function loadScenarios() {
  const restoreRetryFocus = document.activeElement === retryButton;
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
  } catch (error) {
    state.scenarios = [];
    retryButton.hidden = false;
    byId("scenario-description").textContent = "Fixture scenarios could not be loaded.";
    notify(error instanceof FixtureTimeoutError
      ? "Loading fixture scenarios timed out. Select Retry loading to try again."
      : "Retry loading to reconnect to the fixture API.", true);
  } finally {
    state.pending = false;
    updateControls();
    if (restoreRetryFocus && !retryButton.hidden && document.activeElement === document.body) {
      retryButton.focus();
    }
  }
  if (selectedScenario()) {
    await runScan();
    if (restoreRetryFocus && document.activeElement === document.body) {
      scanButton.focus();
    }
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
    const report = await request("/api/scans", { scenario_id: scenario.id });
    if (!isReportFor(report, scenario.id)) {
      throw new Error("Fixture API returned an invalid scan report.");
    }
    statusFilter.value = "";
    byId("comparison").hidden = true;
    renderReport(report);
    state.report = report;
    state.reportStale = false;
    notify("Fixture scan complete.");
  } catch (error) {
    state.reportStale = Boolean(state.report);
    const retained = state.reportStale ? " The last successful report is still available." : "";
    const message = fixtureErrorMessage(error, "The fixture scan could not be completed. Try running it again.");
    notify(message + retained, true);
  } finally {
    state.pending = false;
    updateControls();
    if (restoreScanFocus && document.activeElement === document.body) {
      scanButton.focus();
    }
  }
}

function renderReport(report) {
  const { scenario, score, findings, observed_at: observation, schema_version: schemaVersion } = report;
  byId("report-title").textContent = scenario.title;
  byId("report-description").textContent = scenario.description;
  const time = byId("report-observed-at");
  time.dateTime = observation;
  time.textContent = `${OBSERVATION_TIME.format(new Date(observation))} UTC`;
  byId("report-schema-version").textContent = schemaVersion;
  byId("report-metadata").hidden = false;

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
  byId("coverage-note").textContent = coverageText(score);

  const misconfigurations = findings.filter(({ status }) => status === "misconfiguration").length;
  const weaknesses = findings.filter(({ status }) => status === "potential_weakness").length;
  byId("attention-value").textContent = misconfigurations + weaknesses;
  byId("attention-note").textContent = `${misconfigurations} misconfiguration${misconfigurations === 1 ? "" : "s"} · ${weaknesses} potential weakness${weaknesses === 1 ? "" : "es"}`;
  byId("report").hidden = false;
  byId("findings-section").hidden = false;
  renderFindings(findings);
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

function renderFindings(findings) {
  const selectedStatus = statusFilter.value;
  const matching = findings.filter((finding) => !selectedStatus || finding.status === selectedStatus);
  byId("findings").replaceChildren(...matching.map(makeFinding));
  byId("finding-count").textContent = `Showing ${matching.length} of ${findings.length} checks.`;
  byId("empty-findings").hidden = matching.length !== 0;
}

function scoreText({ score }) {
  return score.value === null ? "Score unavailable" : `${score.value} / 100`;
}

function coverageText({ assessed, total }) {
  return `${assessed} of ${total} applicable checks assessed.`;
}

function comparisonStatus(value) {
  return value === null ? "Not in report" : STATUS_LABELS.get(value) || "Unknown";
}

function renderComparison({ before, after, changes }) {
  byId("before-name").textContent = before.scenario.title;
  byId("before-score").textContent = scoreText(before);
  byId("before-coverage").textContent = coverageText(before.score);
  byId("after-name").textContent = after.scenario.title;
  byId("after-score").textContent = scoreText(after);
  byId("after-coverage").textContent = coverageText(after.score);
  byId("comparison-summary").textContent = changes.length
    ? `${changes.length} finding status${changes.length === 1 ? " changed." : "es changed."}`
    : "No finding statuses changed.";
  const entries = changes.map((change) => {
    const item = createNode("li");
    const transition = `${comparisonStatus(change.before_status)} → ${comparisonStatus(change.after_status)}`;
    const changeDetails = createNode("span", undefined, "change-details");
    const kind = CHANGE_LABELS.has(change.kind) ? change.kind : "other";
    changeDetails.append(makeBadge(CHANGE_LABELS, kind, "Change"), createNode("span", transition));
    item.append(createNode("strong", change.title), changeDetails);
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
  } catch (error) {
    notify(fixtureErrorMessage(error, "The fixture comparison could not be completed. Try again."), true);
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
  const freshness = state.reportStale ? "-last-successful" : "";
  link.download = `o-shield-${scenario}${freshness}.json`;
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
statusFilter.addEventListener("change", () => renderFindings(state.report.findings));
byId("close-comparison").addEventListener("click", () => {
  byId("comparison").hidden = true;
  compareButton.focus();
});

void loadScenarios();
