"use strict";

const operations = {
  health: { path: "/api/health", method: "GET" },
  scenarios: { path: "/api/scenarios", method: "GET" },
  scan: { path: "/api/scans", method: "POST", sample: { scenario_id: "needs-attention" } },
  compare: {
    path: "/api/comparisons",
    method: "POST",
    sample: { before_id: "needs-attention", after_id: "hardened" },
  },
};

const form = document.querySelector("#api-form");
const selector = document.querySelector("#operation");
const description = document.querySelector("#operation-description");
const editor = document.querySelector("#request-editor");
const payload = document.querySelector("#request-payload");
const button = document.querySelector("#send-request");
const responseStatus = document.querySelector("#response-status");
const responseBody = document.querySelector("#response-content");
let schema;
let selectionRevision = 0;

function showDescription() {
  const { path, method } = operations[selector.value];
  const operation = schema?.paths?.[path]?.[method.toLowerCase()];
  description.textContent = operation?.description || operation?.summary || "";
}

function selectOperation() {
  const operation = operations[selector.value];
  selectionRevision += 1;
  editor.hidden = !operation.sample;
  payload.value = operation.sample ? JSON.stringify(operation.sample, null, 2) : "";
  responseStatus.textContent = "";
  responseBody.textContent = "";
  showDescription();
}

selector.addEventListener("change", selectOperation);
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (button.disabled) {
    return;
  }
  const operation = operations[selector.value];
  const requestRevision = selectionRevision;
  const options = { method: operation.method };

  if (operation.sample) {
    try {
      options.body = JSON.stringify(JSON.parse(payload.value));
      options.headers = { "Content-Type": "application/json" };
    } catch {
      responseStatus.textContent = "Enter valid JSON.";
      responseBody.textContent = "";
      return;
    }
  }

  const restoreButtonFocus = document.activeElement === button;
  button.disabled = true;
  responseStatus.textContent = "Sending request…";
  responseBody.textContent = "";
  try {
    const { status, data } = await withFixtureDeadline(async (signal) => {
      const response = await fetch(operation.path, { ...options, signal });
      return { status: response.status, data: await response.json() };
    });
    if (requestRevision === selectionRevision) {
      responseStatus.textContent = `HTTP ${status}`;
      responseBody.textContent = JSON.stringify(data, null, 2);
    }
  } catch (error) {
    if (requestRevision === selectionRevision) {
      responseStatus.textContent = error instanceof FixtureTimeoutError
        ? error.message
        : "The local API response could not be read.";
    }
  } finally {
    button.disabled = false;
    if (restoreButtonFocus && document.activeElement === document.body) {
      button.focus();
    }
  }
});

selectOperation();
withFixtureDeadline(async (signal) => {
  const response = await fetch("/api/openapi.json", { signal });
  return response.ok ? response.json() : null;
})
  .then((document) => {
    schema = document;
    showDescription();
  })
  .catch(() => {});
