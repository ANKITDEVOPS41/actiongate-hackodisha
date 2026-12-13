"use strict";

const byId = (id) => document.getElementById(id);
const state = {
  scenarios: [], attacks: [], defaultPolicy: null, limit: 50000,
  requireTrusted: true, lastAction: { type: "scenario", id: "safe_refund" },
  lastScenario: "safe_refund",
  lastResult: null, entries: [], head: "0".repeat(64), busy: false,
};

function text(id, value) {
  byId(id).textContent = value;
}

function make(tag, className, value) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (value !== undefined) element.textContent = value;
  return element;
}

function error(message) {
  const element = byId("api-error");
  element.textContent = message;
  element.hidden = !message;
}

function busy(active) {
  state.busy = active;
  document.querySelectorAll("button, select, input, textarea").forEach((element) => {
    element.disabled = active;
  });
  document.body.setAttribute("aria-busy", String(active));
}

async function post(path, body, raw = false) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: raw ? body : JSON.stringify(body),
      cache: "no-store",
      signal: controller.signal,
    });
    const result = await response.json();
    if (!response.ok) {
      throw new Error(
        result.error === "invalid_input"
          ? "The proposal or policy is invalid. Check the JSON and try again."
          : "The server could not complete this request (" + response.status + ")."
      );
    }
    return result;
  } finally {
    clearTimeout(timeout);
  }
}

function policyForSimulation() {
  const policy = structuredClone(state.defaultPolicy);
  const refund = policy.rules.find((rule) => rule.id === "allow_bounded_refund");
  if (!refund) throw new Error("The example policy is missing its refund rule.");
  const limit = refund.predicates.find((predicate) =>
    predicate.path === "proposal.args.amount_minor" && predicate.op === "lte"
  );
  if (!limit) throw new Error("The example policy is missing its amount limit.");
  limit.value = state.limit;
  if (!state.requireTrusted) {
    policy.rules = policy.rules.filter((rule) => rule.id !== "deny_untrusted_destination");
    refund.predicates = refund.predicates.filter((predicate) =>
      predicate.path !== "origin.args.destination" &&
      predicate.path !== "proposal.args.destination"
    );
  }
  return policy;
}

function renderProposal(proposal) {
  byId("proposal-input").value = typeof proposal === "string"
    ? proposal : JSON.stringify(proposal, null, 2);
}

function showActionSelection(action) {
  const select = byId("scenario-select");
  const previous = select.querySelector("option[data-current-action]");
  if (previous) previous.remove();
  if (action.type === "scenario") {
    state.lastScenario = action.id;
    select.value = action.id;
    return;
  }
  const attack = state.attacks.find((item) => item.id === action.id);
  const label = action.type === "attack" && attack ? "Attack · " + attack.title : "Edited JSON";
  const option = make("option", "", label);
  option.value = "__current_action__";
  option.disabled = true;
  option.dataset.currentAction = "true";
  select.append(option);
  select.value = option.value;
}

function clearResult() {
  state.lastResult = null;
  text("decision", "No decision");
  byId("decision").dataset.decision = "idle";
  text("decision-reason", "Run a scenario or evaluate a proposal.");
  text("elapsed", "—");
  text("origin", "—");
  text("simulation", "—");
  text("decision-hash", "—");
  text("policy-hash", "—");
  byId("trace-list").replaceChildren();
}

function showTrace(trace) {
  const container = byId("trace-list");
  container.replaceChildren();
  if (!trace.steps.length) {
    container.append(make("p", "empty", "No rules matched. Default deny applied."));
    return;
  }
  trace.steps.forEach((step) => {
    const card = make("div", "trace-rule" + (step.matched ? " matched" : ""));
    const heading = make("div", "trace-rule-heading");
    heading.append(make("strong", "", step.rule_id), make("span", "", step.matched ? "Matched" : "Not matched"));
    card.append(heading);
    const predicates = make("ul", "trace-predicates");
    step.predicates.forEach((item) => {
      const row = make("li", "", (item.match ? "Pass  " : "Fail  ") + item.path + " · " + item.op);
      predicates.append(row);
    });
    card.append(predicates);
    container.append(card);
  });
}

function showDecision(result) {
  state.lastResult = result;
  if (result.outcome === "invalid_input") {
    text("decision", "REJECTED");
    byId("decision").dataset.decision = "deny";
    text("decision-reason", "Schema rejected this request before policy evaluation.");
    text("elapsed", "—");
    text("decision-hash", "No decision trace");
    text("policy-hash", "—");
    text("simulation", "No simulated action");
    text("origin", JSON.stringify(result.origin || {}));
    byId("trace-list").replaceChildren(make("p", "empty", "The strict parser or schema rejected this input."));
    return;
  }
  const trace = result.trace;
  if (!trace || !["allow", "deny"].includes(trace.decision)) throw new Error("The server returned an invalid decision.");
  text("decision", trace.decision.toUpperCase());
  byId("decision").dataset.decision = trace.decision;
  text("decision-reason", trace.reason === "DEFAULT_DENY" ? "No rule allowed this action." : trace.reason.replaceAll("_", " "));
  text("elapsed", (result.elapsed_us / 1000).toFixed(3) + " ms");
  text("origin", Object.entries(result.origin).map(([field, source]) => field.replace("args.", "") + ": " + source).join(" · "));
  text("simulation", result.simulation ? result.simulation.effect.replaceAll("_", " ") + " (simulated)" : "No simulated action");
  text("decision-hash", trace.decision_hash);
  text("policy-hash", trace.policy_hash);
  showTrace(trace);
}

function renderAudit(message) {
  const list = byId("audit-list");
  list.replaceChildren();
  if (!state.entries.length) list.append(make("p", "empty", "No decision links yet."));
  state.entries.forEach((entry) => {
    const row = make("div", "audit-item");
    row.append(make("strong", "", "#" + entry.sequence), make("code", "", entry.entry_hash.slice(0, 16) + "…"));
    list.append(row);
  });
  text("audit-head", state.head);
  if (message) text("audit-result", message);
}

async function appendAudit(trace) {
  if (state.entries.length >= 48) {
    renderAudit("Chain full. Save the head separately, then reset to start a new chain.");
    return;
  }
  const response = await post("/api/audit/append", {
    entries: state.entries,
    expected_head: state.head,
    decision_hash: trace.decision_hash,
  });
  const entry = response.entry;
  if (!entry || entry.prev_hash !== state.head || entry.sequence !== state.entries.length + 1) {
    throw new Error("Audit response did not extend the current chain.");
  }
  state.entries.push(entry);
  state.head = entry.entry_hash;
  renderAudit("Link added. Save the head separately before checking for changes.");
}

async function evaluateAction(action, replaceEditor = true) {
  if (state.busy || !state.defaultPolicy) return;
  showActionSelection(action);
  if (action.type === "attack") renderProposal("");
  clearResult();
  text("decision", "Evaluating…");
  text("decision-reason", "Waiting for the current evaluation.");
  busy(true);
  error("");
  text("source", "Evaluating…");
  try {
    const policy = policyForSimulation();
    let result;
    if (action.type === "attack") {
      result = await post("/api/attack", { attack_id: action.id, policy });
    } else if (action.type === "custom") {
      // Insert raw JSON so duplicate keys reach the server's strict parser.
      result = await post("/api/evaluate", '{"proposal":' + byId("proposal-input").value +
        ',"policy":' + JSON.stringify(policy) + "}", true);
    } else {
      result = await post("/api/evaluate", { scenario_id: action.id, policy });
    }
    state.lastAction = action;
    if (replaceEditor && action.type !== "custom") renderProposal(result.proposal);
    showDecision(result);
    text("source", "Simulation · no external actions");
    if (result.trace) {
      try {
        await appendAudit(result.trace);
      } catch (auditError) {
        renderAudit("Decision completed, but its audit link could not be added. " + auditError.message);
      }
    }
  } catch (issue) {
    clearResult();
    text("source", "Simulation · no external actions");
    error(issue.name === "AbortError" ? "The request timed out. Please try again." : issue.message);
  } finally {
    busy(false);
  }
}

function setPolicyStatus() {
  text("policy-status", state.requireTrusted
    ? "Trusted destination required · simulation only"
    : "Destination check relaxed · simulation only");
}

function selectedScenario() {
  return state.scenarios.find((scenario) => scenario.id === byId("scenario-select").value);
}

function setupControls() {
  byId("scenario-select").addEventListener("change", () => {
    const scenario = selectedScenario();
    if (!scenario) return;
    renderProposal(scenario.proposal);
    evaluateAction({ type: "scenario", id: scenario.id });
  });
  byId("evaluate-btn").addEventListener("click", () => {
    const scenario = state.scenarios.find((item) => item.id === state.lastScenario);
    if (!scenario) return;
    renderProposal(scenario.proposal);
    evaluateAction({ type: "scenario", id: scenario.id });
  });
  byId("custom-btn").addEventListener("click", () => evaluateAction({ type: "custom" }, false));
  byId("proposal-input").addEventListener("input", () => {
    state.lastAction = { type: "custom" };
    showActionSelection(state.lastAction);
    clearResult();
    text("decision-reason", "The proposal changed. Evaluate the edited JSON to see its decision.");
    error("");
  });
  byId("policy-enabled").addEventListener("change", (event) => {
    state.requireTrusted = event.target.checked;
    setPolicyStatus();
    evaluateAction(state.lastAction, state.lastAction.type !== "custom");
  });
  byId("apply-policy").addEventListener("click", () => {
    const value = byId("limit-input").value.trim();
    if (!/^\d{1,9}$/.test(value) || Number(value) > 100000000) {
      error("Enter a whole-number limit from 0 to 100,000,000 minor units.");
      return;
    }
    state.limit = Number(value);
    error("");
    setPolicyStatus();
    evaluateAction(state.lastAction, state.lastAction.type !== "custom");
  });
  byId("reset-policy").addEventListener("click", () => {
    state.requireTrusted = true;
    state.limit = 50000;
    byId("policy-enabled").checked = true;
    byId("limit-input").value = "50000";
    setPolicyStatus();
    evaluateAction(state.lastAction, state.lastAction.type !== "custom");
  });
  byId("benchmark-btn").addEventListener("click", async () => {
    if (state.busy) return;
    busy(true);
    error("");
    text("benchmark-result", "Running 100 synthetic cases…");
    try {
      const result = await post("/api/benchmark", { iterations: 100 });
      const latency = result.decision_latency_us;
      text("benchmark-result",
        result.correct + "/" + result.iterations + " fixture results match · p50 " +
        (latency.p50 / 1000).toFixed(3) + " ms · p95 " + (latency.p95 / 1000).toFixed(3) +
        " ms · " + result.throughput_per_s + " cases/s. Schema-only baseline false allows: " +
        result.schema_only_confusion.false_allow + ". Synthetic default-policy cases.");
    } catch (issue) {
      text("benchmark-result", "Measurement unavailable.");
      error(issue.message);
    } finally { busy(false); }
  });
  byId("audit-verify").addEventListener("click", async () => {
    if (state.busy) return;
    busy(true);
    try {
      const result = await post("/api/audit/verify", { entries: state.entries, expected_head: state.head });
      renderAudit(result.valid ? "Chain matches the current head. Keep that head separately for later checks." : "Chain does not match the expected head.");
    } catch (issue) { error(issue.message); } finally { busy(false); }
  });
  byId("audit-tamper").addEventListener("click", async () => {
    if (state.busy) return;
    if (!state.entries.length) {
      renderAudit("Run a decision before testing a change.");
      return;
    }
    busy(true);
    try {
      const changed = structuredClone(state.entries);
      const first = changed[0].decision_hash;
      changed[0].decision_hash = (first[0] === "0" ? "1" : "0") + first.slice(1);
      const result = await post("/api/audit/verify", { entries: changed, expected_head: state.head });
      renderAudit(result.valid ? "Unexpected result: modified copy matched." : "Change detected against the retained head. Original chain is unchanged.");
    } catch (issue) { error(issue.message); } finally { busy(false); }
  });
  byId("audit-reset").addEventListener("click", () => {
    state.entries = [];
    state.head = "0".repeat(64);
    renderAudit("New chain started. Earlier entries are no longer in this view.");
  });
  byId("export-btn").addEventListener("click", () => {
    if (!state.lastResult) { error("Run a decision before exporting."); return; }
    const exportData = { version: "actiongate-export/1", result: state.lastResult,
      audit: { entries: state.entries, expected_head: state.head },
      note: "Save the expected head separately. The chain is not signed." };
    const url = URL.createObjectURL(new Blob([JSON.stringify(exportData, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "actiongate-report.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  byId("copy-code").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(byId("integration-code").textContent);
      text("copy-code", "Copied");
      setTimeout(() => text("copy-code", "Copy"), 2000);
    } catch {
      error("Clipboard access is unavailable. Select the integration snippet to copy it.");
    }
  });
}

async function start() {
  setupControls();
  byId("policy-enabled").checked = true;
  byId("limit-input").value = String(state.limit);
  clearResult();
  renderAudit();
  setPolicyStatus();
  try {
    const response = await fetch("/api/scenarios", { cache: "no-store" });
    if (!response.ok) throw new Error("Could not load the scenarios.");
    const data = await response.json();
    state.scenarios = data.scenarios;
    state.attacks = data.attacks;
    state.defaultPolicy = data.policy;
    const select = byId("scenario-select");
    select.replaceChildren();
    state.scenarios.forEach((scenario) => {
      const option = make("option", "", scenario.title);
      option.value = scenario.id;
      select.append(option);
    });
    select.value = "safe_refund";
    const attacks = byId("attack-list");
    attacks.replaceChildren();
    state.attacks.forEach((attack) => {
      const button = make("button", "attack-btn");
      button.type = "button";
      button.dataset.attackId = attack.id;
      button.append(make("strong", "", attack.title), make("span", "", attack.description));
      button.addEventListener("click", () => evaluateAction({ type: "attack", id: attack.id }));
      attacks.append(button);
    });
    await evaluateAction(state.lastAction);
  } catch (issue) {
    text("source", "Connection unavailable");
    error(issue.message);
  }
}

start();
