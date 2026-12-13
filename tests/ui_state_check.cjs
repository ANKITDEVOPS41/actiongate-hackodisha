const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

class Element {
  constructor() {
    this.children = [];
    this.dataset = {};
    this.listeners = {};
    this.value = "";
    this.textContent = "";
  }
  append(...children) {
    for (const child of children) {
      child.parent = this;
      this.children.push(child);
    }
  }
  replaceChildren(...children) { this.children = []; this.append(...children); }
  querySelector() { return this.children.find((child) => child.dataset.currentAction); }
  remove() { this.parent.children = this.parent.children.filter((item) => item !== this); }
  addEventListener(type, handler) { this.listeners[type] = handler; }
  setAttribute() {}
}

const elements = new Map();
const document = {
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, new Element());
    return elements.get(id);
  },
  createElement() { return new Element(); },
  querySelectorAll() { return []; },
  body: new Element(),
};
const context = vm.createContext({ document, structuredClone, setTimeout, clearTimeout });
let source = fs.readFileSync("static/app.js", "utf8");
source = source.replace(/\nstart\(\);\s*$/, "\n");
assert(!source.includes("\nstart();"));
vm.runInContext(source + "\nglobalThis.controller = {state, setupControls, evaluateAction};", context);
const { state, setupControls, evaluateAction } = context.controller;
state.defaultPolicy = {};
state.scenarios = [{ id: "safe_refund", title: "Approved refund", proposal: { destination: "original" } }];
state.attacks = [{ id: "duplicate_key", title: "Ambiguous JSON" }];
let finishRequest;
context.mockPost = () => new Promise((resolve) => { finishRequest = resolve; });
vm.runInContext("post = mockPost; appendAudit = async () => {}; policyForSimulation = () => ({});", context);
setupControls();

const valid = {
  proposal: { destination: "original" }, origin: {}, elapsed_us: 100,
  trace: { decision: "allow", reason: "allowed", decision_hash: "a", policy_hash: "b", steps: [] },
  simulation: null,
};
const select = document.getElementById("scenario-select");
const decision = document.getElementById("decision");
const editor = document.getElementById("proposal-input");
const hash = document.getElementById("decision-hash");

async function run() {
  let pending = evaluateAction({ type: "scenario", id: "safe_refund" });
  assert.equal(decision.textContent, "Evaluating…");
  finishRequest(valid);
  await pending;
  assert.equal(select.value, "safe_refund");
  assert.equal(decision.textContent, "ALLOW");

  pending = evaluateAction({ type: "attack", id: "duplicate_key" });
  assert.equal(select.children.at(-1).textContent, "Attack · Ambiguous JSON");
  assert.equal(decision.textContent, "Evaluating…");
  assert.equal(hash.textContent, "—");
  assert.equal(editor.value, "");
  finishRequest({ outcome: "invalid_input", proposal: "{duplicate}", origin: {} });
  await pending;
  assert.equal(decision.textContent, "REJECTED");
  assert.equal(select.children.at(-1).textContent, "Attack · Ambiguous JSON");

  document.getElementById("evaluate-btn").listeners.click();
  assert.equal(select.value, "safe_refund");
  assert.equal(decision.textContent, "Evaluating…");
  finishRequest(valid);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(decision.textContent, "ALLOW");

  editor.value = '{"changed":true}';
  editor.listeners.input();
  assert.equal(select.children.at(-1).textContent, "Edited JSON");
  assert.equal(decision.textContent, "No decision");
  assert.equal(hash.textContent, "—");
}

run().catch((error) => { console.error(error); process.exitCode = 1; });
