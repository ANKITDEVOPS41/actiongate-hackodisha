# HackOdisha 6.0 — Research and concept selection

Research snapshot taken 13 December 2026 at 02:22 IST. Local system clock and UTC agreed. At that moment 8 h 38 min remained until the requested 11:00 submission freeze and 9 h 38 min until the noon hacking-end assumption. Refresh the clock before each milestone.

## Phase 0 — Event and deadline

HackOdisha is an online hackathon. Its public pages describe teams of 1–5 and individual registration. The Open prize route exists, alongside named sponsor tracks. The public overview and exposed prize pages do not establish numbered mandatory problem statements or judging weights. The participant dashboard and organizer announcements may contain information unavailable on the public pages. [Overview](https://hackodisha-6a.devfolio.co/overview) [Prizes](https://hackodisha-6a.devfolio.co/prizes)

The live Devfolio schedule displayed 18:00 IST on 13 December as the event end, while the supplied brief says hacking ends at noon. The organizer's Day 2 timeline was not available in the static page response. Treat noon as the conservative working assumption and 11:00 as the submission freeze until the team confirms the actual upload lock. [Schedule](https://hackodisha-6a.devfolio.co/schedule) [Organizer](https://www.hackodisha.dev/)

The organizer and Devfolio display different Open prize figures. Check the team's actual prize cards; do not combine the listings. Sponsor use is optional in this recommendation and does not change the Open submission.

## Phase 1 — Three frontier walls

### 1. Agents can turn untrusted content into privileged actions

External pages, documents and tool outputs can carry instructions that redirect an agent. The operating problem is authorization across a trust boundary, including when an otherwise legitimate tool is used to leak information. OpenAI describes the prompt-injection threat and OWASP describes tool misuse within valid privileges. The opportunity is to mediate individual actions against an explicit, application-owned policy and show the decision trace. [OpenAI](https://openai.com/index/designing-agents-to-resist-prompt-injection/) [OWASP ASI02](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/)

The enabling change is growing adoption of tool-using agents and the availability of standard function-call interfaces. Enterprise spending potential is plausible, but this research does not establish a market size or proprietary moat. Cloudflare already filters model traffic and OPA documents checks for agent tool calls. ActionGate's proposed differentiation is an inspectable workflow with concrete scope, provenance and budget controls, a challenge harness and a small adapter. It must demonstrate integration value against those existing capabilities. [Cloudflare AI Gateway guardrails](https://developers.cloudflare.com/ai-gateway/features/guardrails/) [OPA agent tool calling](https://www.openpolicyagent.org/docs/agent-tool-calling)

### 2. Hidden shared dependencies turn local failures into wide outages

A graph can look redundant while sharing a control plane, credential authority or upstream provider. Cloudflare's June 2025 outage shows a dependency failure affecting multiple products. Google describes a globally replicated policy change and error-handling failure in a separate incident. A bounded dependency graph and cut-set search could make an operator's assumptions challengeable, but the result is only as complete as the input graph. [Cloudflare incident report](https://blog.cloudflare.com/cloudflare-service-outage-june-12-2025/) [Google Cloud incident](https://status.cloud.google.com/incidents/ow5i3PPK96RduMcb1SsW)

Existing resilience engineering already includes progressive rollout and rollback. Graph visualization and cut-set enumeration are established methods, so novelty and market size must be tested with users. [Cloudflare progressive deployments](https://blog.cloudflare.com/code-orange-fail-small-complete/)

### 3. Media origin and identity are different trust problems

The FTC reports $3.5 billion in consumer-reported losses to imposter scams in 2025 across multiple channels. That number is US reporting and is not an estimate of AI-generated fraud. NIST surveys several synthetic-content transparency approaches and their limitations. An authenticated out-of-band challenge can make a claim checkable, provided a recipient already has a trusted channel or key. [FTC](https://www.ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025) [NIST](https://www.nist.gov/publications/reducing-risks-posed-synthetic-content-overview-technical-approaches-digital-content)

A signature demonstrates control of the signing identity or key under the system's assumptions. It does not establish the truth of a claim or independently prove a person's identity. Adoption, trusted enrollment and recovery create significant friction in a one-night build. [Sigstore threat model](https://docs.sigstore.dev/about/threat-model/)

## Phase 2 — Five cross-domain concepts

These are design proposals and the scores are reasoned estimates, not measured outcomes. No claim is made that the techniques are unprecedented.

1. **ActionGate — a reference monitor for agent actions.** Compiler-style typed capabilities meet a transaction state machine. An application supplies trusted intent, policy and proposed tool call separately. The engine rejects an unauthorized destination, changed amount, missing approval, or exceeded budget before a mediated callback is invoked. A judge edits a tool-call JSON and watches the decision and trace change. Adoption starts with a Python middleware wrapper around a real application's tool dispatcher. The key limitation is that an unwrapped or overprivileged side channel is outside enforcement.

2. **FaultMap — failure-domain graph meets minimal-cut analysis.** SRE dependency modeling meets graph search. The judge imports a dependency graph and removes a shared identity service. The engine enumerates bounded minimal cut sets and displays lost services. A CLI can analyze an exported topology on day one. Its answer depends on graph completeness, and it does not predict actual outage probabilities.

3. **CallBack — cryptographic challenge meets familiar callback habits.** A signed, expiring challenge and a pre-enrolled contact key provide a verifiable response to a suspicious call. The judge pairs a device and checks a live challenge. The architecture requires identity enrollment, key recovery and adoption before any identity assurance claim. A browser demo can prove signature mechanics, not authenticate arbitrary callers.

4. **DataFence — information-flow control meets structured data contracts.** Labels attached by a trusted application to fields flow through a typed transform graph. A policy blocks a destination when its permitted classification is lower than the propagated label. A judge loads JSON, tags a field and tries to export it. The SDK can enforce checks at instrumented boundaries. Automatic discovery of secrets and general-purpose language runtime taint tracking are out of scope.

5. **PulseTwin — control theory meets event-stream replay.** A bounded event log drives a deterministic incident model, and alternate mitigations are replayed side by side. A judge injects failure into a live event stream and sees recovery timing. Real operational adoption requires accurate event schemas and independently validated models. The short runway risks yielding an attractive simulator with little connection to a customer's system.

## Seven-role adversarial review

These are analytical perspectives, not statements from the named organizations or their employees.

| Perspective | ActionGate | FaultMap | CallBack | DataFence | PulseTwin |
|---|---|---|---|---|---|
| Compute architect | Small CPU-bound checks, profile before latency claims | Cut-set enumeration grows exponentially | Crypto inexpensive, pairing dominates experience | Label propagation tractable on bounded graphs | Event throughput depends on storage and rendering |
| Mission-critical lead | Fail closed and isolate the actual dispatcher | Incomplete topology can hide the critical path | Lost key and unenrolled contact undermine availability | Unlabeled flows and bypasses break the property | A model can miss real-world coupling |
| Frontier AI lead | Explicit authorization constrains model actions, not model intent | Strong infrastructure tool, weak AI-specific advantage | No reliable general deepfake detection promised | Useful boundary control, weak automatic coverage | Replay alone does not prove agent safety |
| Product architect | Tool-call edit and decision trace are understandable | Graph explanation needs onboarding | Pairing introduces setup friction | Labels require user education | Simulator context must be obvious |
| Quant lead | Fixed, deterministic policy cost can be measured | Worst-case combinatorics need hard limits | Signing is measurable, human flow is slower | Cost proportional to fields and edges | Model fidelity is the unpriced variable |
| Enterprise buyer | Integration and policy ownership are practical starting points | Useful if topology export is available | Enrollment and recovery are major procurement hurdles | Good fit where data already has labels | Require model validation and real event adapters |
| Hackathon judge | One call changes from allowed to blocked in seconds | Failure propagation is clear but graph setup costs time | Pairing and trust preconditions obscure the hook | Fewer visual stakes without realistic inputs | Needs more scenario and UI work to be convincing |

| Concept | Originality and technical depth /25 | Demo /20 | Adoption and scale /20 | Proof /15 | Remaining-hours feasibility /20 | Total /100 |
|---|---:|---:|---:|---:|---:|---:|
| ActionGate | 19 | 18 | 17 | 13 | 18 | **85** |
| FaultMap | 18 | 17 | 16 | 13 | 16 | **80** |
| CallBack | 16 | 15 | 14 | 11 | 11 | **67** |
| DataFence | 17 | 15 | 16 | 12 | 16 | **76** |
| PulseTwin | 17 | 17 | 14 | 11 | 12 | **71** |

**Selected concept — ActionGate.** It combines a visible agent-action challenge with deterministic policy evaluation and an integration surface that can be exercised offline. Its defensible hypothesis is ease of adoption and transparent evidence, not exclusive ownership of policy enforcement. The other concepts lose on the current clock because their usefulness depends more heavily on acquiring a complete real topology, establishing trusted identities, obtaining pervasive data labels, or validating a simulation.

The selection does not prove a large market, product-market fit, universal security, a public deployment, or a winning hackathon outcome. The [ActionGate PRD](PRD.md) defines the proposed scope and acceptance gates.
