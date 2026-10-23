# Architecture Overview (D1 – Revised)

---

## 1. Design Principles

| # | Principle | Rationale |
|---|-----------|-----------|
| P1 | **Separation of authority** – The LLM never triggers an action directly; all decisions must pass through the Policy & Safety Layer (C4). | Guarantees human control and auditability. |
| P2 | **Edge‑first filtering** – The edge gateway forwards an event when **attack probability ≥ threshold OR the model is uncertain** (decision‑tree confidence is low). | Keeps detection coverage when connectivity degrades; decision‑tree provides only a coarse confidence estimate. |
| P3 | **Replaceable interfaces** – Every component exposes a thin, language‑agnostic (JSON‑over‑HTTP) API so it can be swapped (e.g., LightGBM → TinyML). | Future‑proofs the prototype and eases benchmarking. |
| P4 | **Minimal state on edge** – The edge device keeps a bounded circular buffer only (no long‑term state). | Fits the resource limits of a Pi 4 while enabling drop‑old‑events handling. |
| P5 | **Human‑in‑the‑loop autonomy levels** – The policy layer implements L1–L3 (assist, approve, supervised) and enforces risk thresholds before any act. | Matches the project’s experimental focus. |
| P6 | **Observability everywhere** – Every component logs its raw input, output, timestamps, and a unique incident ID. | Enables reproducible evaluation and debugging. |

---

## 2. Component Diagram

```mermaid
flowchart LR
    subgraph Edge
        C1["Edge Security Gateway (C1)"]:::built
    end
    subgraph Cloud
        C2["Correlation & Risk Engine (C2)\n(Enrich inside) "]:::built
        C3["RAG Reasoning Layer (C3)"]:::simulated
        C4["Policy & Safety Layer (C4)"]:::partial
        C5["Three‑Tier Memory (C5)"]:::planned
        C6["Analyst Dashboard (C6)\nPhase 1 (28 Oct)" ]:::planned
        KB["Knowledge Base (JSON)\nPhase 1 (28 Oct)" ]:::planned
        DB["SQLite + Simple Vector Store" ]:::planned
    end

    C1 -->|event JSON (event_id, features, confidence)| C2
    C2 -->|correlated incident JSON (incident_id, attack_stage, group_id)| C3
    C3 -->|reasoning output JSON| C4
    C4 -->|low‑risk action (pre‑approved)| Act[Actuator (simulated)]
    C4 -->|high‑risk pending approval| C6
    C6 -->|analyst decision JSON| C4
    C4 -->|final action command JSON| Act
    Act -->|feedback JSON| C5
    C5 -->|feedback record JSON| C6
    C6 -->|analyst feedback JSON| C5
    C3 <-->|retrieval query| KB
    C5 <-->|memory reads/writes| DB
    classDef built fill:#9f6,stroke:#333,stroke-width:2px;
    classDef simulated fill:#ff9,stroke:#333,stroke-width:2px;
    classDef partial fill:#fc9,stroke:#333,stroke-width:2px;
    classDef planned fill:#f99,stroke:#333,stroke-width:2px;
```

*Legend:* **BUILT** – functional in `demo.py`; **SIMULATED** – stubbed (LLM reasoning); **PARTIAL** – partially implemented; **PLANNED** – to be built later.

---

## 3. 8‑Stage Data‑Flow Diagram (including human approval)

```mermaid
flowchart TD
    SENSE[Sense] --> FILTER[Filter (edge ML)]
    FILTER --> CORR[Correlate (cloud engine)]
    CORR --> ENRICH[Enrich (ATT&CK mapping)]
    ENRICH --> REASON[Reason (RAG LLM)]
    REASON --> DECIDE[Decide (Policy & Safety)]
    DECIDE -->|low‑risk pre‑approved| ACT[Act (blocklist update / simulation)]
    DECIDE -->|high‑risk pending| DASH[Dashboard (analyst review)]
    DASH -->|analyst approves| ACT
    ACT --> LEARN[Learn (feedback → memory)]
```

*Note:* `event_id` originates at the **Edge**; `incident_id` is assigned at **Correlate** (C2). All JSON payloads carry the appropriate identifier.

---

## 4. Edge / Cloud Boundary

| Layer | Runs where | Why |
|------|------------|-----|
| **C1 – Edge Filter** | Raspberry Pi 4 (or laptop stand‑in) | Lightweight ML; reduces bandwidth while keeping a bounded buffer for retry. |
| **C2–C6 – Correlation, Reasoning, Policy, Memory, Dashboard** | Cloud VM / Docker host | Requires more CPU, RAM, storage, and the human UI. |
| **Transport** | HTTPS (or local TCP for lab) carrying only **event JSON** (≈ *to measure* B per alert). | Fits Pi‑4 network budget. |

**Link‑failure handling**
- The edge keeps a **bounded circular buffer** (e.g., 5 min of events). When the buffer is full, the lowest‑confidence events are dropped first; a drop‑counter is incremented.
- When connectivity is restored, the edge **reports the total number of dropped events** to the cloud in a summary message.
- No raw alerts are sent while the link is down – the edge merely buffers or drops as above.

---

## 5. Interface Contracts (summary)

| Component | Input | Output | Format | Caller |
|-----------|-------|--------|--------|--------|
| C1 (Edge) | `raw_telemetry` (dict) | `edge_event` **(event_id, features, timestamp, confidence)** | JSON | Sensors / OS |
| C2 (Correlation) | `edge_event[]` (event_id…) | `correlated_incident` **(incident_id, event_ids[], attack_stage, group_id)** | JSON | C1 |
| C3 (RAG) | `correlated_incident` | `reasoning_output` (**narrative, evidence_refs[], recommended_action, confidence, uncertainty_notes**) | JSON | C2 |
| C4 (Policy) | `reasoning_output` | `policy_decision` (**action_allowed, autonomy_level, audit_log_entry**) | JSON | C3 |
| C5 (Memory) | `feedback_record` | `memory_update_ack` (status) | JSON | Dashboard / C4 |
| C6 (Dashboard) | `policy_decision` + `reasoning_output` + `memory_state` | UI actions / `analyst_feedback` | JSON (HTTP) | Human analyst |
| KB (Knowledge Base) | Retrieval query (keywords / embedding) | Matching passage(s) | JSON (`tech_id`, `description`, `source`) | C3 |
| DB (Data Stores) | CRUD ops | CRUD ack / data | JSON (SQLite rows + simple vector vectors) | C5, C4, C6 |

*Full schemas will be defined in D2.*

---

## 6. Trust & Safety Boundaries

- **Untrusted ingress:** Raw telemetry enters at **C1**; the edge ML gate decides to forward or buffer.
- **LLM location:** **C3** runs in an isolated Docker container; it only receives curated knowledge‑base passages.
- **Human enforcement:** All high‑impact actions must be approved via **C6** before **C4** emits the final actuator command.
- **Additional mitigations:**
  1. **Prompt‑injection risk** – attacker‑controlled log fields could be injected into the LLM prompt. Mitigation: sanitize all log fields, whitelist characters, and use a fixed prompt template.
  2. **Edge‑to‑cloud authentication** – use an API‑key per device (or mutual TLS) to prevent spoofed events.
  3. **Knowledge‑base integrity** – store the ATT&CK JSON with a SHA‑256 hash and verify on load; treat any mismatch as a security event.

---

## 7. Gap ↔ Component ↔ Experiment

| Gap | Component(s) | Experiment |
|-----|--------------|------------|
| **G1** Filtering & correlation never tested together | C1 + C2 | Compare correlation precision/recall on **edge‑filtered** vs **raw** inputs. |
| **G2** Correlation not coupled to RAG reasoning | C2 + C3 | Measure reasoning quality (grounded claims) with structured vs flat input. |
| **G3** LLM hallucination / weak grounding | C3 | Compute fraction of generated claims that have a supporting `evidence_ref`. |
| **G4** Human oversight not explicit | C4 | Verify that malformed or out‑of‑policy recommendations are rejected; record analyst time per incident. |
| **G5** Continuous learning rarely implemented | C5 | Track change in per‑source risk score after N analyst feedback decisions. |

---

## 8. Status Map (BUILT / PROTOTYPE / PARTIAL / PLANNED)

| Component | Status | Note |
|-----------|--------|------|
| **C1 Edge Security Gateway** | **PROTOTYPE** (synthetic data only; no real capture) |
| **C2 Correlation & Risk Engine** | **PROTOTYPE** (single function, not a service) |
| **C3 RAG Reasoning Layer** | **SIMULATED** (template‑based stub in demo.py) |
| **C4 Policy & Safety Layer** | **PARTIAL** (one approval gate; autonomy levels, thresholds, and audit log not yet implemented) |
| **C5 Three‑Tier Memory** | **PLANNED** |
| **C6 Analyst Dashboard** | **PLANNED** (Streamlit) |
| **Knowledge Base (JSON)** | **PLANNED** (hand‑curated 10‑15 techniques) |
| **Transport (HTTP/FastAPI/Docker)** | **PLANNED** |
| **Learn (feedback)** | **PARTIAL** (feedback log only; no memory update) |

---

## 9. Key Design Decisions

| Decision | Chosen Option | Alternative | Reason |
|----------|---------------|-------------|--------|
| Edge ML model | **Decision‑Tree (sklearn)** – fits Pi 4 memory (to measure) and gives sub‑millisecond inference (to measure). | LightGBM quantised model | Simpler to train, no compiled deps; LightGBM could improve accuracy but adds complexity. |
| Retrieval method | **Keyword JSON lookup** (simple dict) → later replace with **local embeddings + simple vector store**. | ElasticSearch remote service | Keeps zero‑cost; embeddings give semantic match but need extra install. |
| Cloud runtime | **Docker Compose** (single‑host) | Kubernetes micro‑services | Docker is lighter, easier for a 5‑day prototype. |
| Dashboard framework | **Streamlit** (quick prototyping) | Flask + Jinja | Streamlit gives auto‑reload, widgets, and integrates with Python data structures directly. |
| Communication protocol | **HTTPS JSON over POST** (FastAPI) | gRPC | JSON is human‑readable, easier to debug; gRPC adds binary overhead and extra code. |
| Persistence | **SQLite + simple in‑memory vector store** | PostgreSQL + FAISS/ChromaDB | SQLite suffices for prototype; the mixed stack was unnecessary complexity. |
| LLM model | **phi‑2** (local via Ollama) | Open‑source alternatives (e.g., LLaMA‑7B) | Small enough to run locally, free. **VERIFY THIS**. |

---

## 10. Open Questions & Risks (Architecture Only)

| Question / Risk | Impact if unresolved | Mitigation |
|-----------------|----------------------|------------|
| **Edge device availability** – Pi not yet in hand. | Cannot record true latency / memory usage; may underestimate constraints. | Treat all edge measurements as *to measure*; benchmark on laptop now, replace numbers later. |
| **Knowledge‑base format** – JSON vs full STIX. | Retrieval layer may need re‑engineering later. | Design retrieval interface with a generic `load_kb(path)` hook; document required fields. |
| **Network reliability simulation** – how to emulate drop‑outs. | Might miss edge‑buffer overflow behavior. | Use a simple `sleep` + forced exception in the edge‑to‑cloud client to trigger fallback logic during testing. |
| **Human‑in‑the‑loop latency** – UI response time may dominate. | End‑to‑end demo could feel sluggish. | Keep dashboard lightweight; use async callbacks; measure and log UI latency in later phases. |
| **RAG model choice** – local Ollama vs remote API. | Cost or availability issues. | Keep abstraction (`LLMInterface`) so swapping is trivial; start with a tiny open‑source model (phi‑2). |

---

*Please review the revised architecture. Once approved I will continue with the next steps.*