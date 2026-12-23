<div align="center">

# 🛡️ SentinelAI

### Cybersecurity Infrastructure Agent
**Evidence-led security analysis, from infrastructure alerts to human review.**

مساعد ذكي للأمن السيبراني والبنية التحتية

`Python` · `LangGraph` · `Hybrid RAG` · `Pydantic` · `Gradio`

**Developed by [Rawan Alshammari](https://github.com/AlshammariRawan)**

</div>

---

## Acknowledgments

SentinelAI was developed as the individual capstone project for the **Building AI Agent Systems** training program (بناء أنظمة وكلاء الذكاء الاصطناعي), delivered by SDAIA Academy.

- **Program Organizer:** @SDAIAAcademy | [أكاديمية سدايا](https://github.com/SDAIAAcademy)
- **Training Program:** Building AI Agent Systems | بناء أنظمة وكلاء الذكاء الاصطناعي
- **Program Instructor:** Ms. Latifa Alabdulmohsen | أ. لطيفة العبدالمحسن

I am grateful to SDAIA Academy for the opportunity to develop practical AI agent systems, and to Ms. Latifa Alabdulmohsen for her instruction, support, valuable feedback, and guidance throughout the training program.

## 🚀 Live Demo

**[Open SentinelAI — AI-Powered Cybersecurity Infrastructure Agent ↗](https://sentinelai-rawan.largemoth64.chatgpt.site)**

The public demo opens on **Infrastructure**. Explore the network, select a device, and investigate a simulated incident without signing in. The browser uses local rules, keyword search, and saved evaluation results. Run the [Google Colab notebook](SentinelAI_Blue_Colab.ipynb) for the Python workflow, hybrid retrieval, optional models, and a fresh evaluation.

## Overview

SentinelAI is an Arabic-first cybersecurity agent built as an individual capstone for SDAIA Academy’s four-day Building AI Agent Systems training program. It helps analysts inspect infrastructure assets and synthetic security events, retrieve relevant policy passages, assess reported risk, draft incident reports, and recommend human escalation.

The design prioritizes traceable evidence over unsupported conclusions. Direct operational queries are handled by validated Python tools; policy questions use ranked retrieval with source identifiers. A local or API-backed language model can optionally select a source, while the final answer remains grounded in an exact policy passage.

> This is a training prototype, not a production SOC or SIEM. All assets, policies, incidents, and thresholds are fictional. No real network actions are performed.

**بالعربي:** يربط المشروع استفسار المحلل بالسجلات والأجهزة والسياسات الأمنية، ويقدم نتيجة مدعومة بمصدر مع توصية بالمراجعة البشرية عند الحاجة.

## Key Features

The Gradio interface is designed as a dark security operations console with an asset inventory, analyst conversation workspace, evidence panel, workflow trace, and session-level review queue.

| Capability | What the analyst can do |
|---|---|
| Infrastructure | Explore the network topology, select a device, and inspect its risk and policy references. |
| Asset discovery | Inspect the inventory and information for a selected asset. |
| Log retrieval | Retrieve the recorded security event and associated evidence. |
| Threat assessment | Evaluate the recorded severity and sample escalation rules. |
| Policy retrieval | Search 16 bilingual policy passages with explicit references. |
| Incident reporting | Produce a structured summary of findings, affected assets, and recommendations. |
| Human review | Recommend escalation and track cases within the current session. |
| Retrieval evaluation | Run an 80-question evaluation and compare the retrieval methods. |

## Infrastructure

The **Infrastructure** page shows how the firewall connects the Internet to three servers and a workstation. The four counters show five monitored assets, two at high risk, two at medium risk, and one at low risk.

| Asset | Device | Risk |
|---|---|---|
| A001 | DB-SERVER-01 | High |
| A002 | WEB-SERVER-01 | Medium |
| A003 | FW-01 | Medium |
| A004 | PC-001 | High |
| A005 | DEV-SERVER-01 | Low |

**Try an investigation**

1. Select **DB-SERVER-01** in the network diagram. The detail panel shows 25 failed sign-ins.
2. Open `P03.8` to check the authentication policy or `P03.5` to review escalation criteria.
3. Use the purple incident analysis button to send A001 to **AI Assistant**. Review the evidence and download the incident summary from **Reports**.

## Example Questions

| Task | Example prompt |
|---|---|
| Inventory | اعرض الأجهزة المسجلة |
| Log retrieval | اعرض السجلات الأمنية للجهاز A001 |
| Threat assessment | حلل التهديدات على الجهاز A001 |
| Policy question | ما البيانات المسموح للوكيل بالوصول إليها؟ |
| Incident reporting | أنشئ تقرير الحادث للجهاز A004 |
| Escalation | هل يحتاج الجهاز A004 إلى تصعيد؟ |
| Session context | اعرض السجلات الأمنية — after selecting an asset in a previous message |
| Missing data | اعرض السجلات الأمنية للجهاز A099 |

## Architecture

```mermaid
flowchart TD
    U["Analyst / Arabic or English query"] --> UI["Dark SOC console · Gradio"]
    UI --> S["Session state · selected asset"]
    S --> R["Route request · LangGraph"]
    R -->|"Operational request"| T["Validated asset and log tools"]
    R -->|"Policy question"| H["Hybrid policy retrieval"]
    R -->|"Unknown or incomplete"| A["Clarification or abstention"]
    H --> B["BM25 + bilingual vectors"]
    B --> F["Reciprocal Rank Fusion"]
    F --> L{"Model enabled?"}
    L -->|"Yes"| Q["Qwen / optional LCEL source selection"]
    L -->|"No / fallback"| P["Exact source passage"]
    Q --> P
    T --> D["Evidence and sample risk rules"]
    D --> E["Recommend human review when needed"]
    P --> V["Check policy reference"]
    E --> V
    A --> O["Response + evidence + decision"]
    V --> O
    O --> UI
```

## LLM Engineering

### Agent workflow

The application uses four LangGraph nodes: `classify → retrieve → generate → verify`. The route selects an action; retrieval obtains data or ranks policy passages; generation optionally delegates source selection to a model; verification checks policy references. A sequential Python fallback preserves the same core steps when LangGraph is unavailable.

### Grounded retrieval

- **Lexical retrieval:** BM25 evaluates token matches against bilingual policy passages.
- **Vector retrieval:** a lightweight bilingual concept representation is the default. A trained multilingual MiniLM embedding model can be enabled.
- **Fusion:** RRF combines positive-ranked candidates from both searches.
- **Citation validation:** checks that identified policy references exist and are active. This is not a general semantic fact checker.
- **Answer generation:** the optional language model chooses among retrieved sources; the user sees the selected policy quotation instead of unconstrained invented text.

## Data and Validation

| Dataset | Size | Scope |
|---|---:|---|
| Infrastructure inventory | 5 assets | Synthetic |
| Security incidents | 5 records | Synthetic, one event per asset |
| Knowledge base | 16 passages | Simulated security investigation policies |
| Retrieval assessment | 80 questions | 40 English, 40 Arabic |

### Security controls

- Pydantic validates the asset ID format, date, severity category, and escalation flag.
- Unknown devices and unavailable evidence produce a clarification or no-data response.
- Policy citation checks reject references outside the active collection.
- Escalation is a recommendation and a session-local queue, not a real ticket or isolation action.
- Optional LLM credentials are read from environment variables; never commit secrets.
- User-facing responses quote known policy passages or use recorded fields. This limits fabrication but does not establish complete factual correctness or protection against every prompt injection.

## Technologies

| Layer | Technology |
|---|---|
| Application logic | Python |
| Stateful workflow | LangGraph (with Python fallback) |
| Structured input | Pydantic |
| Retrieval | BM25, bilingual concept vectors, RRF |
| Optional embedding model | paraphrase-multilingual-MiniLM-L12-v2 |
| Optional local LLM | Qwen2.5-0.5B-Instruct |
| Optional API model | LangChain LCEL, OpenAI-compatible API |
| Frontend | Gradio, FastAPI, HTML, CSS, JavaScript |
| Development and demo | Google Colab |
| Public demo | [ChatGPT Sites](https://sentinelai-rawan.largemoth64.chatgpt.site) |
| Version control | GitHub |

## Evaluation — Observed Offline Results

The following scores were calculated by the included Python evaluation on the 80-question training set using the default concept-vector mode. They are **retrieval metrics**, not a benchmark of LLM answer quality, real-world cyber detection, or production performance.

| Method | Hit@1 | Hit@5 | MRR |
|---|---:|---:|---:|
| First passages (baseline) | 0.06 | 0.31 | 0.14 |
| BM25 | 1.00 | 1.00 | 1.00 |
| Bilingual concept vectors | 0.95 | 1.00 | 0.97 |
| Hybrid RRF | 1.00 | 1.00 | 1.00 |

On this small, intentionally aligned dataset, BM25 and Hybrid RRF tied for first place. This does not imply general superiority over semantic retrieval. Questions and policy keywords were prepared together, so the result is not an independent generalization test.

**Verified locally:** [core tests](test_core.py), [API tests](test_api.py), bilingual prompt routing, policy references, retrieval scores, and simulated interactions with all five topology nodes.

**Still to verify:** browser rendering across devices, the Colab runtime, optional models, and end-to-end response times.

## Run the Application

### Option A — Google Colab (no API key required)

1. Upload [SentinelAI_Blue_Colab.ipynb](SentinelAI_Blue_Colab.ipynb) to [Google Colab](https://colab.research.google.com/).
2. Select a GPU runtime if available.
3. Run cells in order, then open the generated Gradio URL.
4. Keep the Colab runtime running during the demo.

The notebook can use downloadable models without an API key. If model loading is not available, set both optional model switches to `False` and rerun in training mode.

### Option B — Local installation

```bash
git clone https://github.com/AlshammariRawan/SentinelAI.git
cd SentinelAI
python -m venv .venv
# Activate the virtual environment for your operating system.
pip install -r requirements.txt
python app.py
```

Open [the local dashboard](http://localhost:7860/soc). To enable the optional models, install `sentence-transformers`, `transformers`, and `torch`. Set `EMBEDDINGS=1` or `LOCAL_LLM=1` before starting the server. For API-based source selection, install `langchain-openai` and set `ENABLE_PAID_LLM=1`, `LLM_API_KEY`, `LLM_MODEL`, and optionally `LLM_BASE_URL` in your environment. Keep credentials out of source control.

### Option C — Hugging Face Spaces

For the browser demo, create a Static HTML Space and upload `index.html` at the root. The Python workflow is available through Options A and B.

## Repository Structure

```text
SentinelAI/
├── app.py                         # FastAPI entry point and Colab share link
├── core.py                        # Knowledge, tools, RAG, workflow and verification
├── index.html                     # Dashboard and interactive Infrastructure page
├── SentinelAI_Blue_Colab.ipynb    # Executable notebook with bilingual example prompts
├── requirements.txt               # Base runtime dependencies
├── test_core.py                   # Core functional assertions
├── test_api.py                    # API and dashboard assertions
└── README.md                      # Project documentation
```

## Roadmap

- Validate the hosted interface in Colab and Hugging Face Spaces.
- Evaluate the trained embedding model against the same questions and unseen questions.
- Measure response latency and optional LLM source-selection accuracy.
- Add LangSmith tracing with synthetic data and explicit configuration.
- Add durable, authenticated human-review workflows before any real use.

## Privacy and Limitations

SentinelAI is a training project using fictional infrastructure assets, security events, and policy documents. It does not access real security systems, isolate devices, or execute external incident response actions. Model and hosting availability depend on the selected runtime.

## Developer

**[Rawan Alshammari | روان الـشـمـري](https://github.com/AlshammariRawan)**

Building AI Agent Systems Program | بناء أنظمة وكلاء الذكاء الاصطناعي

@SDAIAAcademy | أكاديمية سدايا

**Program instructor:** Ms. Latifa Alabdulmohsen | أ. لطيفة العبدالمحسن

[GitHub profile](https://github.com/AlshammariRawan) · [Project repository](https://github.com/AlshammariRawan/SentinelAI)

---

<div align="center">SentinelAI · Inspect evidence. Explain decisions. Escalate responsibly.</div>
