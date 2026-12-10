# Multi-Agent SOC Assistant

An end-to-end **Security Operations Center (SOC) Assistant** built with **Python, LangChain, FastAPI, Pinecone, RAG, LLMs, Docker, and Azure App Service**.

It ingests structured security alerts, validates telemetry, extracts Indicators of Compromise (IOCs), computes transparent severity scores, retrieves relevant incident-response playbooks via Retrieval-Augmented Generation (RAG), coordinates specialized LangChain agents, generates citation-backed incident reports, and persists results in SQLite.

---

## Architecture Overview

1. **Security Alert Processing (`src/soc_assistant/security/`)**
   - Validates incoming alert payloads using Pydantic v2 (`SecurityAlertInput`).
   - Extracts IOCs (public/private IPv4, domains, defanged & standard URLs, emails, MD5/SHA-1/SHA-256 hashes, CVEs, MITRE ATT&CK IDs, usernames, hostnames).
   - Classifies threat categories (`brute_force`, `phishing`, `malware`, `suspicious_login`, `data_exfiltration`) and computes a transparent 0–100 severity score using itemized `SeverityFactor` criteria.
2. **Playbook RAG Pipeline (`src/soc_assistant/rag/` & `playbooks/`)**
   - Loads and cleans five SOC Markdown playbooks (`PB-SOC-001` through `PB-SOC-005`).
   - Splits playbooks by Markdown section headers and `RecursiveCharacterTextSplitter`.
   - Embeds chunks using `OpenAIEmbeddings`, `AzureOpenAIEmbeddings`, or `LocalDeterministicEmbeddings`.
   - Stores and queries embeddings via `PineconeVectorStore` (serverless Pinecone index) or `LocalInMemoryVectorStore` (exact cosine similarity fallback when no Pinecone key is configured).
3. **Multi-Agent System (`src/soc_assistant/agents/`)**
   - **AlertAnalysisAgent**: Runs deterministic triage + LangChain tools (`inspect_alert_indicators`, `get_severity_rubric`) + LCEL LLM summarization.
   - **PlaybookRetrievalAgent**: Formulates enriched search queries, invokes `search_soc_playbooks`, and produces source-attributed response procedures.
   - **IncidentReportAgent**: Synthesizes alert analysis and RAG citations into a structured `IncidentReport` with phased actions, escalation status, and evidence preservation checklist.
   - **SOCOrchestrator**: Passes shared `SOCInvestigationState` sequentially across agents and captures per-agent `AgentStepTrace` telemetry.
4. **FastAPI Service & Persistence (`src/soc_assistant/api/` & `src/soc_assistant/storage/`)**
   - `POST /alerts/analyze`: Validates, analyzes, and stores a security alert.
   - `GET /alerts/{alert_id}`: Retrieves a stored alert analysis and incident report from SQLite.
   - `GET /health`: Reports application, LLM provider, vector store backend, indexed playbook chunk count, and database status.

---

## Project Structure

```text
├── playbooks/                       # Five realistic SOC incident-response playbooks
├── src/soc_assistant/
│   ├── config.py                    # Typed pydantic-settings configuration
│   ├── logging_config.py            # Structured logging setup
│   ├── models/                      # Pydantic schemas (alerts, RAG, reports)
│   ├── security/                    # IOC extractor, threat/severity classifier, processor
│   ├── llm/                         # OpenAI, Azure OpenAI, and local LangChain providers
│   ├── rag/                         # Loader, section splitter, Pinecone/local stores, pipeline
│   ├── agents/                      # Prompts, @tools, 3 specialized agents, orchestrator
│   ├── storage/                     # SQLite AlertRepository
│   └── api/                         # FastAPI app factory, lifespan, routes, dependencies
├── tests/                           # Unit, RAG, agent, API, and E2E integration tests
├── deploy/                          # Azure App Service deployment scripts & settings
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

---

## Local Setup & Execution

### 1. Create virtual environment and install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure environment variables

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

- **Local / Offline Mode (default when keys are blank):** `LLM_PROVIDER=auto` and `VECTOR_STORE_PROVIDER=auto` automatically use `LocalSOCChatModel`, `LocalDeterministicEmbeddings`, and `LocalInMemoryVectorStore`.
- **Live Cloud Mode (OpenAI + Pinecone):** Set `OPENAI_API_KEY` and `PINECONE_API_KEY` in `.env` (or set `LLM_PROVIDER=live` and `VECTOR_STORE_PROVIDER=live`).

### 3. Run the FastAPI server

```powershell
$env:PYTHONPATH = "src"
uvicorn soc_assistant.api.main:app --host 0.0.0.0 --port 8000 --reload
```

Interactive OpenAPI docs are available at `http://localhost:8000/docs`.

### 4. Example API Calls

**Health check:**
```bash
curl http://localhost:8000/health
```

**Analyze an alert:**
```bash
curl -X POST http://localhost:8000/alerts/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "alert_id": "ALT-DEMO-001",
    "title": "Multiple SSH failed login attempts followed by success on prod-auth-01",
    "description": "45 failed SSH password attempts from 203.0.113.45 targeting admin followed by login success.",
    "source_system": "SIEM",
    "source_ip": "203.0.113.45",
    "username": "admin",
    "hostname": "prod-auth-01",
    "event_count": 45,
    "auth_success": true
  }'
```

**Retrieve stored alert:**
```bash
curl http://localhost:8000/alerts/ALT-DEMO-001
```

---

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest
```

The test suite covers alert schema validation, IOC extraction, transparent severity scoring, playbook loading/splitting, RAG retrieval, mocked Pinecone adapter behavior, LangChain multi-agent orchestration, FastAPI endpoints, and 5-scenario end-to-end validation.

---

## Docker Execution

Build and run with Docker Compose:

```bash
docker compose up --build -d
curl http://localhost:8000/health
```

Or build and run directly with Docker:

```bash
docker build -t multi-agent-soc-assistant:latest .
docker run -d --name soc-assistant -p 8000:8000 --env-file .env.example multi-agent-soc-assistant:latest
```

---

## Azure App Service Deployment

Deployment templates and scripts are provided in `deploy/`:
- `deploy/azure-deploy.sh` (Bash / Linux / WSL)
- `deploy/azure-deploy.ps1` (PowerShell)
- `deploy/azure-app-settings.json` (App Service environment settings template)

Deploy using Azure CLI (`az login` required):

```bash
export OPENAI_API_KEY="your-openai-key"
export PINECONE_API_KEY="your-pinecone-key"
bash deploy/azure-deploy.sh
```

For production secrets, store `OPENAI_API_KEY` and `PINECONE_API_KEY` in Azure Key Vault and reference them from App Service Configuration rather than passing plain environment strings.
