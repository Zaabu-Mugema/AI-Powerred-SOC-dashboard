# Data flow

```mermaid
flowchart LR
  A[Windows Security log] --> B[Wazuh agent]
  B -->|1514| C[Ubuntu Wazuh manager]
  C --> D[Wazuh indexer]
  D --> E[Wazuh dashboard]
  F[FastAPI on localhost] -->|TLS read searches via 19200| D
  G[React dashboard] <-->|Local HTTP 8000| F
  F <-->|Saved alerts and cases| H[(PostgreSQL 18)]
  F -->|Approved fields only| I[OpenAI Responses API]
  J[Sanitized replay files] --> K[Normalize and correlate]
  K --> F
  K --> L[Offline HTML build]
```

## Boundaries

- The indexer is the source for rolling 24-hour searches. The backend reads alerts and monitoring indices. It does not administer agents or write Wazuh rules.
- PostgreSQL stores imported evidence, cases and notes independently of index retention. A live cluster is a computed finding. Case creation is an analyst decision.
- The browser uses same-origin API calls. The API key stays on the backend. An evidence fingerprint binds the preview to the requested review. The AI has no response tools. Verify each recommendation before acting.
- The offline build uses a fixed dataset, local fonts and a policy blocking network requests. Its saved assessment is separate from live AI output. The included fixtures allow repeatable checks when the VM is unavailable.

## Code guide

| Responsibility | Source |
|---|---|
| API routes and local UI | backend/app/main.py |
| Index searches and data sources | backend/app/indexer.py and source.py |
| Normalization, severity and clusters | backend/app/models.py |
| Persistence and case history | backend/schema.sql, app/db.py and app/cases.py |
| AI preview and response validation | backend/app/analyst.py |
| Dashboard and portable build | frontend/src.jsx and portfolio.mjs |
