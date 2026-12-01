# MCP Sentinel — Enterprise RBAC MCP Gateway & Audit Server

A zero-trust reverse-proxy security gateway for Model Context Protocol (MCP) tool traffic built with **TypeScript, Express 5, `@modelcontextprotocol/server`, PostgreSQL, Gemini AI, and React + Tailwind CSS**.

## Implemented Capabilities
- **Streamable HTTP MCP Proxy (`/mcp`)**: Connects to multiple upstream MCP servers (`stdio` or `http`), namespaces tools (`<server>.<tool>`), and proxies `tools/list` and `tools/call`.
- **JWT Authentication**: Validates Bearer JWTs (`exp`, `iss`, `aud`, `sub`) and maps user identity & roles.
- **Deny-by-Default RBAC Policy Engine (`backend/policies/policy.yaml`)**: Role inheritance, least-privilege `tools/list` filtering, `require_approval` checks, and argument constraints (`in`, `not_in`, `equals`, `matches`, `min`, `max`, `min_length`, `max_length`).
- **Dual-Layer Request & Response Protection**:
  - **Request Inspector (`inspectToolArgumentsWithGemini`)**: Scans tool arguments for embedded secrets and prompt injection before forwarding upstream.
  - **Response Filters (`applyResponseFiltersWithGemini`)**:
    - Regex PII masking (email, phone, SSN, Aadhaar, credit cards)
    - Regex secret redaction/blocking (AWS keys, GitHub tokens, `sk-` keys, PEM private keys, Bearer tokens)
    - Prompt-injection detection combining deterministic regex heuristics with **Google Gemini structured JSON analysis** (`Zod`-validated, with automatic regex fallback if unavailable).
- **In-Memory Rate Limiting**: Per-identity and per-tool token bucket limits (configurable per rule in `policy.yaml`).
- **Tamper-Evident Audit Logging**: SHA-256 hash-chained audit events (`PostgresAuditStore` with `FileAuditStore` fallback), search/export API (`/api/audit`, `/api/audit/verify`, `/api/audit/export`), and CLI verifier (`npm run audit:verify`).
- **Security Console (`dashboard/`)**: Clean light-mode React dashboard with Audit Log (inline expandable event details + AI Analysis findings), RBAC Policy viewer, Upstreams status, CSV/JSON export, and hash-chain verification.

> **Security Note**: Pattern-based and LLM-based detection are risk-reduction controls. Primary enforcement relies on defense in depth: deny-by-default RBAC, argument constraints, rate limits, and tamper-evident audit logging.

## Quick Start

### 1. Start PostgreSQL (optional — gateway falls back to local JSONL audit if offline)
Docker Postgres is mapped to host port **`5433`** (`5433:5432`) to avoid conflicts with any local PostgreSQL installation on `5432`.
```powershell
docker compose up -d
```

### 2. Configure Environment & Start the Backend Gateway
In `backend/.env`, set `DATABASE_URL=postgresql://mcp:mcp_secret@localhost:5433/mcp_gateway` and optionally `GEMINI_API_KEY` (with `GEMINI_MODEL=gemini-3.5-flash-lite`).
```powershell
cd backend
npm install
npm run dev
```

### 3. Run the Agent Traffic & Attack Simulation
In another terminal (simulates normal calls, RBAC denial, secret leak, prompt injection, poisoned response, and rate limiting):
```powershell
cd backend
npm run agent:simulate
```

### 4. Start the Dashboard
```powershell
cd dashboard
npm install
npm run dev
```
Mint a dev JWT to sign in to the dashboard (`http://localhost:5173`):
```powershell
cd backend
npm run auth:token -- --user aarav --role admin-agent
```

## Testing & Verification
```powershell
cd backend
npm run typecheck
npm test
npm run audit:verify
```

```powershell
cd dashboard
npm run build
```

## Documentation
- [Architecture](docs/architecture.md)
- [STRIDE Threat Model](docs/threat-model.md)
