# MCP Sentinel — Zero-Trust MCP Security Gateway

A production-ready reverse-proxy security gateway for Model Context Protocol (MCP) tool traffic built with **TypeScript, Express 5, `@modelcontextprotocol/server`, PostgreSQL, Google Gemini, and React + Tailwind CSS**.

- **Live Dashboard:** https://mcp-security-gateway.vercel.app/
- **Live Backend Gateway:** https://mcp-security-gateway-ko4s.onrender.com

---

## Core Architecture & Capabilities

- **Streamable HTTP MCP Proxy (`/mcp`)**: Connects to upstream MCP servers (`stdio` or `http`), namespaces tools (`<server>.<tool>`), and proxies `tools/list` and `tools/call`. Currently ships with 4 upstreams (`demo`, `jira`, `github`, `fs`) and plug-and-play YAML configuration (`backend/config/upstreams.yaml`).
- **JWT Authentication & Deny-by-Default RBAC (`backend/policies/policy.yaml`)**: Validates Bearer JWTs (`exp`, `iss`, `aud`, `sub`), enforces role inheritance, least-privilege `tools/list` filtering, `require_approval`, and argument constraints.
- **Multi-Layer Security Pipeline & Conditional Gemini Analysis (`backend/src/security/`)**:
  - **Text Normalization & Obfuscation Detection**: NFKC normalization, invisible Unicode detection, HTML entity inspection, Base64/hex payload flagging, and leetspeak/fragmentation heuristics.
  - **Deterministic Detectors**: Keyword/pattern rules, secret scanning (AWS, GitHub, `sk-`, PEM, Bearer, high-entropy), and PII masking (email, phone, SSN, Aadhaar, Luhn-validated cards).
  - **Risk-Based Conditional Gemini**: Safe calls (`0–19`) and critical deterministic blocks (`100` / critical injection) skip Gemini; only ambiguous calls (`20–99`) invoke Gemini on sanitized snippets with TTL caching, in-flight deduplication, and daily token budgets.
- **Tool Definition Pinning (`TOOL_PINNING_MODE`)**: Canonical SHA-256 pinning of upstream tool definitions on discovery, rug-pull diff detection, description poisoning scans, and homoglyph/Levenshtein tool-squatting detection.
- **Argument-Level Policy (`ARG_POLICY_ENABLED`)**: Role-scoped path traversal/prefix checks, SSRF protection (blocking private/loopback/metadata IPs and non-HTTPS schemes), sensitive value blocking, and dry-run mode.
- **Multi-Turn Chain Analysis & 5×20 Call Trust Score**: Tracks bounded per-session call history for sequence attacks (`exfiltration_chain`, `file_enumeration`, `injection_to_privilege`, `probing_after_denial`) with time decay, plus a `0–100` (5×20) per-call trust rubric recorded on every audit event.
- **Human-in-the-Loop Approvals (`APPROVAL_ENABLED`)**: Holds `require_approval` or high-risk session requests in a pending queue with admin-only non-self-approval, single-use request-hash binding, and fail-closed timeout.
- **Tamper-Evident Hash-Chained Audit Log**: SHA-256 hash-chained events (`PostgresAuditStore` with `FileAuditStore` fallback), `/api/audit/verify`, `/api/audit/export`, and CLI verifier (`npm run audit:verify`).
- **Built-in Attack & Security Score Harness (`npm run attack-test`)**: Evaluates 13 checks across 8 attack categories and outputs a severity-weighted `0–100` score with persisted run history.
- **Security Console (`dashboard/`)**: Audit Log (with inline 5-block trust score & findings), Pinned Tools (diff view + approve/revoke), Session Risk, Approvals queue, Security Score trend, RBAC Policy viewer, and Upstreams status.

---

## Quick Start

### 1. Start PostgreSQL (optional — falls back to local JSONL audit if offline)
Docker Postgres is mapped to host port `5433` (`5433:5432`) to avoid conflicts with local PostgreSQL installations on `5432`.
```powershell
docker compose up -d
```

### 2. Configure & Start Backend
Copy `.env.example` to `backend/.env` and configure `JWT_SECRET`, `DATABASE_URL`, and optional `GEMINI_API_KEY`:
```powershell
cd backend
npm install
npm run dev
```

### 3. Start Dashboard
- **Live (Vercel):** https://mcp-security-gateway.vercel.app/
- **Local dev:**
```powershell
cd dashboard
npm install
npm run dev
```
Mint a JWT to sign in to the dashboard:
```powershell
cd backend
npm run auth:token -- --user aarav --role admin-agent --expires-in 7d
```

---

## Testing & Verification
```powershell
cd backend
npm run typecheck
npm run build
npm test
npm run attack-test
npm run audit:verify
```

```powershell
cd dashboard
npm run build
```

## Documentation
- [Architecture](docs/architecture.md)
- [STRIDE Threat Model](docs/threat-model.md)
