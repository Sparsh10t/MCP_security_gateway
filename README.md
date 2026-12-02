# MCP Sentinel — Enterprise RBAC MCP Gateway & Audit Server

A zero-trust reverse-proxy security gateway for Model Context Protocol (MCP) tool traffic built with **TypeScript, Express 5, `@modelcontextprotocol/server`, PostgreSQL, Gemini AI, and React + Tailwind CSS**.

- **Live Dashboard:** https://mcp-security-gateway.vercel.app/
- **Live Backend Gateway:** https://mcp-security-gateway-ko4s.onrender.com

## Implemented Capabilities
- **Streamable HTTP MCP Proxy (`/mcp`)**: Connects to multiple upstream MCP servers (`stdio` or `http`), namespaces tools (`<server>.<tool>`), and proxies `tools/list` and `tools/call`.
- **JWT Authentication**: Validates Bearer JWTs (`exp`, `iss`, `aud`, `sub`) and maps user identity & roles.
- **Deny-by-Default RBAC Policy Engine (`backend/policies/policy.yaml`)**: Role inheritance, least-privilege `tools/list` filtering, `require_approval` checks, and argument constraints.
- **Tool Definition Pinning (`TOOL_PINNING_ENABLED`, `TOOL_PINNING_MODE`)**: Computes canonical SHA-256 hashes of tool definitions on `tools/list`, blocks rug-pull mutations with structured diffs, scans descriptions for poisoning (regex + advisory Gemini), and flags homoglyph/Levenshtein tool squatting.
- **Argument-Level Policy (`ARG_POLICY_ENABLED`, `ARG_POLICY_DRY_RUN`)**: Role-scoped rules for file path traversal/prefix checks, SSRF protection (blocking private IPs, localhost, non-HTTPS), sensitive patterns (API keys, SSN, credit cards), and dry-run logging.
- **Multi-Turn Chain Analysis (`CHAIN_ANALYSIS_ENABLED`)**: Tracks bounded per-session tool history, scores suspicious sequences (exfiltration chains, enumeration, injection-to-privilege, probing after denial) with time decay, and triggers warn / require-approval / block thresholds.
- **Human-in-the-Loop Approval (`APPROVAL_ENABLED`, `APPROVAL_TIMEOUT_MS`)**: Holds high-risk or high-session-risk requests in a pending queue (PostgreSQL + in-memory), enforces admin-only non-self-approval, and binds execution to a single-use request hash (default deny on timeout).
- **Dual-Layer Request & Response Protection**: Scans outgoing arguments and incoming responses for secrets, PII, and prompt injection using regex + advisory Google Gemini analysis with automatic regex fallback.
- **Built-in Attack & Security Score Harness (`npm run attack-test`)**: Runs 13 deterministic security checks across 8 attack categories against mock components, outputs a severity-weighted `0–100` score, and stores run history.
- **Tamper-Evident Audit Logging**: SHA-256 hash-chained audit events (`PostgresAuditStore` with `FileAuditStore` fallback), search/export API, and CLI verifier (`npm run audit:verify`).
- **Security Console (`dashboard/`)**: Audit Log (with inline expandable event details), Pinned Tools (diff view + approve/revoke), Session Risk, Approvals queue, Security Score trend, RBAC Policy viewer, and Upstreams status.

## Example Policy Config (`backend/policies/policy.example.yaml`)
```yaml
argument_policies:
  - id: safe-file-paths
    tool: fs.read_file
    roles: ["support-agent", "dev-agent"]
    args:
      path:
        path:
          allowed_prefixes: ["/workspace/docs/"]
          block_traversal: true
          block_symlinks: true
  - id: ssrf-protection
    tool: net.fetch
    args:
      url:
        url:
          allowed_schemes: ["https"]
          block_private_ips: true
```

## Quick Start

### 1. Start PostgreSQL (optional — gateway falls back to local JSONL audit if offline)
Docker Postgres is mapped to host port **`5433`** (`5433:5432`) to avoid conflicts with any local PostgreSQL installation on `5432`.
```powershell
docker compose up -d
```

### 2. Configure Environment & Start the Backend Gateway
Copy `.env.example` to `backend/.env` and set `DATABASE_URL=postgresql://mcp:mcp_secret@localhost:5433/mcp_gateway` (plus optional `GEMINI_API_KEY`).
```powershell
cd backend
npm install
npm run dev
```

### 3. Run Simulations & Security Scoring
```powershell
cd backend
npm run agent:simulate   # Live traffic + attack simulation against running gateway
npm run attack-test      # Built-in 8-category security scoring harness (0-100)
```

### 4. Start the Dashboard (or open the Live Dashboard)
- **Live (Vercel):** https://mcp-security-gateway.vercel.app/
- **Local dev:**
```powershell
cd dashboard
npm install
npm run dev
```
Mint a dev JWT to sign in to the dashboard (https://mcp-security-gateway.vercel.app/ or `http://localhost:5173`):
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
