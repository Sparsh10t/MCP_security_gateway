import { Fragment, useCallback, useEffect, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Download,
  KeyRound,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";

interface AuditFinding {
  detector: string;
  analyzer?: string;
  category: string;
  severity: string;
  action: string;
  detail?: string;
  analysisStatus?: string;
  injectionDetected?: boolean | null;
  riskLevel?: string;
  confidence?: number;
  reason?: string;
  evidence?: string[];
  recommendedAction?: string;
}

interface AuditEvent {
  id: string;
  ts: string;
  traceId: string;
  userId: string;
  roles: string[];
  tool: string;
  argsRedacted: Record<string, unknown>;
  argsHash: string;
  decision: string;
  reasonCode: string;
  findings: AuditFinding[];
  latencyMs: number;
  trustScore?: {
    total: number;
    maxTotal: number;
    blocks: Array<{
      key: string;
      label: string;
      score: number;
      maxScore: number;
      note: string;
    }>;
  };
  prevHash: string;
  hash: string;
}

interface AuditStats {
  totalEvents: number;
  totalFindings: number;
  byDecision: Record<string, number>;
  byTool: Record<string, number>;
}

interface HealthResponse {
  status: string;
  infra: { postgres: string };
  upstreams: { total: number; connected: number; tools: number };
}

interface UpstreamInfo {
  name: string;
  transport: string;
  riskTier: string;
  enabled: boolean;
  connected: boolean;
  toolCount: number;
  tools: string[];
  error?: string;
}

interface PolicySummary {
  version: string;
  sha256: string;
  defaults: { effect: string };
  roles: string[];
  roleDetails?: Array<{
    name: string;
    allow: Array<{
      tool: string;
      constraints?: Record<string, unknown>;
      rate?: { per_minute?: number };
    }>;
    requireApproval: string[];
  }>;
  responseFilters?: Record<string, Record<string, string>>;
}

interface VerifyResponse {
  valid: boolean;
  totalEvents: number;
  headHash: string;
  firstInvalid?: {
    index: number;
    id: string;
    ts?: string;
    userId?: string;
    tool?: string;
    decision?: string;
    reasonCode?: string;
    reason: string;
    expectedHash?: string;
    actualHash?: string;
  };
}

type TabKey =
  | "audit"
  | "policy"
  | "upstreams"
  | "pinning"
  | "sessions"
  | "approvals"
  | "score";

interface PinnedToolInfo {
  namespacedName: string;
  upstreamName: string;
  toolName: string;
  status: "trusted" | "pending" | "changed" | "revoked";
  pinnedHash: string;
  currentHash: string;
  diff?: Array<{ field: string; oldValue: unknown; newValue: unknown }>;
  poisoningFindings: AuditFinding[];
  squattingFlags: Array<{ targetTool: string; reason: string; distance: number }>;
  updatedAt: string;
  approvedBy?: string;
}

interface SessionRiskInfo {
  sessionId: string;
  userId: string;
  riskScore: number;
  action: "allow" | "warn" | "require_approval" | "block";
  matchedRules: Array<{ ruleId: string; description: string; scoreDelta: number; matchedAt: string }>;
  recentCallCount: number;
  lastUpdatedAt: string;
}

interface ApprovalInfo {
  id: string;
  tool: string;
  argsRedacted: Record<string, unknown>;
  requesterId: string;
  requesterRoles: string[];
  reason: string;
  status: "pending" | "approved" | "denied" | "executed" | "expired";
  createdAt: string;
  expiresAt: string;
  decidedBy?: string;
  decisionComment?: string;
}

interface SecurityScoreRunInfo {
  id: string;
  ranAt: string;
  triggeredBy: string;
  score: number;
  passedTests: number;
  totalTests: number;
  categories: Array<{ category: string; passed: number; total: number; score: number }>;
  results: Array<{
    id: string;
    category: string;
    name: string;
    severity: string;
    expected: string;
    actual: string;
    passed: boolean;
    detail: string;
  }>;
}

const DECISION_STYLE: Record<string, string> = {
  allow: "bg-emerald-50 text-emerald-700 border-emerald-200",
  allow_redacted: "bg-amber-50 text-amber-800 border-amber-200",
  deny: "bg-rose-50 text-rose-700 border-rose-200",
  blocked: "bg-rose-100 text-rose-800 border-rose-300",
  rate_limited: "bg-orange-50 text-orange-700 border-orange-200",
  auth_failed: "bg-red-50 text-red-700 border-red-200",
  require_approval: "bg-violet-50 text-violet-700 border-violet-200",
  upstream_error: "bg-zinc-100 text-zinc-700 border-zinc-300",
};

const ENV_API_BASE = (
  (import.meta as { env?: { VITE_API_URL?: string } }).env?.VITE_API_URL ?? ""
).replace(/\/$/, "");

export default function App() {
  const [gatewayUrl, setGatewayUrl] = useState<string>(
    () => localStorage.getItem("mcp_gateway_api_url") ?? ENV_API_BASE
  );
  const [gatewayUrlInput, setGatewayUrlInput] = useState(gatewayUrl);
  const [token, setToken] = useState<string>(
    () => localStorage.getItem("mcp_gateway_jwt") ?? ""
  );
  const [tokenInput, setTokenInput] = useState(token);
  const [tab, setTab] = useState<TabKey>("audit");
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [stats, setStats] = useState<AuditStats | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [policy, setPolicy] = useState<PolicySummary | null>(null);
  const [upstreams, setUpstreams] = useState<UpstreamInfo[]>([]);
  const [verification, setVerification] = useState<VerifyResponse | null>(null);
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  const [pinnedTools, setPinnedTools] = useState<PinnedToolInfo[]>([]);
  const [pinMode, setPinMode] = useState<string>("trust_on_first_use");
  const [sessions, setSessions] = useState<SessionRiskInfo[]>([]);
  const [approvals, setApprovals] = useState<ApprovalInfo[]>([]);
  const [approvalComment, setApprovalComment] = useState<Record<string, string>>({});
  const [scoreRuns, setScoreRuns] = useState<SecurityScoreRunInfo[]>([]);
  const [runningScore, setRunningScore] = useState(false);

  const [decisionFilter, setDecisionFilter] = useState("");
  const [toolFilter, setToolFilter] = useState("");
  const [userFilter, setUserFilter] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const authHeaders = useMemo<Record<string, string>>(() => {
    const headers: Record<string, string> = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    return headers;
  }, [token]);

  const apiUrl = useCallback(
    (path: string) => {
      const base = gatewayUrl.trim().replace(/\/$/, "");
      return base ? `${base}${path}` : path;
    },
    [gatewayUrl]
  );

  const fetchPublic = useCallback(async () => {
    try {
      const [hRes, uRes] = await Promise.all([
        fetch(apiUrl("/health")),
        fetch(apiUrl("/api/upstreams")),
      ]);
      if (hRes.ok) setHealth((await hRes.json()) as HealthResponse);
      if (uRes.ok) {
        const uData = (await uRes.json()) as { upstreams: UpstreamInfo[] };
        setUpstreams(uData.upstreams);
      }
    } catch {
      // Gateway might still be starting
    }
  }, [apiUrl]);

  const fetchProtected = useCallback(async () => {
    if (!token) return;
    setErrorMsg(null);
    const params = new URLSearchParams({ limit: "100" });
    if (decisionFilter) params.set("decision", decisionFilter);
    if (toolFilter) params.set("tool", toolFilter);
    if (userFilter) params.set("userId", userFilter);

    try {
      const [auditRes, statsRes, policyRes, pinRes, sessRes, apprRes, scoreRes] = await Promise.all([
        fetch(apiUrl(`/api/audit?${params.toString()}`), { headers: authHeaders }),
        fetch(apiUrl("/api/audit/stats"), { headers: authHeaders }),
        fetch(apiUrl("/api/policy"), { headers: authHeaders }),
        fetch(apiUrl("/api/pinned-tools"), { headers: authHeaders }),
        fetch(apiUrl("/api/sessions/risk"), { headers: authHeaders }),
        fetch(apiUrl("/api/approvals"), { headers: authHeaders }),
        fetch(apiUrl("/api/security-score/history"), { headers: authHeaders }),
      ]);

      if (auditRes.status === 401) {
        setErrorMsg("JWT rejected (401). Generate a valid token with `npm run auth:token`.");
        return;
      }

      if (auditRes.ok) {
        const data = (await auditRes.json()) as { events: AuditEvent[] };
        setEvents(data.events);
      }
      if (statsRes.ok) setStats((await statsRes.json()) as AuditStats);
      if (policyRes.ok) setPolicy((await policyRes.json()) as PolicySummary);
      if (pinRes.ok) {
        const pData = (await pinRes.json()) as { mode: string; tools: PinnedToolInfo[] };
        setPinMode(pData.mode);
        setPinnedTools(pData.tools);
      }
      if (sessRes.ok) {
        const sData = (await sessRes.json()) as { sessions: SessionRiskInfo[] };
        setSessions(sData.sessions);
      }
      if (apprRes.ok) {
        const aData = (await apprRes.json()) as { approvals: ApprovalInfo[] };
        setApprovals(aData.approvals);
      }
      if (scoreRes.ok) {
        const scData = (await scoreRes.json()) as { runs: SecurityScoreRunInfo[] };
        setScoreRuns(scData.runs);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to reach gateway");
    }
  }, [token, authHeaders, decisionFilter, toolFilter, userFilter, apiUrl]);

  useEffect(() => {
    void fetchPublic();
    void fetchProtected();
  }, [fetchPublic, fetchProtected]);

  useEffect(() => {
    if (!autoRefresh || !token) return;
    const id = setInterval(() => {
      void fetchPublic();
      void fetchProtected();
    }, 5000);
    return () => clearInterval(id);
  }, [autoRefresh, token, fetchPublic, fetchProtected]);

  const handleSaveToken = () => {
    const trimmedUrl = gatewayUrlInput.trim().replace(/\/$/, "");
    localStorage.setItem("mcp_gateway_api_url", trimmedUrl);
    setGatewayUrl(trimmedUrl);

    const trimmed = tokenInput.trim();
    localStorage.setItem("mcp_gateway_jwt", trimmed);
    setToken(trimmed);
  };

  const handleVerifyChain = async () => {
    if (!token) return;
    const res = await fetch(apiUrl("/api/audit/verify"), { headers: authHeaders });
    const data = (await res.json()) as VerifyResponse;
    setVerification(data);
  };

  const handleExport = async (format: "csv" | "json") => {
    if (!token) return;
    const res = await fetch(apiUrl(`/api/audit/export?format=${format}`), {
      headers: authHeaders,
    });
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `audit-events.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handlePinAction = async (name: string, action: "approve" | "revoke") => {
    if (!token) return;
    const res = await fetch(apiUrl(`/api/pinned-tools/${encodeURIComponent(name)}/${action}`), {
      method: "POST",
      headers: authHeaders,
    });
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { message?: string };
      setErrorMsg(err.message ?? `Failed to ${action} pinned tool`);
      return;
    }
    void fetchProtected();
  };

  const handleRefreshPins = async () => {
    if (!token) return;
    await fetch(apiUrl("/api/pinned-tools/refresh"), { method: "POST", headers: authHeaders });
    void fetchProtected();
  };

  const handleApprovalDecision = async (id: string, action: "approve" | "deny") => {
    if (!token) return;
    const res = await fetch(apiUrl(`/api/approvals/${id}/${action}`), {
      method: "POST",
      headers: { ...authHeaders, "Content-Type": "application/json" },
      body: JSON.stringify({ comment: approvalComment[id] ?? undefined }),
    });
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { message?: string };
      setErrorMsg(err.message ?? `Approval ${action} failed`);
      return;
    }
    void fetchProtected();
  };

  const handleResetSession = async (sessionId: string) => {
    if (!token) return;
    await fetch(apiUrl(`/api/sessions/${encodeURIComponent(sessionId)}/reset`), {
      method: "POST",
      headers: authHeaders,
    });
    void fetchProtected();
  };

  const handleRunSecurityScore = async () => {
    if (!token) return;
    setRunningScore(true);
    try {
      const res = await fetch(apiUrl("/api/security-score/run"), {
        method: "POST",
        headers: authHeaders,
      });
      if (!res.ok) {
        const err = (await res.json().catch(() => ({}))) as { message?: string };
        setErrorMsg(err.message ?? "Failed to run security score suite");
      }
      await fetchProtected();
    } finally {
      setRunningScore(false);
    }
  };

  const allowedCount =
    (stats?.byDecision["allow"] ?? 0) +
    (stats?.byDecision["allow_redacted"] ?? 0);

  const blockedCount =
    (stats?.byDecision["deny"] ?? 0) +
    (stats?.byDecision["blocked"] ?? 0) +
    (stats?.byDecision["rate_limited"] ?? 0) +
    (stats?.byDecision["auth_failed"] ?? 0);

  const pgOk = health?.infra.postgres === "connected";

  return (
    <div className="min-h-screen bg-[#f6f7f9] text-zinc-900">
      {/* Top Bar */}
      <header className="border-b border-zinc-200 bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5">
          <div className="flex items-center gap-8">
            <div className="flex items-center gap-2.5 py-3">
              <div className="flex h-7 w-7 items-center justify-center rounded bg-zinc-900 text-xs font-bold text-white">
                MS
              </div>
              <div className="leading-tight">
                <span className="text-sm font-semibold tracking-tight text-zinc-900">
                  MCP Sentinel
                </span>
                <span className="ml-2 hidden text-xs text-zinc-400 sm:inline">
                  Security Gateway
                </span>
              </div>
            </div>

            <nav className="flex flex-wrap items-center gap-1 self-stretch">
              {(
                [
                  ["audit", "Audit Log"],
                  ["pinning", "Pinned Tools"],
                  ["sessions", "Session Risk"],
                  ["approvals", "Approvals"],
                  ["score", "Security Score"],
                  ["policy", "RBAC Policy"],
                  ["upstreams", "Upstreams"],
                ] as const
              ).map(([key, label]) => {
                const pendingApprovals =
                  key === "approvals"
                    ? approvals.filter((a) => a.status === "pending").length
                    : 0;
                return (
                  <button
                    key={key}
                    onClick={() => setTab(key)}
                    className={`border-b-2 px-3 py-3.5 text-sm font-medium transition-colors ${tab === key
                      ? "border-zinc-900 text-zinc-900"
                      : "border-transparent text-zinc-500 hover:text-zinc-800"
                      }`}
                  >
                    {label}
                    {pendingApprovals > 0 && (
                      <span className="ml-1.5 rounded-full bg-rose-600 px-1.5 py-0.5 text-[10px] font-semibold text-white">
                        {pendingApprovals}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-4 py-2 text-xs text-zinc-600">
            <span className="flex items-center gap-1.5">
              <span
                className={`h-2 w-2 rounded-full ${(health?.upstreams.connected ?? 0) > 0
                  ? "bg-emerald-500"
                  : "bg-zinc-400"
                  }`}
              />
              Upstreams: <strong className="font-medium text-zinc-900">{health?.upstreams.connected ?? 0}/{health?.upstreams.total ?? 0}</strong>
            </span>
            <span className="text-zinc-300">|</span>
            <span>
              Tools: <strong className="font-medium text-zinc-900">{health?.upstreams.tools ?? 0}</strong>
            </span>
            <span className="text-zinc-300">|</span>
            <span className="flex items-center gap-1.5">
              <span
                className={`h-2 w-2 rounded-full ${pgOk ? "bg-emerald-500" : "bg-amber-500"
                  }`}
              />
              Postgres: <strong className="font-medium text-zinc-900">{health?.infra.postgres ?? "unknown"}</strong>
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 px-5 py-5">
        {/* Connection / Auth Strip */}
        <section className="rounded-md border border-zinc-200 bg-white px-4 py-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <input
              type="url"
              value={gatewayUrlInput}
              onChange={(e) => setGatewayUrlInput(e.target.value)}
              placeholder="Gateway URL (blank = local proxy, or e.g. http://localhost:5000)"
              className="w-60 rounded border border-zinc-300 bg-zinc-50 px-2.5 py-1.5 font-mono text-xs text-zinc-900 placeholder:font-sans placeholder:text-zinc-400 focus:border-zinc-900 focus:bg-white focus:outline-none"
            />
            <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-600">
              <KeyRound className="h-3.5 w-3.5 text-zinc-400" />
              <span>Bearer Token</span>
            </div>
            <input
              type="password"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="Paste JWT (npm run auth:token -- --user aarav --role admin-agent)"
              className="min-w-[260px] flex-1 rounded border border-zinc-300 bg-zinc-50 px-2.5 py-1.5 font-mono text-xs text-zinc-900 placeholder:font-sans placeholder:text-zinc-400 focus:border-zinc-900 focus:bg-white focus:outline-none"
            />
            <button
              onClick={handleSaveToken}
              className="rounded bg-zinc-900 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-zinc-800"
            >
              Connect
            </button>
            <button
              onClick={() => void fetchProtected()}
              className="flex items-center gap-1.5 rounded border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
            <label className="ml-auto flex cursor-pointer items-center gap-1.5 text-xs text-zinc-600">
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
                className="accent-zinc-900"
              />
              Auto-refresh (5s)
            </label>
          </div>
          {errorMsg && (
            <p className="mt-2 text-xs font-medium text-rose-600">{errorMsg}</p>
          )}
        </section>

        {/* Unified Summary Strip */}
        <section className="grid grid-cols-2 divide-y divide-zinc-200 rounded-md border border-zinc-200 bg-white lg:grid-cols-4 lg:divide-x lg:divide-y-0">
          <div className="px-4 py-3.5">
            <div className="text-xs font-medium text-zinc-500">Total Events</div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-900">
              {stats?.totalEvents ?? 0}
            </div>
          </div>
          <div className="px-4 py-3.5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-500">
              <span className="h-2 w-2 rounded-full bg-emerald-500" />
              Allowed Calls
            </div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-900">
              {allowedCount}
            </div>
          </div>
          <div className="px-4 py-3.5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-500">
              <span className="h-2 w-2 rounded-full bg-rose-500" />
              Blocked / Denied
            </div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-900">
              {blockedCount}
            </div>
          </div>
          <div className="px-4 py-3.5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-zinc-500">
              <span className="h-2 w-2 rounded-full bg-amber-500" />
              Security Findings
            </div>
            <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-900">
              {stats?.totalFindings ?? 0}
            </div>
          </div>
        </section>

        {/* Chain Verification Banner */}
        {verification && (
          <div
            className={`rounded-md border border-l-4 px-4 py-3 text-xs ${verification.valid
              ? "border-emerald-200 border-l-emerald-600 bg-emerald-50 text-emerald-900"
              : "border-rose-200 border-l-rose-600 bg-rose-50 text-rose-900"
              }`}
          >
            {verification.valid ? (
              <span>
                Hash chain <strong>VALID</strong> ({verification.totalEvents} events,
                headHash:{" "}
                <code className="rounded bg-emerald-100 px-1 py-0.5 text-[11px]">
                  {verification.headHash}
                </code>
                )
              </span>
            ) : (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <strong>TAMPER DETECTED</strong> in Event #
                    {(verification.firstInvalid?.index ?? 0) + 1} of{" "}
                    {verification.totalEvents}: {verification.firstInvalid?.reason}
                  </div>
                  {verification.firstInvalid?.id && (
                    <button
                      onClick={() => {
                        const targetId = verification.firstInvalid?.id;
                        if (!targetId) return;
                        setTab("audit");
                        setExpandedEventId(targetId);
                        setTimeout(() => {
                          document
                            .getElementById(`event-row-${targetId}`)
                            ?.scrollIntoView({ behavior: "smooth", block: "center" });
                        }, 50);
                      }}
                      className="rounded border border-rose-300 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-800 hover:bg-rose-100"
                    >
                      Inspect Tampered Event
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap gap-x-5 gap-y-1 text-[11px] text-rose-800">
                  {verification.firstInvalid?.userId && (
                    <span>
                      User: <strong>{verification.firstInvalid.userId}</strong>
                    </span>
                  )}
                  {verification.firstInvalid?.tool && (
                    <span>
                      Tool:{" "}
                      <code className="rounded bg-rose-100 px-1 py-0.5">
                        {verification.firstInvalid.tool}
                      </code>
                    </span>
                  )}
                  {verification.firstInvalid?.decision && (
                    <span>
                      Decision: <strong>{verification.firstInvalid.decision}</strong>
                    </span>
                  )}
                  {verification.firstInvalid?.reasonCode && (
                    <span>
                      Reason: <code>{verification.firstInvalid.reasonCode}</code>
                    </span>
                  )}
                  {verification.firstInvalid?.ts && (
                    <span>
                      Time:{" "}
                      <strong>
                        {new Date(verification.firstInvalid.ts).toLocaleString()}
                      </strong>
                    </span>
                  )}
                  {verification.firstInvalid?.id && (
                    <span>
                      ID: <code>{verification.firstInvalid.id}</code>
                    </span>
                  )}
                </div>

                {(verification.firstInvalid?.expectedHash ||
                  verification.firstInvalid?.actualHash) && (
                    <div className="grid gap-1 font-mono text-[11px] text-rose-800 sm:grid-cols-2">
                      <div className="truncate">
                        Expected: {verification.firstInvalid.expectedHash}
                      </div>
                      <div className="truncate">
                        Stored: {verification.firstInvalid.actualHash}
                      </div>
                    </div>
                  )}
              </div>
            )}
          </div>
        )}

        {/* Tab 1: Audit Feed */}
        {tab === "audit" && (
          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  value={userFilter}
                  onChange={(e) => setUserFilter(e.target.value)}
                  placeholder="Filter userId..."
                  className="rounded border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-zinc-900 focus:outline-none"
                />
                <input
                  value={toolFilter}
                  onChange={(e) => setToolFilter(e.target.value)}
                  placeholder="Filter tool (e.g. jira.get_issue)..."
                  className="rounded border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-900 placeholder:text-zinc-400 focus:border-zinc-900 focus:outline-none"
                />
                <select
                  value={decisionFilter}
                  onChange={(e) => setDecisionFilter(e.target.value)}
                  className="rounded border border-zinc-300 bg-white px-2.5 py-1.5 text-xs text-zinc-900 focus:border-zinc-900 focus:outline-none"
                >
                  <option value="">All decisions</option>
                  <option value="allow">allow</option>
                  <option value="allow_redacted">allow_redacted</option>
                  <option value="deny">deny</option>
                  <option value="blocked">blocked</option>
                  <option value="rate_limited">rate_limited</option>
                  <option value="auth_failed">auth_failed</option>
                </select>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  onClick={() => void handleVerifyChain()}
                  disabled={!token}
                  className="flex items-center gap-1.5 rounded border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50 disabled:opacity-40"
                >
                  <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
                  Verify Hash Chain
                </button>
                <button
                  onClick={() => void handleExport("csv")}
                  disabled={!token}
                  className="flex items-center gap-1.5 rounded border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50 disabled:opacity-40"
                >
                  <Download className="h-3.5 w-3.5 text-zinc-500" /> CSV
                </button>
                <button
                  onClick={() => void handleExport("json")}
                  disabled={!token}
                  className="flex items-center gap-1.5 rounded border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50 disabled:opacity-40"
                >
                  <Download className="h-3.5 w-3.5 text-zinc-500" /> JSON
                </button>
              </div>
            </div>

            <div className="overflow-x-auto rounded-md border border-zinc-200 bg-white">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-zinc-200 bg-zinc-50 text-[11px] font-semibold uppercase tracking-wide text-zinc-500">
                  <tr>
                    <th className="px-4 py-2.5">Time</th>
                    <th className="px-4 py-2.5">User / Roles</th>
                    <th className="px-4 py-2.5">Tool</th>
                    <th className="px-4 py-2.5">Decision</th>
                    <th className="px-4 py-2.5">Reason</th>
                    <th className="px-4 py-2.5">Findings</th>
                    <th className="px-4 py-2.5">Trust Score</th>
                    <th className="px-4 py-2.5 text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100">
                  {events.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-4 py-10 text-center text-xs text-zinc-500">
                        {token
                          ? "No audit events match your filter."
                          : "Connect with a JWT above to view audit events."}
                      </td>
                    </tr>
                  ) : (
                    events.map((ev) => {
                      const isExpanded = expandedEventId === ev.id;
                      const isTampered =
                        verification && !verification.valid && verification.firstInvalid?.id === ev.id;
                      return (
                        <Fragment key={ev.id}>
                          <tr
                            id={`event-row-${ev.id}`}
                            onClick={() =>
                              setExpandedEventId((prev) =>
                                prev === ev.id ? null : ev.id
                              )
                            }
                            className={`cursor-pointer transition-colors ${isTampered
                                ? "bg-rose-50 hover:bg-rose-100/70"
                                : isExpanded
                                  ? "bg-zinc-50"
                                  : "hover:bg-zinc-50/70"
                              }`}
                          >
                            <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs tabular-nums text-zinc-500">
                              <span className="mr-1.5 inline-flex align-middle text-zinc-400">
                                {isExpanded ? (
                                  <ChevronDown className="h-3.5 w-3.5" />
                                ) : (
                                  <ChevronRight className="h-3.5 w-3.5" />
                                )}
                              </span>
                              {new Date(ev.ts).toLocaleTimeString()}
                              {isTampered && (
                                <span className="ml-2 rounded border border-rose-300 bg-rose-100 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-rose-800">
                                  TAMPERED
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 text-xs">
                              <span className="font-medium text-zinc-900">
                                {ev.userId}
                              </span>
                              <span className="ml-2 text-zinc-400">
                                {ev.roles.join(", ")}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 font-mono text-xs text-zinc-800">
                              {ev.tool}
                            </td>
                            <td className="px-4 py-2.5">
                              <span
                                className={`inline-block rounded border px-2 py-0.5 text-[11px] font-medium ${DECISION_STYLE[ev.decision] ??
                                  "border-zinc-200 bg-zinc-100 text-zinc-700"
                                  }`}
                              >
                                {ev.decision}
                              </span>
                            </td>
                            <td className="px-4 py-2.5 font-mono text-xs text-zinc-600">
                              {ev.reasonCode}
                            </td>
                            <td className="px-4 py-2.5 text-xs text-zinc-700">
                              <div className="flex items-center gap-1.5">
                                {(() => {
                                  const actionableCount = ev.findings.filter(
                                    (f) => f.action !== "allow" && f.action !== "fallback_deterministic"
                                  ).length;
                                  return (
                                    <span className="tabular-nums font-medium">
                                      {actionableCount > 0 ? actionableCount : "-"}
                                    </span>
                                  );
                                })()}
                                {ev.findings.some(
                                  (f) => f.analyzer === "gemini" && f.injectionDetected === true
                                ) && (
                                  <span className="rounded border border-blue-200 bg-blue-50 px-1.5 py-0.5 text-[10px] font-medium text-blue-700">
                                    AI Analysis
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="px-4 py-2.5 font-mono text-xs tabular-nums">
                              {ev.trustScore ? (
                                <span
                                  className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${
                                    ev.trustScore.total >= 80
                                      ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                                      : ev.trustScore.total >= 50
                                        ? "border-amber-200 bg-amber-50 text-amber-800"
                                        : "border-rose-200 bg-rose-50 text-rose-700"
                                  }`}
                                >
                                  {ev.trustScore.total}/100
                                </span>
                              ) : (
                                <span className="text-zinc-400">-</span>
                              )}
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-zinc-500">
                              {ev.latencyMs}ms
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-zinc-50/70">
                              <td colSpan={8} className="px-4 py-3 text-xs">
                                <div className="rounded-md border border-zinc-200 bg-white p-4">
                                  <div className="mb-3 flex items-center justify-between border-b border-zinc-100 pb-2">
                                    <div className="font-medium text-zinc-900">
                                      Event Detail{" "}
                                      <span className="ml-1 font-mono text-[11px] text-zinc-400">
                                        {ev.id}
                                      </span>
                                    </div>
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setExpandedEventId(null);
                                      }}
                                      className="rounded border border-zinc-300 bg-white px-2 py-0.5 text-xs text-zinc-600 hover:bg-zinc-50 hover:text-zinc-900"
                                    >
                                      Hide
                                    </button>
                                  </div>

                                  {ev.trustScore && (
                                    <div className="mb-3">
                                      <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold uppercase tracking-wide text-zinc-500">
                                        <span>5-Block Call Trust Score</span>
                                        <span className="font-mono text-zinc-900">
                                          {ev.trustScore.total} / {ev.trustScore.maxTotal}
                                        </span>
                                      </div>
                                      <div className="grid gap-2 sm:grid-cols-5">
                                        {ev.trustScore.blocks.map((b) => (
                                          <div
                                            key={b.key}
                                            className="rounded border border-zinc-200 bg-zinc-50 p-2"
                                          >
                                            <div className="flex items-center justify-between text-[11px]">
                                              <span className="font-medium text-zinc-800">{b.label}</span>
                                              <span className="font-mono font-semibold tabular-nums">
                                                {b.score}/{b.maxScore}
                                              </span>
                                            </div>
                                            <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-zinc-200">
                                              <div
                                                className={`h-full ${
                                                  b.score >= 16
                                                    ? "bg-emerald-500"
                                                    : b.score >= 10
                                                      ? "bg-amber-500"
                                                      : "bg-rose-500"
                                                }`}
                                                style={{ width: `${(b.score / b.maxScore) * 100}%` }}
                                              />
                                            </div>
                                            <div className="mt-1 truncate text-[10px] text-zinc-500" title={b.note}>
                                              {b.note}
                                            </div>
                                          </div>
                                        ))}
                                      </div>
                                    </div>
                                  )}

                                  {ev.findings.length > 0 && (
                                    <div className="mb-3 space-y-2">
                                      <div className="text-[11px] font-semibold uppercase tracking-wide text-zinc-500">
                                        Findings &amp; Analysis
                                      </div>
                                      {ev.findings.map((f, idx) => (
                                        <div
                                          key={`${f.detector}-${idx}`}
                                          className="space-y-1.5 rounded border border-zinc-200 bg-zinc-50 p-3"
                                        >
                                          <div className="flex flex-wrap items-center gap-2">
                                            <span className="font-mono font-semibold text-zinc-900">
                                              {(f.analyzer ?? f.detector) === "gemini"
                                                ? "AI Analysis"
                                                : (f.analyzer ?? f.detector)}
                                            </span>
                                            <span className="rounded border border-zinc-200 bg-white px-1.5 py-0.5 text-[11px] text-zinc-700">
                                              action: {f.action}
                                            </span>
                                            {f.analysisStatus && (
                                              <span className="rounded border border-zinc-200 bg-white px-1.5 py-0.5 text-[11px] text-zinc-700">
                                                status: {f.analysisStatus}
                                              </span>
                                            )}
                                            {f.riskLevel && (
                                              <span className="rounded border border-amber-200 bg-amber-50 px-1.5 py-0.5 text-[11px] font-medium text-amber-800">
                                                risk: {f.riskLevel}
                                              </span>
                                            )}
                                            {typeof f.confidence === "number" && (
                                              <span className="text-[11px] text-zinc-500">
                                                confidence: {(f.confidence * 100).toFixed(0)}%
                                              </span>
                                            )}
                                            {f.recommendedAction && (
                                              <span className="text-[11px] font-medium text-emerald-700">
                                                recommended: {f.recommendedAction}
                                              </span>
                                            )}
                                          </div>
                                          {f.reason && (
                                            <p className="text-zinc-700">
                                              Reason: {f.reason}
                                            </p>
                                          )}
                                          {f.evidence && f.evidence.length > 0 && (
                                            <p className="text-rose-700">
                                              Evidence: {f.evidence.join(" | ")}
                                            </p>
                                          )}
                                        </div>
                                      ))}
                                    </div>
                                  )}

                                  <pre className="overflow-x-auto rounded border border-zinc-200 bg-zinc-50 p-3 text-[11px] leading-relaxed text-zinc-800">
                                    {JSON.stringify(ev, null, 2)}
                                  </pre>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {/* Tab 2: Policy Viewer */}
        {tab === "policy" && (
          <section className="space-y-4">
            {!policy ? (
              <div className="rounded-md border border-zinc-200 bg-white p-6 text-xs text-zinc-500">
                Connect with a JWT to inspect the active RBAC policy.
              </div>
            ) : (
              <>
                <div className="rounded-md border border-zinc-200 bg-white px-4 py-3 text-xs">
                  <div className="flex flex-wrap items-center gap-6">
                    <div>
                      <span className="text-zinc-500">Version:</span>{" "}
                      <strong className="font-semibold text-zinc-900">
                        v{policy.version}
                      </strong>
                    </div>
                    <div>
                      <span className="text-zinc-500">Default Effect:</span>{" "}
                      <strong className="font-semibold text-rose-700">
                        {policy.defaults.effect}
                      </strong>
                    </div>
                    <div>
                      <span className="text-zinc-500">SHA-256:</span>{" "}
                      <code className="rounded bg-zinc-100 px-1.5 py-0.5 text-[11px] text-zinc-800">
                        {policy.sha256}
                      </code>
                    </div>
                  </div>
                </div>

                <div className="grid gap-4 md:grid-cols-2">
                  {policy.roleDetails?.map((role) => (
                    <div
                      key={role.name}
                      className="rounded-md border border-zinc-200 bg-white p-4"
                    >
                      <div className="mb-3 flex items-center justify-between border-b border-zinc-100 pb-2">
                        <h3 className="text-sm font-semibold text-zinc-900">
                          {role.name}
                        </h3>
                        <span className="text-xs text-zinc-400">
                          {role.allow.length} rules
                        </span>
                      </div>
                      <ul className="space-y-2 text-xs">
                        {role.allow.map((rule, i) => (
                          <li
                            key={`${role.name}-${rule.tool}-${i}`}
                            className="rounded border border-zinc-200 bg-zinc-50 p-2.5"
                          >
                            <div className="font-mono font-medium text-zinc-900">
                              {rule.tool}
                            </div>
                            {rule.constraints && (
                              <div className="mt-1 font-mono text-[11px] text-zinc-600">
                                constraints: {JSON.stringify(rule.constraints)}
                              </div>
                            )}
                            {rule.rate?.per_minute && (
                              <div className="mt-1 text-[11px] font-medium text-amber-700">
                                rate limit: {rule.rate.per_minute}/min
                              </div>
                            )}
                          </li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </div>
              </>
            )}
          </section>
        )}

        {/* Tab 3: Upstreams */}
        {tab === "upstreams" && (
          <section className="grid gap-4 md:grid-cols-2">
            {upstreams.map((u) => (
              <div
                key={u.name}
                className="rounded-md border border-zinc-200 bg-white p-4"
              >
                <div className="flex items-center justify-between border-b border-zinc-100 pb-2.5">
                  <h3 className="text-sm font-semibold text-zinc-900">{u.name}</h3>
                  <span
                    className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] font-medium ${u.connected
                      ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                      : "border-rose-200 bg-rose-50 text-rose-700"
                      }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${u.connected ? "bg-emerald-500" : "bg-rose-500"
                        }`}
                    />
                    {u.connected ? "connected" : "disconnected"}
                  </span>
                </div>
                <p className="mt-2.5 text-xs text-zinc-500">
                  Transport: <span className="font-medium text-zinc-800">{u.transport}</span>
                  {" · "}
                  Risk tier: <span className="font-medium text-zinc-800">{u.riskTier}</span>
                </p>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {u.tools.map((t) => (
                    <span
                      key={t}
                      className="rounded border border-zinc-200 bg-zinc-50 px-2 py-0.5 font-mono text-xs text-zinc-800"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </section>
        )}

        {/* Tab 4: Pinned Tools */}
        {tab === "pinning" && (
          <section className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-zinc-200 bg-white px-4 py-3 text-xs">
              <div>
                Pinning Mode: <strong className="font-mono text-zinc-900">{pinMode}</strong>
                <span className="ml-3 text-zinc-500">
                  ({pinnedTools.length} tools tracked)
                </span>
              </div>
              <button
                onClick={() => void handleRefreshPins()}
                disabled={!token}
                className="flex items-center gap-1.5 rounded border border-zinc-300 bg-white px-3 py-1.5 text-xs font-medium text-zinc-700 hover:bg-zinc-50 disabled:opacity-40"
              >
                <RefreshCw className="h-3.5 w-3.5" /> Refresh Upstreams
              </button>
            </div>

            {pinnedTools.length === 0 ? (
              <div className="rounded-md border border-zinc-200 bg-white p-6 text-xs text-zinc-500">
                {token ? "No pinned tools recorded yet." : "Connect with a JWT to inspect pinned tools."}
              </div>
            ) : (
              <div className="space-y-3">
                {pinnedTools.map((pt) => (
                  <div
                    key={pt.namespacedName}
                    className={`rounded-md border bg-white p-4 text-xs ${
                      pt.status === "changed"
                        ? "border-rose-300"
                        : pt.status === "pending"
                          ? "border-amber-300"
                          : "border-zinc-200"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-100 pb-2.5">
                      <div className="flex items-center gap-2.5">
                        <span className="font-mono text-sm font-semibold text-zinc-900">
                          {pt.namespacedName}
                        </span>
                        <span
                          className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                            pt.status === "trusted"
                              ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                              : pt.status === "changed"
                                ? "border-rose-200 bg-rose-50 text-rose-700"
                                : pt.status === "pending"
                                  ? "border-amber-200 bg-amber-50 text-amber-800"
                                  : "border-zinc-300 bg-zinc-100 text-zinc-700"
                          }`}
                        >
                          {pt.status}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        {(pt.status === "changed" || pt.status === "pending") && (
                          <button
                            onClick={() => void handlePinAction(pt.namespacedName, "approve")}
                            className="rounded bg-zinc-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-zinc-800"
                          >
                            Approve &amp; Pin
                          </button>
                        )}
                        {pt.status !== "revoked" && (
                          <button
                            onClick={() => void handlePinAction(pt.namespacedName, "revoke")}
                            className="rounded border border-rose-300 bg-white px-2.5 py-1 text-[11px] font-medium text-rose-700 hover:bg-rose-50"
                          >
                            Revoke
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="mt-2.5 grid gap-2 font-mono text-[11px] text-zinc-600 sm:grid-cols-2">
                      <div className="truncate">Pinned Hash: {pt.pinnedHash}</div>
                      <div className="truncate">Current Hash: {pt.currentHash}</div>
                    </div>

                    {pt.diff && pt.diff.length > 0 && (
                      <div className="mt-3 space-y-2">
                        <div className="text-[11px] font-semibold uppercase tracking-wide text-rose-700">
                          Definition Diff Detected
                        </div>
                        {pt.diff.map((d) => (
                          <div
                            key={d.field}
                            className="grid gap-2 rounded border border-rose-200 bg-rose-50/50 p-2.5 sm:grid-cols-2"
                          >
                            <div>
                              <div className="font-semibold text-zinc-700">Old ({d.field})</div>
                              <pre className="mt-1 whitespace-pre-wrap font-mono text-[11px] text-zinc-700">
                                {typeof d.oldValue === "string" ? d.oldValue : JSON.stringify(d.oldValue, null, 2)}
                              </pre>
                            </div>
                            <div>
                              <div className="font-semibold text-rose-800">New ({d.field})</div>
                              <pre className="mt-1 whitespace-pre-wrap font-mono text-[11px] text-rose-900">
                                {typeof d.newValue === "string" ? d.newValue : JSON.stringify(d.newValue, null, 2)}
                              </pre>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}

                    {(pt.poisoningFindings.length > 0 || pt.squattingFlags.length > 0) && (
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {pt.poisoningFindings.map((f, idx) => (
                          <span
                            key={idx}
                            className="rounded border border-rose-200 bg-rose-50 px-2 py-0.5 text-[11px] text-rose-800"
                          >
                            {f.category}: {f.detail}
                          </span>
                        ))}
                        {pt.squattingFlags.map((sq, idx) => (
                          <span
                            key={idx}
                            className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] text-amber-800"
                          >
                            squatting: {sq.reason} ({sq.targetTool})
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Tab 5: Session Risk */}
        {tab === "sessions" && (
          <section className="space-y-3">
            {sessions.length === 0 ? (
              <div className="rounded-md border border-zinc-200 bg-white p-6 text-xs text-zinc-500">
                {token ? "No active sessions tracked yet." : "Connect with a JWT to inspect session risk."}
              </div>
            ) : (
              <div className="overflow-x-auto rounded-md border border-zinc-200 bg-white">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-zinc-200 bg-zinc-50 text-[11px] font-semibold uppercase tracking-wide text-zinc-500">
                    <tr>
                      <th className="px-4 py-2.5">Session</th>
                      <th className="px-4 py-2.5">User</th>
                      <th className="px-4 py-2.5">Risk Score</th>
                      <th className="px-4 py-2.5">Action</th>
                      <th className="px-4 py-2.5">Matched Rules</th>
                      <th className="px-4 py-2.5">Calls</th>
                      <th className="px-4 py-2.5 text-right">Reset</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-100">
                    {sessions.map((s) => (
                      <tr key={s.sessionId}>
                        <td className="px-4 py-2.5 font-mono text-zinc-800">{s.sessionId}</td>
                        <td className="px-4 py-2.5 font-medium text-zinc-900">{s.userId}</td>
                        <td className="px-4 py-2.5">
                          <div className="flex items-center gap-2">
                            <div className="h-2 w-24 overflow-hidden rounded-full bg-zinc-200">
                              <div
                                className={`h-full ${
                                  s.riskScore >= 85
                                    ? "bg-rose-600"
                                    : s.riskScore >= 60
                                      ? "bg-amber-500"
                                      : s.riskScore >= 30
                                        ? "bg-yellow-500"
                                        : "bg-emerald-500"
                                }`}
                                style={{ width: `${Math.min(100, s.riskScore)}%` }}
                              />
                            </div>
                            <span className="font-mono font-semibold tabular-nums">
                              {s.riskScore}/100
                            </span>
                          </div>
                        </td>
                        <td className="px-4 py-2.5">
                          <span
                            className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                              s.action === "block"
                                ? "border-rose-200 bg-rose-50 text-rose-700"
                                : s.action === "require_approval"
                                  ? "border-violet-200 bg-violet-50 text-violet-700"
                                  : s.action === "warn"
                                    ? "border-amber-200 bg-amber-50 text-amber-800"
                                    : "border-emerald-200 bg-emerald-50 text-emerald-700"
                            }`}
                          >
                            {s.action}
                          </span>
                        </td>
                        <td className="px-4 py-2.5">
                          {s.matchedRules.length === 0 ? (
                            <span className="text-zinc-400">-</span>
                          ) : (
                            <div className="flex flex-wrap gap-1">
                              {s.matchedRules.map((m, idx) => (
                                <span
                                  key={idx}
                                  className="rounded border border-zinc-200 bg-zinc-50 px-1.5 py-0.5 font-mono text-[10px]"
                                >
                                  {m.ruleId} (+{m.scoreDelta})
                                </span>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono tabular-nums">{s.recentCallCount}</td>
                        <td className="px-4 py-2.5 text-right">
                          <button
                            onClick={() => void handleResetSession(s.sessionId)}
                            className="rounded border border-zinc-300 bg-white px-2 py-0.5 text-[11px] text-zinc-700 hover:bg-zinc-50"
                          >
                            Reset
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {/* Tab 6: Human-in-the-Loop Approvals */}
        {tab === "approvals" && (
          <section className="space-y-3">
            {approvals.length === 0 ? (
              <div className="rounded-md border border-zinc-200 bg-white p-6 text-xs text-zinc-500">
                {token ? "No approval requests in queue." : "Connect with a JWT to manage approvals."}
              </div>
            ) : (
              <div className="space-y-3">
                {approvals.map((a) => (
                  <div
                    key={a.id}
                    className="rounded-md border border-zinc-200 bg-white p-4 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-100 pb-2.5">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="font-mono text-sm font-semibold text-zinc-900">
                          {a.tool}
                        </span>
                        <span
                          className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                            a.status === "pending"
                              ? "border-amber-200 bg-amber-50 text-amber-800"
                              : a.status === "approved" || a.status === "executed"
                                ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                                : "border-rose-200 bg-rose-50 text-rose-700"
                          }`}
                        >
                          {a.status}
                        </span>
                        <span className="text-zinc-500">
                          Requester: <strong className="text-zinc-900">{a.requesterId}</strong> (
                          {a.requesterRoles.join(", ")})
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-zinc-400">
                        Expires: {new Date(a.expiresAt).toLocaleTimeString()}
                      </span>
                    </div>

                    <p className="mt-2 text-zinc-700">Reason: {a.reason}</p>
                    <pre className="mt-2 overflow-x-auto rounded border border-zinc-200 bg-zinc-50 p-2.5 text-[11px] text-zinc-800">
                      {JSON.stringify(a.argsRedacted, null, 2)}
                    </pre>

                    {a.status === "pending" ? (
                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        <input
                          value={approvalComment[a.id] ?? ""}
                          onChange={(e) =>
                            setApprovalComment((prev) => ({ ...prev, [a.id]: e.target.value }))
                          }
                          placeholder="Optional decision comment..."
                          className="min-w-[220px] flex-1 rounded border border-zinc-300 bg-zinc-50 px-2.5 py-1 text-xs focus:border-zinc-900 focus:bg-white focus:outline-none"
                        />
                        <button
                          onClick={() => void handleApprovalDecision(a.id, "approve")}
                          className="rounded bg-emerald-700 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-800"
                        >
                          Approve
                        </button>
                        <button
                          onClick={() => void handleApprovalDecision(a.id, "deny")}
                          className="rounded bg-rose-700 px-3 py-1 text-xs font-medium text-white hover:bg-rose-800"
                        >
                          Deny
                        </button>
                      </div>
                    ) : (
                      a.decidedBy && (
                        <div className="mt-2 text-[11px] text-zinc-500">
                          Decided by <strong>{a.decidedBy}</strong>
                          {a.decisionComment ? ` — "${a.decisionComment}"` : ""}
                        </div>
                      )
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Tab 7: Security Score */}
        {tab === "score" && (
          <section className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-zinc-200 bg-white px-4 py-3">
              <div>
                <div className="text-xs font-medium text-zinc-500">
                  Latest Weighted Security Score
                </div>
                <div className="mt-0.5 text-2xl font-semibold tabular-nums text-zinc-900">
                  {scoreRuns[0] ? `${scoreRuns[0].score}/100` : "Not run yet"}
                  {scoreRuns[0] && (
                    <span className="ml-2 text-xs font-normal text-zinc-500">
                      ({scoreRuns[0].passedTests}/{scoreRuns[0].totalTests} tests passed)
                    </span>
                  )}
                </div>
              </div>
              <button
                onClick={() => void handleRunSecurityScore()}
                disabled={!token || runningScore}
                className="rounded bg-zinc-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-zinc-800 disabled:opacity-40"
              >
                {runningScore ? "Running Suite..." : "Run Attack & Score Suite"}
              </button>
            </div>

            {scoreRuns[0] && (
              <>
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  {scoreRuns[0].categories.map((cat) => (
                    <div
                      key={cat.category}
                      className="rounded-md border border-zinc-200 bg-white p-3.5 text-xs"
                    >
                      <div className="font-mono text-[11px] text-zinc-500">{cat.category}</div>
                      <div className="mt-1 flex items-baseline justify-between">
                        <span className="text-lg font-semibold tabular-nums text-zinc-900">
                          {cat.score}/100
                        </span>
                        <span className="text-zinc-500">
                          {cat.passed}/{cat.total} passed
                        </span>
                      </div>
                    </div>
                  ))}
                </div>

                <div className="overflow-x-auto rounded-md border border-zinc-200 bg-white">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-zinc-200 bg-zinc-50 text-[11px] font-semibold uppercase tracking-wide text-zinc-500">
                      <tr>
                        <th className="px-4 py-2.5">ID</th>
                        <th className="px-4 py-2.5">Category</th>
                        <th className="px-4 py-2.5">Test</th>
                        <th className="px-4 py-2.5">Severity</th>
                        <th className="px-4 py-2.5">Result</th>
                        <th className="px-4 py-2.5">Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-zinc-100">
                      {scoreRuns[0].results.map((r) => (
                        <tr key={r.id} className={r.passed ? "" : "bg-rose-50"}>
                          <td className="px-4 py-2 font-mono text-zinc-600">{r.id}</td>
                          <td className="px-4 py-2 font-mono text-zinc-700">{r.category}</td>
                          <td className="px-4 py-2 font-medium text-zinc-900">{r.name}</td>
                          <td className="px-4 py-2">{r.severity}</td>
                          <td className="px-4 py-2">
                            <span
                              className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                                r.passed
                                  ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                                  : "border-rose-200 bg-rose-50 text-rose-700"
                              }`}
                            >
                              {r.passed ? "PASS" : "FAIL"}
                            </span>
                          </td>
                          <td className="px-4 py-2 font-mono text-zinc-600">{r.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                {scoreRuns.length > 1 && (
                  <div className="rounded-md border border-zinc-200 bg-white p-4 text-xs">
                    <div className="mb-2 font-semibold text-zinc-900">Past Run Trend</div>
                    <div className="space-y-1.5">
                      {scoreRuns.slice(0, 10).map((run) => (
                        <div
                          key={run.id}
                          className="flex items-center justify-between border-b border-zinc-100 pb-1 last:border-0"
                        >
                          <span className="font-mono text-zinc-500">
                            {new Date(run.ranAt).toLocaleString()} (by {run.triggeredBy})
                          </span>
                          <span className="font-mono font-semibold text-zinc-900">
                            {run.score}/100 ({run.passedTests}/{run.totalTests})
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
