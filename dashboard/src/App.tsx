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

type TabKey = "audit" | "policy" | "upstreams";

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

export default function App() {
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

  const [decisionFilter, setDecisionFilter] = useState("");
  const [toolFilter, setToolFilter] = useState("");
  const [userFilter, setUserFilter] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const authHeaders = useMemo<Record<string, string>>(() => {
    const headers: Record<string, string> = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    return headers;
  }, [token]);

  const fetchPublic = useCallback(async () => {
    try {
      const [hRes, uRes] = await Promise.all([
        fetch("/health"),
        fetch("/api/upstreams"),
      ]);
      if (hRes.ok) setHealth((await hRes.json()) as HealthResponse);
      if (uRes.ok) {
        const uData = (await uRes.json()) as { upstreams: UpstreamInfo[] };
        setUpstreams(uData.upstreams);
      }
    } catch {
      // Gateway might still be starting
    }
  }, []);

  const fetchProtected = useCallback(async () => {
    if (!token) return;
    setErrorMsg(null);
    const params = new URLSearchParams({ limit: "100" });
    if (decisionFilter) params.set("decision", decisionFilter);
    if (toolFilter) params.set("tool", toolFilter);
    if (userFilter) params.set("userId", userFilter);

    try {
      const [auditRes, statsRes, policyRes] = await Promise.all([
        fetch(`/api/audit?${params.toString()}`, { headers: authHeaders }),
        fetch("/api/audit/stats", { headers: authHeaders }),
        fetch("/api/policy", { headers: authHeaders }),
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
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to reach gateway");
    }
  }, [token, authHeaders, decisionFilter, toolFilter, userFilter]);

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
    const trimmed = tokenInput.trim();
    localStorage.setItem("mcp_gateway_jwt", trimmed);
    setToken(trimmed);
  };

  const handleVerifyChain = async () => {
    if (!token) return;
    const res = await fetch("/api/audit/verify", { headers: authHeaders });
    const data = (await res.json()) as VerifyResponse;
    setVerification(data);
  };

  const handleExport = async (format: "csv" | "json") => {
    if (!token) return;
    const res = await fetch(`/api/audit/export?format=${format}`, {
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

            <nav className="flex items-center gap-1 self-stretch">
              {(
                [
                  ["audit", "Audit Log"],
                  ["policy", "RBAC Policy"],
                  ["upstreams", "Upstreams"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  onClick={() => setTab(key)}
                  className={`border-b-2 px-3 py-3.5 text-sm font-medium transition-colors ${tab === key
                    ? "border-zinc-900 text-zinc-900"
                    : "border-transparent text-zinc-500 hover:text-zinc-800"
                    }`}
                >
                  {label}
                </button>
              ))}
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
                    <th className="px-4 py-2.5 text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100">
                  {events.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-4 py-10 text-center text-xs text-zinc-500">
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
                                <span className="tabular-nums font-medium">
                                  {ev.findings.length > 0 ? ev.findings.length : "-"}
                                </span>
                                {ev.findings.some((f) => f.analyzer === "gemini") && (
                                  <span className="rounded border border-blue-200 bg-blue-50 px-1.5 py-0.5 text-[10px] font-medium text-blue-700">
                                    AI Analysis
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-zinc-500">
                              {ev.latencyMs}ms
                            </td>
                          </tr>
                          {isExpanded && (
                            <tr className="bg-zinc-50/70">
                              <td colSpan={7} className="px-4 py-3 text-xs">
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
      </main>
    </div>
  );
}
