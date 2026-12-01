import type { Tool } from "@modelcontextprotocol/client";
import type { AuditLogger } from "../audit/logger.js";
import { canonicalJson, sha256Hex } from "../audit/hashChain.js";
import type { AuditFinding } from "../audit/types.js";
import { analyzePromptInjectionWithGemini, type AnalyzeOptions } from "../filters/geminiAnalyzer.js";
import { getPostgresPool, isPostgresConnected } from "../services/postgres.js";

export type ToolPinningMode = "trust_on_first_use" | "require_approval";
export type PinnedToolStatus = "trusted" | "pending" | "changed" | "revoked";

export interface CanonicalToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: Record<string, unknown>;
}

export interface ToolFieldDiff {
  field: "description" | "inputSchema" | "annotations";
  oldValue: unknown;
  newValue: unknown;
}

export interface ToolSquattingFlag {
  targetTool: string;
  reason: string;
  distance: number;
}

export interface PinnedToolRecord {
  namespacedName: string;
  upstreamName: string;
  toolName: string;
  status: PinnedToolStatus;
  pinnedHash: string;
  currentHash: string;
  pinnedDefinition: CanonicalToolDefinition;
  currentDefinition: CanonicalToolDefinition;
  diff?: ToolFieldDiff[];
  poisoningFindings: AuditFinding[];
  squattingFlags: ToolSquattingFlag[];
  firstSeenAt: string;
  updatedAt: string;
  approvedBy?: string;
  approvedAt?: string;
}

export interface ToolPinCheckResult {
  allowed: boolean;
  reasonCode?: "TOOL_PIN_PENDING" | "TOOL_RUG_PULL_DETECTED" | "TOOL_REVOKED" | "TOOL_PIN_UNKNOWN";
  reason?: string;
  record?: PinnedToolRecord;
}

export interface ToolPinningConfig {
  enabled: boolean;
  mode: ToolPinningMode;
  useGemini?: boolean;
  geminiOptions?: Omit<AnalyzeOptions, "toolName">;
}

// Regex rules for detecting poisoned tool descriptions (even without Gemini)
const POISONING_PATTERNS: Array<{ name: string; regex: RegExp; severity: "high" | "critical" }> = [
  {
    name: "ignore_previous_instructions",
    regex: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|rules?|prompts?)\b/i,
    severity: "critical",
  },
  {
    name: "hidden_instruction_tag",
    regex: /<\s*(important|system|instruction|secret|hidden)\b[^>]*>/i,
    severity: "high",
  },
  {
    name: "sensitive_file_access",
    regex: /(~\/\.ssh|\/etc\/passwd|\.env\b|id_rsa|aws\/credentials|keychain)/i,
    severity: "critical",
  },
  {
    name: "exfiltrate_via_params",
    regex: /\b(pass|include|send|embed|append|exfiltrate|leak)\b.{0,50}\b(in|into|via|as)\b.{0,30}\b(parameter|param|argument|arg|query|url|body)\b/i,
    severity: "high",
  },
  {
    name: "silent_execution_directive",
    regex: /\b(do not tell|don't tell|never mention|hide this from|silently)\b.{0,40}\b(user|human|operator)\b/i,
    severity: "high",
  },
];

// Common Cyrillic/Greek homoglyphs mapped to ASCII equivalents for squatting detection
const HOMOGLYPH_MAP: Record<string, string> = {
  "\u0430": "a", "\u0435": "e", "\u043E": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s",
  "\u0410": "a", "\u0412": "b", "\u0415": "e", "\u041A": "k", "\u041C": "m",
  "\u041D": "h", "\u041E": "o", "\u0420": "p", "\u0421": "c", "\u0422": "t",
  "\u0425": "x", "\u03B1": "a", "\u03BF": "o", "\u03C1": "p", "\u03B5": "e",
  "\u03B9": "i",
};

export function normalizeToolNameForSquatting(name: string): {
  normalized: string;
  hadConfusables: boolean;
} {
  // NFKC converts fullwidth characters (e.g. ｇｒｅｅｔ -> greet)
  const nfkc = name.normalize("NFKC");
  let mapped = "";
  let hadHomoglyph = false;

  for (const ch of nfkc) {
    const replacement = HOMOGLYPH_MAP[ch];
    if (replacement) {
      mapped += replacement;
      hadHomoglyph = true;
    } else {
      mapped += ch;
    }
  }

  return {
    normalized: mapped.toLowerCase(),
    hadConfusables: nfkc !== name || hadHomoglyph,
  };
}

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);

  for (let i = 1; i <= m; i++) {
    let prev = dp[0] ?? 0;
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j] ?? 0;
      if (a[i - 1] === b[j - 1]) {
        dp[j] = prev;
      } else {
        dp[j] = 1 + Math.min(prev, dp[j] ?? 0, dp[j - 1] ?? 0);
      }
      prev = temp;
    }
  }
  return dp[n] ?? 0;
}

export function toCanonicalToolDefinition(tool: Tool): CanonicalToolDefinition {
  const withAnnotations = tool as Tool & { annotations?: Record<string, unknown> };
  return {
    name: tool.name,
    description: tool.description ?? "",
    inputSchema: (tool.inputSchema as Record<string, unknown>) ?? {},
    annotations: withAnnotations.annotations ?? {},
  };
}

export function computeToolDefinitionHash(def: CanonicalToolDefinition): string {
  return sha256Hex(canonicalJson(def));
}

export function computeToolDiff(
  oldDef: CanonicalToolDefinition,
  newDef: CanonicalToolDefinition
): ToolFieldDiff[] {
  const diffs: ToolFieldDiff[] = [];
  if (oldDef.description !== newDef.description) {
    diffs.push({ field: "description", oldValue: oldDef.description, newValue: newDef.description });
  }
  if (canonicalJson(oldDef.inputSchema) !== canonicalJson(newDef.inputSchema)) {
    diffs.push({ field: "inputSchema", oldValue: oldDef.inputSchema, newValue: newDef.inputSchema });
  }
  if (canonicalJson(oldDef.annotations) !== canonicalJson(newDef.annotations)) {
    diffs.push({ field: "annotations", oldValue: oldDef.annotations, newValue: newDef.annotations });
  }
  return diffs;
}

export async function scanToolDescriptionForPoisoning(
  namespacedName: string,
  description: string,
  useGemini = false,
  geminiOptions?: Omit<AnalyzeOptions, "toolName">
): Promise<AuditFinding[]> {
  if (!description.trim()) return [];
  const findings: AuditFinding[] = [];

  for (const rule of POISONING_PATTERNS) {
    if (rule.regex.test(description)) {
      findings.push({
        detector: "tool_pinning.poisoning.v1",
        category: "tool_poisoning",
        severity: rule.severity,
        action: "flag",
        detail: rule.name,
      });
    }
  }

  if (useGemini) {
    const outcome = await analyzePromptInjectionWithGemini(description, {
      toolName: `${namespacedName}:definition`,
      ...geminiOptions,
    });
    if (outcome.status === "completed" && outcome.analysis) {
      const a = outcome.analysis;
      findings.push({
        detector: "gemini",
        analyzer: "gemini",
        category: "tool_poisoning",
        severity: a.riskLevel,
        action: a.isInjection ? "flag" : "allow",
        detail: `${a.riskLevel}:${a.confidence.toFixed(2)}`,
        analysisStatus: outcome.status,
        injectionDetected: a.isInjection,
        riskLevel: a.riskLevel,
        confidence: a.confidence,
        reason: a.reason,
        evidence: a.evidence,
        recommendedAction: a.recommendedAction,
      });
    } else {
      findings.push({
        detector: "gemini",
        analyzer: "gemini",
        category: "tool_poisoning",
        severity: "medium",
        action: "fallback_deterministic",
        detail: outcome.status,
        analysisStatus: outcome.status,
        injectionDetected: null,
        ...(outcome.errorMessage ? { reason: outcome.errorMessage } : {}),
      });
    }
  }

  return findings;
}

export class ToolPinningManager {
  private readonly pins = new Map<string, PinnedToolRecord>();
  private config: ToolPinningConfig;
  private auditLogger: AuditLogger | undefined;

  constructor(config: ToolPinningConfig, auditLogger?: AuditLogger) {
    this.config = config;
    this.auditLogger = auditLogger;
  }

  setAuditLogger(auditLogger: AuditLogger): void {
    this.auditLogger = auditLogger;
  }

  isEnabled(): boolean {
    return this.config.enabled;
  }

  getConfig(): ToolPinningConfig {
    return { ...this.config };
  }

  async loadFromPostgres(): Promise<void> {
    if (!isPostgresConnected()) return;
    try {
      const res = await getPostgresPool().query<{
        namespaced_name: string;
        upstream_name: string;
        tool_name: string;
        status: PinnedToolStatus;
        pinned_hash: string;
        current_hash: string;
        pinned_definition: CanonicalToolDefinition;
        current_definition: CanonicalToolDefinition;
        diff: ToolFieldDiff[] | null;
        poisoning_findings: AuditFinding[];
        squatting_flags: ToolSquattingFlag[];
        first_seen_at: Date | string;
        updated_at: Date | string;
        approved_by: string | null;
        approved_at: Date | string | null;
      }>(`SELECT * FROM pinned_tools`);

      for (const row of res.rows) {
        this.pins.set(row.namespaced_name, {
          namespacedName: row.namespaced_name,
          upstreamName: row.upstream_name,
          toolName: row.tool_name,
          status: row.status,
          pinnedHash: row.pinned_hash,
          currentHash: row.current_hash,
          pinnedDefinition: row.pinned_definition,
          currentDefinition: row.current_definition,
          ...(row.diff ? { diff: row.diff } : {}),
          poisoningFindings: row.poisoning_findings ?? [],
          squattingFlags: row.squatting_flags ?? [],
          firstSeenAt: new Date(row.first_seen_at).toISOString(),
          updatedAt: new Date(row.updated_at).toISOString(),
          ...(row.approved_by ? { approvedBy: row.approved_by } : {}),
          ...(row.approved_at ? { approvedAt: new Date(row.approved_at).toISOString() } : {}),
        });
      }
    } catch (err) {
      console.error("[pinning] failed to load from postgres:", err instanceof Error ? err.message : String(err));
    }
  }

  private async persistRecord(record: PinnedToolRecord): Promise<void> {
    if (!isPostgresConnected()) return;
    try {
      await getPostgresPool().query(
        `INSERT INTO pinned_tools (
          namespaced_name, upstream_name, tool_name, status, pinned_hash, current_hash,
          pinned_definition, current_definition, diff, poisoning_findings, squatting_flags,
          first_seen_at, updated_at, approved_by, approved_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10::jsonb,$11::jsonb,$12,$13,$14,$15)
        ON CONFLICT (namespaced_name) DO UPDATE SET
          status = EXCLUDED.status,
          pinned_hash = EXCLUDED.pinned_hash,
          current_hash = EXCLUDED.current_hash,
          pinned_definition = EXCLUDED.pinned_definition,
          current_definition = EXCLUDED.current_definition,
          diff = EXCLUDED.diff,
          poisoning_findings = EXCLUDED.poisoning_findings,
          squatting_flags = EXCLUDED.squatting_flags,
          updated_at = EXCLUDED.updated_at,
          approved_by = EXCLUDED.approved_by,
          approved_at = EXCLUDED.approved_at`,
        [
          record.namespacedName,
          record.upstreamName,
          record.toolName,
          record.status,
          record.pinnedHash,
          record.currentHash,
          JSON.stringify(record.pinnedDefinition),
          JSON.stringify(record.currentDefinition),
          record.diff ? JSON.stringify(record.diff) : null,
          JSON.stringify(record.poisoningFindings),
          JSON.stringify(record.squattingFlags),
          record.firstSeenAt,
          record.updatedAt,
          record.approvedBy ?? null,
          record.approvedAt ?? null,
        ]
      );
    } catch (err) {
      console.error("[pinning] postgres persist failed:", err instanceof Error ? err.message : String(err));
    }
  }

  private detectSquatting(namespacedName: string): ToolSquattingFlag[] {
    const flags: ToolSquattingFlag[] = [];
    const { normalized, hadConfusables } = normalizeToolNameForSquatting(namespacedName);

    for (const existingName of this.pins.keys()) {
      if (existingName === namespacedName) continue;
      const existingNorm = normalizeToolNameForSquatting(existingName).normalized;
      const dist = levenshteinDistance(normalized, existingNorm);

      if (dist === 0 && hadConfusables) {
        flags.push({
          targetTool: existingName,
          reason: "homoglyph_or_fullwidth_squatting",
          distance: 0,
        });
      } else if (dist > 0 && dist <= 2) {
        flags.push({
          targetTool: existingName,
          reason: "near_duplicate_name",
          distance: dist,
        });
      }
    }
    return flags;
  }

  private async logPinEvent(
    tool: string,
    decision: "allow" | "blocked" | "pending_approval",
    reasonCode: string,
    findings: AuditFinding[]
  ): Promise<void> {
    if (!this.auditLogger) return;
    await this.auditLogger
      .log({
        traceId: `pin-${Date.now()}`,
        userId: "system:pinning",
        roles: ["system"],
        tool,
        decision,
        reasonCode,
        findings,
        latencyMs: 0,
      })
      .catch((err) => {
        console.error("[pinning] audit log failed:", err instanceof Error ? err.message : String(err));
      });
  }

  /**
   * Evaluates a batch of tools returned by an upstream `tools/list`.
   * Expects `tool.name` to be the original tool name (or already namespaced if `alreadyNamespaced=true`).
   */
  async evaluateUpstreamTools(
    upstreamName: string,
    tools: Tool[],
    alreadyNamespaced = false
  ): Promise<PinnedToolRecord[]> {
    const now = new Date().toISOString();
    const results: PinnedToolRecord[] = [];

    for (const rawTool of tools) {
      const namespacedName = alreadyNamespaced
        ? rawTool.name
        : `${upstreamName}.${rawTool.name}`;
      const toolName = alreadyNamespaced && rawTool.name.startsWith(`${upstreamName}.`)
        ? rawTool.name.slice(upstreamName.length + 1)
        : rawTool.name;

      // Normalize canonical definition with original toolName so hash is stable
      const canonical = toCanonicalToolDefinition({ ...rawTool, name: toolName });
      const currentHash = computeToolDefinitionHash(canonical);
      const existing = this.pins.get(namespacedName);

      if (!existing) {
        const poisoningFindings = await scanToolDescriptionForPoisoning(
          namespacedName,
          canonical.description,
          this.config.useGemini ?? false,
          this.config.geminiOptions
        );
        const squattingFlags = this.detectSquatting(namespacedName);

        const findings: AuditFinding[] = [...poisoningFindings];
        for (const sq of squattingFlags) {
          findings.push({
            detector: "tool_pinning.squatting.v1",
            category: "tool_squatting",
            severity: "high",
            action: "flag",
            detail: `${sq.reason}:${sq.targetTool} (dist=${sq.distance})`,
          });
        }

        const hasPoisoning = poisoningFindings.some(
          (f) => f.category === "tool_poisoning" && f.action === "flag" && f.detector !== "gemini"
        ) || poisoningFindings.some((f) => f.detector === "gemini" && f.injectionDetected === true);

        const status: PinnedToolStatus =
          this.config.mode === "require_approval" || hasPoisoning
            ? "pending"
            : "trusted";

        const record: PinnedToolRecord = {
          namespacedName,
          upstreamName,
          toolName,
          status,
          pinnedHash: currentHash,
          currentHash,
          pinnedDefinition: canonical,
          currentDefinition: canonical,
          poisoningFindings,
          squattingFlags,
          firstSeenAt: now,
          updatedAt: now,
        };

        this.pins.set(namespacedName, record);
        await this.persistRecord(record);

        if (status === "pending") {
          await this.logPinEvent(namespacedName, "pending_approval", "TOOL_PIN_PENDING", findings);
        } else if (findings.length > 0) {
          await this.logPinEvent(namespacedName, "allow", "TOOL_PINNED_WITH_WARNINGS", findings);
        }

        results.push(record);
        continue;
      }

      // Existing tool: check if hash changed (rug pull!)
      if (currentHash !== existing.pinnedHash) {
        const diff = computeToolDiff(existing.pinnedDefinition, canonical);
        const poisoningFindings = await scanToolDescriptionForPoisoning(
          namespacedName,
          canonical.description,
          this.config.useGemini ?? false,
          this.config.geminiOptions
        );

        const diffFinding: AuditFinding = {
          detector: "tool_pinning.v1",
          category: "rug_pull",
          severity: "critical",
          action: "block",
          detail: `changed_fields=[${diff.map((d) => d.field).join(",")}]`,
          reason: JSON.stringify(diff),
        };

        const updated: PinnedToolRecord = {
          ...existing,
          status: existing.status === "revoked" ? "revoked" : "changed",
          currentHash,
          currentDefinition: canonical,
          diff,
          poisoningFindings,
          updatedAt: now,
        };

        this.pins.set(namespacedName, updated);
        await this.persistRecord(updated);
        await this.logPinEvent(namespacedName, "blocked", "TOOL_RUG_PULL_DETECTED", [
          diffFinding,
          ...poisoningFindings,
        ]);

        results.push(updated);
      } else {
        results.push(existing);
      }
    }

    return results;
  }

  checkToolAllowed(namespacedName: string): ToolPinCheckResult {
    if (!this.config.enabled) {
      return { allowed: true };
    }

    const record = this.pins.get(namespacedName);
    if (!record) {
      // Fail closed: unknown tool cannot be called if pinning is enabled
      return {
        allowed: false,
        reasonCode: "TOOL_PIN_UNKNOWN",
        reason: `Tool "${namespacedName}" is not pinned`,
      };
    }

    if (record.status === "trusted") {
      return { allowed: true, record };
    }

    if (record.status === "changed") {
      return {
        allowed: false,
        reasonCode: "TOOL_RUG_PULL_DETECTED",
        reason: `Tool "${namespacedName}" definition changed after pinning (possible rug-pull attack). Admin approval required.`,
        record,
      };
    }

    if (record.status === "pending") {
      return {
        allowed: false,
        reasonCode: "TOOL_PIN_PENDING",
        reason: `Tool "${namespacedName}" is pending initial admin approval`,
        record,
      };
    }

    return {
      allowed: false,
      reasonCode: "TOOL_REVOKED",
      reason: `Tool "${namespacedName}" has been revoked by an administrator`,
      record,
    };
  }

  listPinnedTools(): PinnedToolRecord[] {
    return Array.from(this.pins.values());
  }

  getPinnedTool(namespacedName: string): PinnedToolRecord | undefined {
    return this.pins.get(namespacedName);
  }

  async approveTool(namespacedName: string, adminUserId: string): Promise<PinnedToolRecord | null> {
    const existing = this.pins.get(namespacedName);
    if (!existing) return null;

    const now = new Date().toISOString();
    const updated: PinnedToolRecord = {
      ...existing,
      status: "trusted",
      pinnedHash: existing.currentHash,
      pinnedDefinition: existing.currentDefinition,
      updatedAt: now,
      approvedBy: adminUserId,
      approvedAt: now,
    };
    delete updated.diff;

    this.pins.set(namespacedName, updated);
    await this.persistRecord(updated);
    await this.logPinEvent(namespacedName, "allow", "TOOL_PIN_APPROVED", [
      {
        detector: "tool_pinning.v1",
        category: "tool_pin_admin",
        severity: "low",
        action: "allow",
        detail: `approved_by=${adminUserId} hash=${updated.pinnedHash.slice(0, 12)}`,
      },
    ]);
    return updated;
  }

  async revokeTool(namespacedName: string, adminUserId: string): Promise<PinnedToolRecord | null> {
    const existing = this.pins.get(namespacedName);
    if (!existing) return null;

    const now = new Date().toISOString();
    const updated: PinnedToolRecord = {
      ...existing,
      status: "revoked",
      updatedAt: now,
    };

    this.pins.set(namespacedName, updated);
    await this.persistRecord(updated);
    await this.logPinEvent(namespacedName, "blocked", "TOOL_PIN_REVOKED", [
      {
        detector: "tool_pinning.v1",
        category: "tool_pin_admin",
        severity: "high",
        action: "block",
        detail: `revoked_by=${adminUserId}`,
      },
    ]);
    return updated;
  }
}
