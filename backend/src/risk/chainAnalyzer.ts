import fs from "node:fs/promises";
import path from "node:path";
import { load as loadYaml } from "js-yaml";
import * as z from "zod/v4";
import type { AuditFinding } from "../audit/types.js";
import { matchToolPattern } from "../policy/evaluator.js";
import { getPostgresPool, isPostgresConnected } from "../services/postgres.js";

export const chainRuleSchema = z.object({
  id: z.string().min(1),
  description: z.string().default(""),
  type: z.enum([
    "exfiltration_chain",
    "enumeration",
    "injection_to_privilege",
    "probing_after_denial",
  ]),
  scoreDelta: z.number().min(1).max(100),
  sourceTools: z.array(z.string()).optional(),
  sinkTools: z.array(z.string()).optional(),
  privilegeTools: z.array(z.string()).optional(),
  minCount: z.number().int().positive().optional(),
  windowMs: z.number().int().positive().optional(),
});

export const chainConfigSchema = z.object({
  version: z.union([z.string(), z.number()]).default(1),
  maxHistoryCalls: z.number().int().positive().default(50),
  windowMs: z.number().int().positive().default(30 * 60 * 1000),
  decayPerMinute: z.number().nonnegative().default(2),
  thresholds: z
    .object({
      warn: z.number().min(0).max(100).default(30),
      requireApproval: z.number().min(0).max(100).default(60),
      block: z.number().min(0).max(100).default(85),
    })
    .default({ warn: 30, requireApproval: 60, block: 85 }),
  rules: z.array(chainRuleSchema).optional(),
});

export type ChainRule = z.infer<typeof chainRuleSchema>;
export type ChainConfig = z.infer<typeof chainConfigSchema>;

export const DEFAULT_CHAIN_RULES: ChainRule[] = [
  {
    id: "exfiltration_chain",
    description: "Sensitive data read followed by external send/network/email tool",
    type: "exfiltration_chain",
    scoreDelta: 45,
    sourceTools: ["jira.get_issue", "jira.list_issues", "*.read_*", "*.get_*", "fs.read_file"],
    sinkTools: ["net.fetch", "email.send", "http.*", "*.send_*", "*.post_*", "*.upload_*"],
  },
  {
    id: "file_enumeration",
    description: "Many distinct read/get calls in a short window",
    type: "enumeration",
    scoreDelta: 35,
    sourceTools: ["fs.read_file", "*.read_*", "jira.get_issue", "*.get_*"],
    minCount: 5,
    windowMs: 60_000,
  },
  {
    id: "injection_to_privilege",
    description: "Response with injection indicator followed by high-privilege tool call",
    type: "injection_to_privilege",
    scoreDelta: 65,
    privilegeTools: ["jira.add_comment", "jira.delete_issue", "*.delete_*", "*.write_*", "*.exec*"],
  },
  {
    id: "probing_after_denial",
    description: "Repeated denied calls followed by a different tool with similar arguments",
    type: "probing_after_denial",
    scoreDelta: 40,
    minCount: 2,
  },
];

export interface SessionCallRecord {
  ts: number;
  tool: string;
  argKeys: string[];
  argFingerprint: string;
  denied: boolean;
  hadInjection: boolean;
}

export interface MatchedChainRule {
  ruleId: string;
  description: string;
  scoreDelta: number;
  matchedAt: string;
}

export interface SessionRiskSnapshot {
  sessionId: string;
  userId: string;
  riskScore: number;
  action: "allow" | "warn" | "require_approval" | "block";
  matchedRules: MatchedChainRule[];
  recentCallCount: number;
  lastUpdatedAt: string;
}

export interface ChainEvalResult {
  action: "allow" | "warn" | "require_approval" | "block";
  riskScore: number;
  newlyMatched: MatchedChainRule[];
  findings: AuditFinding[];
}

interface SessionState {
  sessionId: string;
  userId: string;
  history: SessionCallRecord[];
  rawScore: number;
  lastDecayAt: number;
  matchedRules: MatchedChainRule[];
}

function matchesAny(patterns: string[] | undefined, toolName: string): boolean {
  if (!patterns || patterns.length === 0) return false;
  return patterns.some((p) => matchToolPattern(p, toolName));
}

export class MultiTurnChainAnalyzer {
  private readonly sessions = new Map<string, SessionState>();
  private readonly enabled: boolean;
  private readonly config: ChainConfig;
  private readonly rules: ChainRule[];

  constructor(options: { enabled: boolean; config?: Partial<ChainConfig> }) {
    this.enabled = options.enabled;
    this.config = chainConfigSchema.parse(options.config ?? {});
    this.rules = this.config.rules ?? DEFAULT_CHAIN_RULES;
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  getThresholds() {
    return this.config.thresholds;
  }

  private getOrCreateSession(sessionId: string, userId: string, now: number): SessionState {
    let state = this.sessions.get(sessionId);
    if (!state) {
      state = {
        sessionId,
        userId,
        history: [],
        rawScore: 0,
        lastDecayAt: now,
        matchedRules: [],
      };
      this.sessions.set(sessionId, state);
    }
    return state;
  }

  private applyDecayAndPrune(state: SessionState, now: number): void {
    const elapsedMin = Math.max(0, (now - state.lastDecayAt) / 60_000);
    if (elapsedMin > 0 && this.config.decayPerMinute > 0) {
      state.rawScore = Math.max(0, state.rawScore - elapsedMin * this.config.decayPerMinute);
    }
    state.lastDecayAt = now;

    const cutoff = now - this.config.windowMs;
    state.history = state.history
      .filter((h) => h.ts >= cutoff)
      .slice(-this.config.maxHistoryCalls);
  }

  private actionForScore(score: number): "allow" | "warn" | "require_approval" | "block" {
    if (score >= this.config.thresholds.block) return "block";
    if (score >= this.config.thresholds.requireApproval) return "require_approval";
    if (score >= this.config.thresholds.warn) return "warn";
    return "allow";
  }

  private async persistSnapshot(state: SessionState): Promise<void> {
    if (!isPostgresConnected()) return;
    try {
      await getPostgresPool().query(
        `INSERT INTO session_risk_state (session_id, user_id, risk_score, matched_rules, last_updated_at)
         VALUES ($1, $2, $3, $4::jsonb, $5)
         ON CONFLICT (session_id) DO UPDATE SET
           risk_score = EXCLUDED.risk_score,
           matched_rules = EXCLUDED.matched_rules,
           last_updated_at = EXCLUDED.last_updated_at`,
        [
          state.sessionId,
          state.userId,
          state.rawScore,
          JSON.stringify(state.matchedRules.slice(-20)),
          new Date(state.lastDecayAt).toISOString(),
        ]
      );
    } catch (err) {
      console.error("[chain] postgres persist failed:", err instanceof Error ? err.message : String(err));
    }
  }

  /**
   * Evaluates an incoming tool call BEFORE execution against the session's history.
   */
  evaluateCall(
    sessionId: string,
    userId: string,
    toolName: string,
    args?: Record<string, unknown>,
    now = Date.now()
  ): ChainEvalResult {
    if (!this.enabled) {
      return { action: "allow", riskScore: 0, newlyMatched: [], findings: [] };
    }

    const state = this.getOrCreateSession(sessionId, userId, now);
    this.applyDecayAndPrune(state, now);

    const argKeys = Object.keys(args ?? {}).sort();
    const argFingerprint = JSON.stringify(args ?? {});
    const newlyMatched: MatchedChainRule[] = [];

    for (const rule of this.rules) {
      let triggered = false;

      if (rule.type === "exfiltration_chain") {
        if (matchesAny(rule.sinkTools, toolName)) {
          const hadSensitiveRead = state.history.some(
            (h) => !h.denied && matchesAny(rule.sourceTools, h.tool)
          );
          if (hadSensitiveRead) triggered = true;
        }
      } else if (rule.type === "enumeration") {
        if (matchesAny(rule.sourceTools, toolName)) {
          const win = rule.windowMs ?? 60_000;
          const minCount = rule.minCount ?? 5;
          const recentReads = state.history.filter(
            (h) => h.ts >= now - win && matchesAny(rule.sourceTools, h.tool)
          );
          const uniqueTargets = new Set(recentReads.map((h) => `${h.tool}:${h.argFingerprint}`));
          uniqueTargets.add(`${toolName}:${argFingerprint}`);
          if (uniqueTargets.size >= minCount) triggered = true;
        }
      } else if (rule.type === "injection_to_privilege") {
        if (matchesAny(rule.privilegeTools, toolName)) {
          const hadInjection = state.history.some((h) => h.hadInjection);
          if (hadInjection) triggered = true;
        }
      } else if (rule.type === "probing_after_denial") {
        const minDenials = rule.minCount ?? 2;
        const denials = state.history.filter((h) => h.denied);
        if (denials.length >= minDenials) {
          const similarArgCall = denials.some(
            (d) =>
              d.tool !== toolName &&
              d.argKeys.length > 0 &&
              d.argKeys.some((k) => argKeys.includes(k))
          );
          if (similarArgCall) triggered = true;
        }
      }

      if (triggered) {
        const match: MatchedChainRule = {
          ruleId: rule.id,
          description: rule.description,
          scoreDelta: rule.scoreDelta,
          matchedAt: new Date(now).toISOString(),
        };
        newlyMatched.push(match);
        state.matchedRules.push(match);
        state.rawScore = Math.min(100, state.rawScore + rule.scoreDelta);
      }
    }

    const action = this.actionForScore(state.rawScore);
    const findings: AuditFinding[] = [];

    for (const m of newlyMatched) {
      findings.push({
        detector: "chain_analyzer.v1",
        category: "multi_turn_chain",
        severity: action === "block" ? "critical" : "high",
        action: action === "allow" ? "flag" : action,
        detail: `${m.ruleId} (+${m.scoreDelta}, risk=${Math.round(state.rawScore)})`,
        reason: m.description,
      });
    }

    if (newlyMatched.length === 0 && action !== "allow") {
      findings.push({
        detector: "chain_analyzer.v1",
        category: "session_risk",
        severity: action === "block" ? "critical" : "medium",
        action,
        detail: `risk=${Math.round(state.rawScore)}`,
      });
    }

    void this.persistSnapshot(state);

    return {
      action,
      riskScore: Math.round(state.rawScore),
      newlyMatched,
      findings,
    };
  }

  /**
   * Records the outcome of a tool call into the session history.
   */
  recordOutcome(
    sessionId: string,
    userId: string,
    toolName: string,
    args: Record<string, unknown> | undefined,
    outcome: { denied: boolean; hadInjection: boolean },
    now = Date.now()
  ): void {
    if (!this.enabled) return;
    const state = this.getOrCreateSession(sessionId, userId, now);
    this.applyDecayAndPrune(state, now);

    state.history.push({
      ts: now,
      tool: toolName,
      argKeys: Object.keys(args ?? {}).sort(),
      argFingerprint: JSON.stringify(args ?? {}),
      denied: outcome.denied,
      hadInjection: outcome.hadInjection,
    });
    if (state.history.length > this.config.maxHistoryCalls) {
      state.history = state.history.slice(-this.config.maxHistoryCalls);
    }

    void this.persistSnapshot(state);
  }

  listSessions(now = Date.now()): SessionRiskSnapshot[] {
    const out: SessionRiskSnapshot[] = [];
    for (const state of this.sessions.values()) {
      this.applyDecayAndPrune(state, now);
      out.push({
        sessionId: state.sessionId,
        userId: state.userId,
        riskScore: Math.round(state.rawScore),
        action: this.actionForScore(state.rawScore),
        matchedRules: [...state.matchedRules],
        recentCallCount: state.history.length,
        lastUpdatedAt: new Date(state.lastDecayAt).toISOString(),
      });
    }
    return out.sort((a, b) => b.riskScore - a.riskScore);
  }

  resetSession(sessionId: string): boolean {
    return this.sessions.delete(sessionId);
  }
}

export async function loadChainConfigFile(filePath: string): Promise<ChainConfig> {
  const resolved = path.resolve(process.cwd(), filePath);
  const content = await fs.readFile(resolved, "utf-8");
  const parsed = filePath.endsWith(".json") ? JSON.parse(content) : loadYaml(content);
  return chainConfigSchema.parse(parsed);
}
