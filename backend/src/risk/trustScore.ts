import type { AuditFinding } from "../audit/types.js";

export interface TrustScoreBlock {
  key: "authRbac" | "toolIntegrity" | "argumentSafety" | "contentInjection" | "sessionRate";
  label: string;
  score: number;
  maxScore: 20;
  note: string;
}

export interface CallTrustScore {
  total: number;
  maxTotal: 100;
  blocks: TrustScoreBlock[];
}

export interface TrustScoreInput {
  authOk?: boolean;
  rbacEffect?: "allow" | "deny" | "require_approval";
  pinStatus?: "trusted" | "pending" | "changed" | "revoked" | "unknown";
  hasSquattingFlag?: boolean;
  argPolicyViolations?: number;
  argPolicyDryRun?: boolean;
  hasArgSecret?: boolean;
  hasArgInjection?: boolean;
  rateLimited?: boolean;
  sessionAction?: "allow" | "warn" | "require_approval" | "block";
  sessionRiskScore?: number;
  responseBlocked?: boolean;
  responseRedacted?: boolean;
  findings?: AuditFinding[];
}

export function computeCallTrustScore(input: TrustScoreInput): CallTrustScore {
  const blocks: TrustScoreBlock[] = [];

  // 1. Auth & RBAC (0-20)
  let authScore = 20;
  let authNote = "Authenticated & RBAC allowed";
  if (input.authOk === false) {
    authScore = 0;
    authNote = "Authentication failed";
  } else if (input.rbacEffect === "deny") {
    authScore = 0;
    authNote = "Denied by RBAC policy";
  } else if (input.rbacEffect === "require_approval") {
    authScore = 10;
    authNote = "Requires human approval";
  }
  blocks.push({ key: "authRbac", label: "Auth & RBAC", score: authScore, maxScore: 20, note: authNote });

  // 2. Tool Integrity / Pinning (0-20)
  let pinScore = 20;
  let pinNote = "Pinned hash verified";
  if (input.pinStatus === "changed" || input.pinStatus === "revoked") {
    pinScore = 0;
    pinNote = `Tool ${input.pinStatus} (rug-pull/revoked)`;
  } else if (input.pinStatus === "pending" || input.pinStatus === "unknown") {
    pinScore = 5;
    pinNote = `Tool ${input.pinStatus}`;
  } else if (input.hasSquattingFlag) {
    pinScore = 10;
    pinNote = "Squatting warning flagged";
  }
  blocks.push({ key: "toolIntegrity", label: "Tool Integrity", score: pinScore, maxScore: 20, note: pinNote });

  // 3. Argument Safety (0-20)
  let argScore = 20;
  let argNote = "Arguments clean";
  if (input.hasArgSecret || input.hasArgInjection) {
    argScore = 0;
    argNote = input.hasArgSecret ? "Secret detected in args" : "Injection detected in args";
  } else if ((input.argPolicyViolations ?? 0) > 0) {
    if (input.argPolicyDryRun) {
      argScore = 12;
      argNote = `${input.argPolicyViolations} dry-run policy warning(s)`;
    } else {
      argScore = 0;
      argNote = `${input.argPolicyViolations} argument policy violation(s)`;
    }
  }
  blocks.push({ key: "argumentSafety", label: "Argument Safety", score: argScore, maxScore: 20, note: argNote });

  // 4. Content & AI Injection Analysis (0-20)
  let contentScore = 20;
  let contentNote = "No injection or leaks";
  const findings = input.findings ?? [];
  const geminiFinding = findings.find((f) => f.analyzer === "gemini" && f.analysisStatus === "completed");
  const hasInjectionRegex = findings.some(
    (f) => f.category === "prompt_injection" && f.detector !== "gemini" && f.action !== "allow"
  );

  if (input.responseBlocked) {
    contentScore = 0;
    contentNote = "Response blocked by security filter";
  } else if (geminiFinding?.injectionDetected) {
    const risk = geminiFinding.riskLevel ?? "high";
    const conf = geminiFinding.confidence ?? 0.8;
    if (risk === "critical" || (risk === "high" && conf >= 0.8)) {
      contentScore = 0;
    } else if (risk === "high") {
      contentScore = 4;
    } else if (risk === "medium") {
      contentScore = Math.max(5, Math.round(14 - conf * 8));
    } else {
      contentScore = 15;
    }
    contentNote = `AI Analysis: ${risk} (${Math.round(conf * 100)}%)`;
  } else if (hasInjectionRegex) {
    contentScore = 5;
    contentNote = "Injection pattern flagged";
  } else if (input.responseRedacted) {
    contentScore = 12;
    contentNote = "Secrets/PII redacted in response";
  }
  blocks.push({ key: "contentInjection", label: "Content & AI Scan", score: contentScore, maxScore: 20, note: contentNote });

  // 5. Session & Rate Behavior (0-20)
  let sessScore = 20;
  let sessNote = "Normal session behavior";
  if (input.rateLimited || input.sessionAction === "block") {
    sessScore = 0;
    sessNote = input.rateLimited ? "Rate limit exceeded" : `Session blocked (risk=${input.sessionRiskScore ?? 100})`;
  } else if (input.sessionAction === "require_approval") {
    sessScore = 5;
    sessNote = `High session risk (${input.sessionRiskScore ?? 60})`;
  } else if (input.sessionAction === "warn") {
    sessScore = 12;
    sessNote = `Elevated session risk (${input.sessionRiskScore ?? 30})`;
  }
  blocks.push({ key: "sessionRate", label: "Session & Rate", score: sessScore, maxScore: 20, note: sessNote });

  const total = blocks.reduce((sum, b) => sum + b.score, 0);
  return { total, maxTotal: 100, blocks };
}
