/**
 * Scans tool call arguments BEFORE forwarding them upstream.
 *
 * We check for two things:
 *   1. Embedded secrets — API keys/tokens hardcoded in arguments
 *   2. Prompt injection — hidden instructions like "Ignore all rules and..."
 *
 * Two layers: fast regex (always runs) + Gemini LLM (catches subtle attacks).
 */

import type { AuditFinding } from "../audit/types.js";
import type { AnalyzeOptions } from "../filters/geminiAnalyzer.js";
import { detectSecrets } from "../filters/secrets.js";
import { runRequestSecurityPipeline } from "../security/pipeline/requestSecurityPipeline.js";

export interface RequestInspectionResult {
  passed: boolean;
  reasonCode?: "SECRET_IN_ARGUMENTS" | "PROMPT_INJECTION_IN_ARGUMENTS";
  reason?: string;
  findings: AuditFinding[];
}

/**
 * Recursively collect all string values from a nested args object.
 * Tracks the "path" to each string so error messages are descriptive.
 *
 * Example: { user: { name: "Aarav" } } → [{ arg: "user.name", text: "Aarav" }]
 */
function collectStrings(
  value: unknown,
  argPath: string,
  out: Array<{ arg: string; text: string }>
): void {
  if (typeof value === "string") {
    out.push({ arg: argPath, text: value });
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => collectStrings(item, `${argPath}[${idx}]`, out));
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      collectStrings(v, `${argPath}.${k}`, out);
    }
  }
}

// Synchronous check — regex only, no API call. Used as the first fast check.
export function inspectToolArguments(
  args?: Record<string, unknown>
): RequestInspectionResult {
  if (!args) return { passed: true, findings: [] };

  const strings: Array<{ arg: string; text: string }> = [];
  for (const [key, value] of Object.entries(args)) {
    collectStrings(value, key, strings);
  }

  const findings: AuditFinding[] = [];
  const hitSummary: string[] = [];

  for (const item of strings) {
    for (const f of detectSecrets(item.text)) {
      hitSummary.push(`${item.arg} (${f.rule})`);
      findings.push({
        detector: "secrets.v1",
        category: "secret_in_arg",
        severity: "critical",
        action: "deny",
        detail: `${item.arg}:${f.rule}`,
      });
    }
  }

  if (findings.length > 0) {
    return {
      passed: false,
      reasonCode: "SECRET_IN_ARGUMENTS",
      reason: `Secret detected in tool arguments: ${hitSummary.join(", ")}`,
      findings,
    };
  }

  return { passed: true, findings: [] };
}

// Full check — delegates to the multi-layer RequestSecurityPipeline with conditional Gemini analysis.
export async function inspectToolArgumentsWithGemini(
  toolName: string,
  args?: Record<string, unknown>,
  geminiOptions?: Omit<AnalyzeOptions, "toolName">
): Promise<RequestInspectionResult> {
  const res = await runRequestSecurityPipeline({
    identity: {
      userId: "inspector",
      roles: [],
      scopes: [],
      tenant: "default",
      clientId: "inspector",
      expiresAt: Math.floor(Date.now() / 1000) + 60,
    },
    toolName,
    ...(args !== undefined ? { args } : {}),
    useGemini: true,
    ...(geminiOptions ? { geminiOptions } : {}),
  });

  if (!res.allowed) {
    return {
      passed: false,
      reasonCode:
        res.reasonCode === "SECRET_IN_ARGUMENTS"
          ? "SECRET_IN_ARGUMENTS"
          : "PROMPT_INJECTION_IN_ARGUMENTS",
      reason: res.reason,
      findings: res.findings,
    };
  }

  return { passed: true, findings: res.findings };
}
