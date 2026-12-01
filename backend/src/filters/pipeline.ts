/**
 * Response filter pipeline — scans tool output before returning it to the AI agent.
 *
 * Checks in order:
 *   1. Secrets  — API keys, tokens, passwords
 *   2. PII      — emails, phone numbers, Aadhaar numbers
 *   3. Injection — hidden instructions trying to hijack the AI
 *
 * Each check has an action: "off" | "flag" | "redact"/"mask" | "block"
 * Actions come from the policy file (response_filters section).
 *
 * Two exported functions:
 *   applyResponseFilters()           — sync, regex only
 *   applyResponseFiltersWithGemini() — async, regex + Gemini LLM
 */

import type { CallToolResult } from "@modelcontextprotocol/client";
import type { AuditFinding } from "../audit/types.js";
import type { ResponseFilterRule } from "../policy/types.js";
import { detectPromptInjection, redactPromptInjection } from "./injection.js";
import { type AnalyzeOptions } from "./geminiAnalyzer.js";
import { detectPii, maskPii } from "./pii.js";
import { detectSecrets, redactSecrets } from "./secrets.js";
import { runResponseSecurityPipeline } from "../security/pipeline/responseSecurityPipeline.js";

export interface FilterPipelineResult {
  blocked: boolean;
  blockReason?: string;
  redacted: boolean;
  result: CallToolResult;
  findings: AuditFinding[];
}

const DEFAULT_FILTER_RULE: Required<ResponseFilterRule> = {
  pii: "mask",
  secrets: "redact",
  injection: "flag",
};

/**
 * Resolves which filter rule applies to a tool.
 * More specific rules override less specific ones:
 *   exact tool name > namespace wildcard (e.g. "demo.*") > "default"
 */
export function resolveResponseFilterRule(
  toolName: string,
  responseFilters?: Record<string, ResponseFilterRule>
): Required<ResponseFilterRule> {
  if (!responseFilters) return { ...DEFAULT_FILTER_RULE };

  const base = responseFilters["default"] ?? {};
  const prefix = toolName.includes(".") ? `${toolName.split(".")[0]}.*` : "";
  const wildcardMatch = prefix ? responseFilters[prefix] ?? {} : {};
  const exactMatch = responseFilters[toolName] ?? {};

  return {
    pii: exactMatch.pii ?? wildcardMatch.pii ?? base.pii ?? DEFAULT_FILTER_RULE.pii,
    secrets: exactMatch.secrets ?? wildcardMatch.secrets ?? base.secrets ?? DEFAULT_FILTER_RULE.secrets,
    injection: exactMatch.injection ?? wildcardMatch.injection ?? base.injection ?? DEFAULT_FILTER_RULE.injection,
  };
}

// Synchronous filter — regex only, no Gemini
export function applyResponseFilters(
  toolName: string,
  result: CallToolResult,
  responseFilters?: Record<string, ResponseFilterRule>
): FilterPipelineResult {
  const rule = resolveResponseFilterRule(toolName, responseFilters);
  const findings: AuditFinding[] = [];
  let redacted = false;
  let blocked = false;
  let blockReason: string | undefined;

  const updatedContent = result.content.map((block) => {
    if (block.type !== "text") return block;

    let text = block.text;

    // --- Check 1: Secrets ---
    if (rule.secrets !== "off") {
      if (rule.secrets === "block") {
        const secretHits = detectSecrets(text);
        if (secretHits.length > 0) {
          blocked = true;
          blockReason = `Response blocked: secret detected (${secretHits.map((s) => s.rule).join(", ")})`;
          for (const s of secretHits) {
            findings.push({ detector: "secrets.v1", category: "secret", severity: s.severity, action: "block", detail: s.rule });
          }
        }
      } else if (rule.secrets === "redact") {
        const res = redactSecrets(text);
        if (res.findings.length > 0) {
          redacted = true;
          text = res.text;
          for (const s of res.findings) {
            findings.push({ detector: "secrets.v1", category: "secret", severity: s.severity, action: "redact", detail: s.rule });
          }
        }
      } else {
        for (const s of detectSecrets(text)) {
          findings.push({ detector: "secrets.v1", category: "secret", severity: s.severity, action: "flag", detail: s.rule });
        }
      }
    }

    // --- Check 2: PII ---
    if (!blocked && rule.pii !== "off") {
      if (rule.pii === "mask") {
        const res = maskPii(text);
        if (res.findings.length > 0) {
          redacted = true;
          text = res.text;
          for (const p of res.findings) {
            findings.push({ detector: "pii.v1", category: "pii", severity: "medium", action: "mask", detail: `${p.kind} (${p.count})` });
          }
        }
      } else {
        for (const p of detectPii(text)) {
          findings.push({ detector: "pii.v1", category: "pii", severity: "medium", action: "flag", detail: `${p.kind} (${p.count})` });
        }
      }
    }

    // --- Check 3: Prompt injection (regex heuristics) ---
    if (!blocked && rule.injection !== "off") {
      if (rule.injection === "block") {
        const scan = detectPromptInjection(text);
        if (scan.detected) {
          blocked = true;
          blockReason = `Response blocked: suspected prompt injection (${scan.matches.map((m) => m.pattern).join(", ")})`;
          for (const m of scan.matches) {
            findings.push({ detector: "injection.v1", category: "prompt_injection", severity: "high", action: "block", detail: `${m.pattern}:${m.score}` });
          }
        }
      } else if (rule.injection === "redact") {
        const res = redactPromptInjection(text);
        if (res.scan.detected) {
          redacted = true;
          text = res.text;
          for (const m of res.scan.matches) {
            findings.push({ detector: "injection.v1", category: "prompt_injection", severity: "high", action: "redact", detail: `${m.pattern}:${m.score}` });
          }
        }
      } else {
        for (const m of detectPromptInjection(text).matches) {
          findings.push({ detector: "injection.v1", category: "prompt_injection", severity: "high", action: "flag", detail: `${m.pattern}:${m.score}` });
        }
      }
    }

    return { ...block, text };
  });

  if (blocked) {
    return {
      blocked: true,
      ...(blockReason !== undefined ? { blockReason } : {}),
      redacted: false,
      result: {
        isError: true,
        content: [{ type: "text", text: blockReason ?? "Response blocked by gateway security policy." }],
      },
      findings,
    };
  }

  return { blocked: false, redacted, result: { ...result, content: updatedContent }, findings };
}

/**
 * Async filter pipeline — delegates to `runResponseSecurityPipeline`
 * (deterministic normalization, keywords, obfuscation, secrets, PII, risk scoring,
 * and conditional Gemini analysis only for ambiguous content).
 */
export async function applyResponseFiltersWithGemini(
  toolName: string,
  result: CallToolResult,
  responseFilters?: Record<string, ResponseFilterRule>,
  geminiOptions?: Omit<AnalyzeOptions, "toolName">
): Promise<FilterPipelineResult> {
  const res = await runResponseSecurityPipeline({
    toolName,
    result,
    ...(responseFilters ? { responseFilters } : {}),
    useGemini: true,
    ...(geminiOptions ? { geminiOptions } : {}),
  });

  return {
    blocked: res.blocked,
    ...(res.blockReason !== undefined ? { blockReason: res.blockReason } : {}),
    redacted: res.redacted,
    result: res.result,
    findings: res.findings,
  };
}
