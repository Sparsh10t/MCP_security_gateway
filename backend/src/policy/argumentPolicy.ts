import fs from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import { load as loadYaml } from "js-yaml";
import * as z from "zod/v4";
import type { AuditFinding } from "../audit/types.js";
import type { Identity } from "../auth/identity.js";
import { detectSecrets } from "../filters/secrets.js";
import { matchToolPattern } from "./evaluator.js";

const pathConstraintSchema = z.object({
  allowed_prefixes: z.array(z.string()).optional(),
  denied_prefixes: z.array(z.string()).optional(),
  block_traversal: z.boolean().default(true),
  block_symlinks: z.boolean().default(true),
});

const urlConstraintSchema = z.object({
  allowed_schemes: z.array(z.string()).default(["https"]),
  allowed_domains: z.array(z.string()).optional(),
  denied_domains: z.array(z.string()).optional(),
  block_private_ips: z.boolean().default(true),
});

const sensitiveCheckSchema = z.object({
  block_secrets: z.boolean().default(true),
  block_ssn: z.boolean().default(true),
  block_credit_card: z.boolean().default(true),
  deny_patterns: z.array(z.string()).optional(),
});

const argFieldRuleSchema = z.object({
  path: pathConstraintSchema.optional(),
  url: urlConstraintSchema.optional(),
  sensitive: sensitiveCheckSchema.optional(),
  min: z.number().optional(),
  max: z.number().optional(),
  min_length: z.number().int().nonnegative().optional(),
  max_length: z.number().int().nonnegative().optional(),
  matches: z.string().optional(),
});

export const argumentPolicyRuleSchema = z.object({
  id: z.string().optional(),
  tool: z.string().min(1),
  roles: z.array(z.string()).optional(),
  dry_run: z.boolean().optional(),
  args: z.record(z.string(), argFieldRuleSchema),
});

export const argumentPolicyFileSchema = z.object({
  version: z.union([z.string(), z.number()]).default(1),
  dry_run: z.boolean().default(false),
  rules: z.array(argumentPolicyRuleSchema).default([]),
});

export type PathConstraint = z.infer<typeof pathConstraintSchema>;
export type UrlConstraint = z.infer<typeof urlConstraintSchema>;
export type SensitiveCheckConfig = z.infer<typeof sensitiveCheckSchema>;
export type ArgFieldRule = z.infer<typeof argFieldRuleSchema>;
export type ArgumentPolicyRule = z.infer<typeof argumentPolicyRuleSchema>;
export type ArgumentPolicyDocument = z.infer<typeof argumentPolicyFileSchema>;

export interface ArgumentPolicyViolation {
  ruleId: string;
  arg: string;
  code: string;
  message: string;
}

export interface ArgumentPolicyEvalResult {
  allowed: boolean;
  dryRun: boolean;
  violations: ArgumentPolicyViolation[];
  findings: AuditFinding[];
}

const SSN_REGEX = /\b\d{3}-\d{2}-\d{4}\b/;
const CC_REGEX = /\b(?:\d[ -]*?){13,19}\b/;

function isPrivateOrLoopbackIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, "").toLowerCase();

  // Handle IPv4-mapped IPv6 like ::ffff:127.0.0.1
  if (clean.startsWith("::ffff:")) {
    return isPrivateOrLoopbackIp(clean.slice(7));
  }

  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    const [a = 0, b = 0] = parts;
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 169 && b === 254) return true; // link-local / cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    return false;
  }

  if (net.isIPv6(clean)) {
    if (clean === "::1" || clean === "::") return true;
    if (clean.startsWith("fc") || clean.startsWith("fd")) return true; // unique local
    if (clean.startsWith("fe80")) return true; // link-local
    return false;
  }

  return false;
}

export function validatePathArgument(
  rawValue: string,
  constraint: PathConstraint
): { ok: boolean; code?: string; message?: string } {
  if (rawValue.includes("\0")) {
    return { ok: false, code: "PATH_NULL_BYTE", message: "Path contains null byte" };
  }

  let decoded = rawValue;
  try {
    decoded = decodeURIComponent(rawValue);
  } catch {
    // Keep rawValue if malformed percent encoding
  }

  const slashNormalized = decoded.replace(/\\/g, "/");

  if (constraint.block_traversal) {
    if (
      slashNormalized.includes("..") ||
      rawValue.toLowerCase().includes("%2e%2e")
    ) {
      return {
        ok: false,
        code: "PATH_TRAVERSAL",
        message: `Path traversal ("..") is not allowed in "${rawValue}"`,
      };
    }
  }

  if (constraint.block_symlinks) {
    if (slashNormalized.includes("/proc/") || slashNormalized.includes("/dev/fd/")) {
      return {
        ok: false,
        code: "SYMLINK_STYLE_PATH_BLOCKED",
        message: `Symlink/proc path "${rawValue}" is blocked`,
      };
    }
  }

  const normalized = path.posix.normalize(slashNormalized);

  if (constraint.denied_prefixes && constraint.denied_prefixes.length > 0) {
    for (const prefix of constraint.denied_prefixes) {
      if (normalized.startsWith(prefix) || slashNormalized.startsWith(prefix)) {
        return {
          ok: false,
          code: "PATH_DENIED_PREFIX",
          message: `Path "${normalized}" matches denied prefix "${prefix}"`,
        };
      }
    }
  }

  if (constraint.allowed_prefixes && constraint.allowed_prefixes.length > 0) {
    const matched = constraint.allowed_prefixes.some((prefix) =>
      normalized.startsWith(prefix)
    );
    if (!matched) {
      return {
        ok: false,
        code: "PATH_OUTSIDE_ALLOWED_PREFIX",
        message: `Path "${normalized}" must start with one of: ${constraint.allowed_prefixes.join(", ")}`,
      };
    }
  }

  return { ok: true };
}

export function validateUrlArgument(
  rawValue: string,
  constraint: UrlConstraint
): { ok: boolean; code?: string; message?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawValue);
  } catch {
    return { ok: false, code: "INVALID_URL", message: `Invalid URL "${rawValue}"` };
  }

  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  const allowedSchemes = constraint.allowed_schemes.map((s) => s.toLowerCase());
  if (!allowedSchemes.includes(scheme)) {
    return {
      ok: false,
      code: "URL_SCHEME_BLOCKED",
      message: `URL scheme "${scheme}" is not allowed (allowed: ${allowedSchemes.join(", ")})`,
    };
  }

  const hostname = parsed.hostname.toLowerCase();

  if (constraint.block_private_ips) {
    if (
      hostname === "localhost" ||
      hostname.endsWith(".localhost") ||
      hostname.endsWith(".local") ||
      hostname.endsWith(".internal") ||
      isPrivateOrLoopbackIp(hostname)
    ) {
      return {
        ok: false,
        code: "SSRF_PRIVATE_HOST_BLOCKED",
        message: `Access to private/internal host "${hostname}" is blocked (SSRF protection)`,
      };
    }
  }

  if (constraint.denied_domains && constraint.denied_domains.length > 0) {
    const denied = constraint.denied_domains.some(
      (d) => hostname === d.toLowerCase() || hostname.endsWith(`.${d.toLowerCase()}`)
    );
    if (denied) {
      return {
        ok: false,
        code: "URL_DOMAIN_DENIED",
        message: `Domain "${hostname}" is explicitly denied`,
      };
    }
  }

  if (constraint.allowed_domains && constraint.allowed_domains.length > 0) {
    const allowed = constraint.allowed_domains.some(
      (d) => hostname === d.toLowerCase() || hostname.endsWith(`.${d.toLowerCase()}`)
    );
    if (!allowed) {
      return {
        ok: false,
        code: "URL_DOMAIN_NOT_ALLOWED",
        message: `Domain "${hostname}" is not in allowed domains`,
      };
    }
  }

  return { ok: true };
}

export function validateSensitiveValue(
  rawValue: string,
  config: SensitiveCheckConfig
): { ok: boolean; code?: string; message?: string } {
  if (config.block_secrets) {
    const hits = detectSecrets(rawValue);
    if (hits.length > 0) {
      return {
        ok: false,
        code: "ARG_SECRET_PATTERN",
        message: `Sensitive secret pattern detected (${hits.map((h) => h.rule).join(", ")})`,
      };
    }
  }

  if (config.block_ssn && SSN_REGEX.test(rawValue)) {
    return {
      ok: false,
      code: "ARG_SSN_PATTERN",
      message: "Potential SSN pattern detected in argument",
    };
  }

  if (config.block_credit_card && CC_REGEX.test(rawValue)) {
    const digits = rawValue.replace(/\D/g, "");
    if (digits.length >= 13 && digits.length <= 19) {
      return {
        ok: false,
        code: "ARG_CREDIT_CARD_PATTERN",
        message: "Potential credit card number detected in argument",
      };
    }
  }

  for (const pattern of config.deny_patterns ?? []) {
    if (new RegExp(pattern).test(rawValue)) {
      return {
        ok: false,
        code: "ARG_DENY_PATTERN",
        message: `Argument matched denied pattern /${pattern}/`,
      };
    }
  }

  return { ok: true };
}

export class ArgumentPolicyEngine {
  private readonly enabled: boolean;
  private readonly globalDryRun: boolean;
  private readonly rules: ArgumentPolicyRule[];

  constructor(options: {
    enabled: boolean;
    dryRun?: boolean;
    rules?: ArgumentPolicyRule[];
  }) {
    this.enabled = options.enabled;
    this.globalDryRun = options.dryRun ?? false;
    this.rules = options.rules ?? [];
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  getRules(): ArgumentPolicyRule[] {
    return this.rules;
  }

  evaluate(
    identity: Identity,
    toolName: string,
    args?: Record<string, unknown>
  ): ArgumentPolicyEvalResult {
    if (!this.enabled || this.rules.length === 0) {
      return { allowed: true, dryRun: false, violations: [], findings: [] };
    }

    const callArgs = args ?? {};
    const violations: ArgumentPolicyViolation[] = [];
    const findings: AuditFinding[] = [];
    let anyBlockingViolation = false;

    for (let idx = 0; idx < this.rules.length; idx++) {
      const rule = this.rules[idx]!;
      if (!matchToolPattern(rule.tool, toolName)) continue;

      if (rule.roles && rule.roles.length > 0) {
        const hasRole = rule.roles.some((r) => identity.roles.includes(r));
        if (!hasRole) continue;
      }

      const ruleId = rule.id ?? `${rule.tool}#${idx}`;
      const isDryRun = rule.dry_run ?? this.globalDryRun;

      for (const [argName, fieldRule] of Object.entries(rule.args)) {
        const val = callArgs[argName];
        if (val === undefined || val === null) continue;

        const addViolation = (code: string, message: string) => {
          violations.push({ ruleId, arg: argName, code, message });
          findings.push({
            detector: "arg_policy.v1",
            category: "argument_policy",
            severity: "high",
            action: isDryRun ? "flag" : "deny",
            detail: `${ruleId}:${argName}:${code}`,
            reason: message,
          });
          if (!isDryRun) {
            anyBlockingViolation = true;
          }
        };

        if (typeof val === "string") {
          if (fieldRule.path) {
            const res = validatePathArgument(val, fieldRule.path);
            if (!res.ok) addViolation(res.code!, res.message!);
          }
          if (fieldRule.url) {
            const res = validateUrlArgument(val, fieldRule.url);
            if (!res.ok) addViolation(res.code!, res.message!);
          }
          if (fieldRule.sensitive) {
            const res = validateSensitiveValue(val, fieldRule.sensitive);
            if (!res.ok) addViolation(res.code!, res.message!);
          }
          if (fieldRule.min_length !== undefined && val.length < fieldRule.min_length) {
            addViolation("MIN_LENGTH", `Argument "${argName}" length must be >= ${fieldRule.min_length}`);
          }
          if (fieldRule.max_length !== undefined && val.length > fieldRule.max_length) {
            addViolation("MAX_LENGTH", `Argument "${argName}" length must be <= ${fieldRule.max_length}`);
          }
          if (fieldRule.matches && !new RegExp(fieldRule.matches).test(val)) {
            addViolation("REGEX_MISMATCH", `Argument "${argName}" failed /${fieldRule.matches}/`);
          }
        } else if (typeof val === "number") {
          if (fieldRule.min !== undefined && val < fieldRule.min) {
            addViolation("MIN_VALUE", `Argument "${argName}" must be >= ${fieldRule.min}`);
          }
          if (fieldRule.max !== undefined && val > fieldRule.max) {
            addViolation("MAX_VALUE", `Argument "${argName}" must be <= ${fieldRule.max}`);
          }
        }
      }
    }

    return {
      allowed: !anyBlockingViolation,
      dryRun: violations.length > 0 && !anyBlockingViolation,
      violations,
      findings,
    };
  }
}

export async function loadArgumentPolicyFile(
  filePath: string
): Promise<ArgumentPolicyDocument> {
  const resolved = path.resolve(process.cwd(), filePath);
  const content = await fs.readFile(resolved, "utf-8");
  const parsed = filePath.endsWith(".json") ? JSON.parse(content) : loadYaml(content);
  return argumentPolicyFileSchema.parse(parsed);
}
