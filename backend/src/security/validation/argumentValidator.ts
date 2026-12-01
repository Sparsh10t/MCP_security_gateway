import type { Tool } from "@modelcontextprotocol/client";
import type { Identity } from "../../auth/identity.js";
import type { ArgumentPolicyEngine } from "../../policy/argumentPolicy.js";
import type { DetectorFinding } from "../types/security.types.js";

export interface ArgumentValidationResult {
  valid: boolean;
  reasonCode?: "ARG_SIZE_EXCEEDED" | "ARG_SCHEMA_INVALID" | "ARG_POLICY_VIOLATION";
  reason?: string;
  findings: DetectorFinding[];
}

const DEFAULT_MAX_ARG_BYTES = 32_768; // 32 KB

/**
 * Layer 6: Validates argument payload size, required fields & basic JSON types
 * against the registered MCP tool's `inputSchema`, plus `ArgumentPolicyEngine`.
 */
export function validateToolArguments(params: {
  tool?: Tool;
  toolName: string;
  identity: Identity;
  args?: Record<string, unknown>;
  argumentPolicyEngine?: ArgumentPolicyEngine;
  maxArgBytes?: number;
}): ArgumentValidationResult {
  const { tool, toolName, identity, args, argumentPolicyEngine } = params;
  const maxBytes = params.maxArgBytes ?? DEFAULT_MAX_ARG_BYTES;
  const callArgs = args ?? {};

  const serialized = JSON.stringify(callArgs);
  if (Buffer.byteLength(serialized, "utf-8") > maxBytes) {
    return {
      valid: false,
      reasonCode: "ARG_SIZE_EXCEEDED",
      reason: `Arguments exceed maximum allowed size (${maxBytes} bytes)`,
      findings: [
        {
          ruleId: "VAL_MAX_ARG_BYTES",
          category: "validation",
          severity: "high",
          confidence: 1.0,
          riskPoints: 30,
          description: `Arguments size exceeded ${maxBytes} bytes`,
        },
      ],
    };
  }

  // Validate against registered MCP tool inputSchema if available
  const schema = tool?.inputSchema as
    | {
        required?: string[];
        properties?: Record<string, { type?: string }>;
      }
    | undefined;

  if (schema) {
    for (const reqField of schema.required ?? []) {
      if (callArgs[reqField] === undefined || callArgs[reqField] === null) {
        return {
          valid: false,
          reasonCode: "ARG_SCHEMA_INVALID",
          reason: `Missing required argument "${reqField}" for tool "${toolName}"`,
          findings: [
            {
              ruleId: "VAL_MISSING_REQUIRED_ARG",
              category: "validation",
              severity: "medium",
              confidence: 1.0,
              riskPoints: 15,
              description: `Missing required argument "${reqField}"`,
              location: reqField,
            },
          ],
        };
      }
    }

    for (const [key, prop] of Object.entries(schema.properties ?? {})) {
      const val = callArgs[key];
      if (val === undefined) continue;
      if (prop.type === "string" && typeof val !== "string") {
        return {
          valid: false,
          reasonCode: "ARG_SCHEMA_INVALID",
          reason: `Argument "${key}" must be a string`,
          findings: [
            {
              ruleId: "VAL_INVALID_ARG_TYPE",
              category: "validation",
              severity: "medium",
              confidence: 1.0,
              riskPoints: 15,
              description: `Argument "${key}" expected string`,
              location: key,
            },
          ],
        };
      }
      if ((prop.type === "number" || prop.type === "integer") && typeof val !== "number") {
        return {
          valid: false,
          reasonCode: "ARG_SCHEMA_INVALID",
          reason: `Argument "${key}" must be a number`,
          findings: [
            {
              ruleId: "VAL_INVALID_ARG_TYPE",
              category: "validation",
              severity: "medium",
              confidence: 1.0,
              riskPoints: 15,
              description: `Argument "${key}" expected number`,
              location: key,
            },
          ],
        };
      }
      if (prop.type === "boolean" && typeof val !== "boolean") {
        return {
          valid: false,
          reasonCode: "ARG_SCHEMA_INVALID",
          reason: `Argument "${key}" must be a boolean`,
          findings: [
            {
              ruleId: "VAL_INVALID_ARG_TYPE",
              category: "validation",
              severity: "medium",
              confidence: 1.0,
              riskPoints: 15,
              description: `Argument "${key}" expected boolean`,
              location: key,
            },
          ],
        };
      }
    }
  }

  // Enforce Argument-Level Policy (path traversal, SSRF, sensitive patterns)
  if (argumentPolicyEngine) {
    const policyRes = argumentPolicyEngine.evaluate(identity, toolName, args);
    const policyFindings: DetectorFinding[] = policyRes.violations.map((v) => ({
      ruleId: `ARGPOL_${v.code}`,
      category: "validation",
      severity: "high",
      confidence: 0.95,
      riskPoints: 50,
      description: v.message,
      location: v.arg,
    }));

    if (!policyRes.allowed) {
      return {
        valid: false,
        reasonCode: "ARG_POLICY_VIOLATION",
        reason: policyRes.violations.map((v) => v.message).join("; "),
        findings: policyFindings,
      };
    }

    return { valid: true, findings: policyFindings };
  }

  return { valid: true, findings: [] };
}
