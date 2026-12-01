/**
 * Core security pipeline — every tool call passes through these checks:
 *
 *   1. JWT auth     — valid token? who are you?
 *   2. RBAC         — does your role allow this tool?
 *   3. Rate limiter — are you calling too fast?
 *   4. Request scan — do your arguments contain secrets or injection?
 *   5. Upstream     — forward the call to the real MCP server
 *   6. Response scan — does the response contain secrets/PII/injection?
 *   7. Audit log    — record everything
 *
 * Fail closed: any error → deny, never accidentally allow.
 */

import crypto from "node:crypto";
import {
  ProtocolError,
  ProtocolErrorCode,
  Server,
  type McpServerFactory,
} from "@modelcontextprotocol/server";
import type { AuditLogger } from "../audit/logger.js";
import type { AuditEventInput } from "../audit/types.js";
import { identityFromAuthInfo } from "../auth/identity.js";
import { env } from "../config/env.js";
import { applyResponseFiltersWithGemini } from "../filters/pipeline.js";
import { inspectToolArgumentsWithGemini } from "../inspect/requestInspector.js";
import type { PolicyEngine } from "../policy/evaluator.js";
import type { ApprovalManager } from "../approval/approvalManager.js";
import type { ArgumentPolicyEngine } from "../policy/argumentPolicy.js";
import type { ToolPinningManager } from "../pinning/toolPinning.js";
import type { MultiTurnChainAnalyzer } from "../risk/chainAnalyzer.js";
import { computeCallTrustScore, type TrustScoreInput } from "../risk/trustScore.js";
import type { InMemoryRateLimiter } from "../ratelimit/tokenBucket.js";
import {
  UnknownToolError,
  UpstreamUnavailableError,
  type UpstreamManager,
} from "./upstreamManager.js";

const POLICY_DENIED_RPC_CODE = -32003;
const RATE_LIMITED_RPC_CODE = -32029;

async function persistAudit(auditLogger: AuditLogger, input: AuditEventInput): Promise<void> {
  try {
    await auditLogger.log(input);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error("[audit] write failed:", msg);
    if (env.AUDIT_FAIL_CLOSED) {
      throw new ProtocolError(ProtocolErrorCode.InternalError, "AUDIT_FAILURE: unable to persist audit record");
    }
  }
}

export interface GatewayFeatureOptions {
  pinningManager?: ToolPinningManager;
  argumentPolicyEngine?: ArgumentPolicyEngine;
  approvalManager?: ApprovalManager;
  chainAnalyzer?: MultiTurnChainAnalyzer;
}

export function createGatewayServerFactory(
  upstreamManager: UpstreamManager,
  policyEngine: PolicyEngine,
  auditLogger: AuditLogger,
  rateLimiter: InMemoryRateLimiter,
  features?: GatewayFeatureOptions
): McpServerFactory {
  return (ctx) => {
    const identity = identityFromAuthInfo(ctx.authInfo);

    const server = new Server(
      { name: "mcp-security-gateway", version: "1.0.0" },
      { capabilities: { tools: {} } }
    );

    // tools/list — return only the tools this user's role can see
    server.setRequestHandler("tools/list", async () => {
      if (!identity) {
        throw new ProtocolError(ProtocolErrorCode.InvalidRequest, "AUTH_REQUIRED: missing authenticated identity");
      }
      const allTools = upstreamManager.listTools();
      const visibleTools = policyEngine.filterVisibleTools(identity, allTools);
      console.log(`[gateway] tools/list user=${identity.userId} roles=[${identity.roles.join(",")}] visible=${visibleTools.length}/${allTools.length}`);
      return { tools: visibleTools };
    });

    // tools/call — the full 7-step security pipeline
    server.setRequestHandler("tools/call", async (request) => {
      if (!identity) {
        throw new ProtocolError(ProtocolErrorCode.InvalidRequest, "AUTH_REQUIRED: missing authenticated identity");
      }

      const traceId = crypto.randomUUID();
      const { name, arguments: args } = request.params;
      const startedAt = Date.now();
      const upstreamPrefix = name.includes(".") ? name.split(".")[0] : "default";
      const sessionId = (ctx as { sessionId?: string }).sessionId ?? `${identity.userId}:${upstreamPrefix}`;
      const scoreCtx: TrustScoreInput = { authOk: true, rbacEffect: "allow" };

      // --- Step 1 & 2: RBAC policy check ---
      const decision = policyEngine.evaluateToolCall(identity, name, args);
      let requiresHumanApproval = decision.effect === "require_approval";
      let approvalReason = decision.reason;
      scoreCtx.rbacEffect = decision.effect;

      if (!decision.allowed && !requiresHumanApproval) {
        const latencyMs = Date.now() - startedAt;
        features?.chainAnalyzer?.recordOutcome(sessionId, identity.userId, name, args, {
          denied: true,
          hadInjection: false,
        });
        await persistAudit(auditLogger, {
          traceId, userId: identity.userId, roles: identity.roles, tool: name,
          ...(args !== undefined ? { args } : {}),
          decision: "deny",
          reasonCode: decision.reasonCode, latencyMs,
          trustScore: computeCallTrustScore(scoreCtx),
        });
        console.warn(`[gateway] tools/call DENIED user=${identity.userId} tool=${name} code=${decision.reasonCode} (${latencyMs}ms)`);
        throw new ProtocolError(POLICY_DENIED_RPC_CODE, `${decision.reasonCode}: ${decision.reason}`, {
          traceId, reasonCode: decision.reasonCode, effect: decision.effect, tool: name,
          userId: identity.userId, roles: identity.roles,
        });
      }

      // If RBAC marked require_approval AND approvalManager is disabled, fail-closed deny
      if (requiresHumanApproval && (!features?.approvalManager || !features.approvalManager.isEnabled())) {
        const latencyMs = Date.now() - startedAt;
        await persistAudit(auditLogger, {
          traceId, userId: identity.userId, roles: identity.roles, tool: name,
          ...(args !== undefined ? { args } : {}),
          decision: "require_approval",
          reasonCode: decision.reasonCode, latencyMs,
        });
        throw new ProtocolError(POLICY_DENIED_RPC_CODE, `${decision.reasonCode}: ${decision.reason}`, {
          traceId, reasonCode: decision.reasonCode, effect: decision.effect, tool: name,
          userId: identity.userId, roles: identity.roles,
        });
      }

      // --- Step 2.5: Argument-Level Policy (after RBAC) ---
      let dryRunFindings: import("../audit/types.js").AuditFinding[] = [];
      if (features?.argumentPolicyEngine) {
        const argPolicyRes = features.argumentPolicyEngine.evaluate(identity, name, args);
        scoreCtx.argPolicyViolations = argPolicyRes.violations.length;
        scoreCtx.argPolicyDryRun = argPolicyRes.dryRun;
        if (!argPolicyRes.allowed) {
          const latencyMs = Date.now() - startedAt;
          const summary = argPolicyRes.violations.map((v) => `${v.ruleId}:${v.code}`).join(", ");
          await persistAudit(auditLogger, {
            traceId, userId: identity.userId, roles: identity.roles, tool: name,
            ...(args !== undefined ? { args } : {}),
            decision: "deny",
            reasonCode: "ARG_POLICY_VIOLATION",
            findings: argPolicyRes.findings,
            latencyMs,
            trustScore: computeCallTrustScore(scoreCtx),
          });
          console.warn(`[gateway] tools/call ARG_POLICY_VIOLATION user=${identity.userId} tool=${name} rules=[${summary}] (${latencyMs}ms)`);
          throw new ProtocolError(
            POLICY_DENIED_RPC_CODE,
            `ARG_POLICY_VIOLATION: ${argPolicyRes.violations.map((v) => v.message).join("; ")}`,
            { traceId, reasonCode: "ARG_POLICY_VIOLATION", violations: argPolicyRes.violations }
          );
        }
        if (argPolicyRes.findings.length > 0) {
          dryRunFindings = argPolicyRes.findings;
        }
      }

      // --- Step 3: Rate limiter ---
      const rate = rateLimiter.consume(identity.userId, name, decision.rateLimitPerMinute);
      if (!rate.allowed) {
        scoreCtx.rateLimited = true;
        const latencyMs = Date.now() - startedAt;
        await persistAudit(auditLogger, {
          traceId, userId: identity.userId, roles: identity.roles, tool: name,
          ...(args !== undefined ? { args } : {}),
          decision: "rate_limited", reasonCode: "RATE_LIMITED", latencyMs,
          trustScore: computeCallTrustScore(scoreCtx),
        });
        console.warn(`[gateway] tools/call RATE_LIMITED user=${identity.userId} tool=${name} retryAfter=${rate.retryAfterSeconds}s`);
        throw new ProtocolError(
          RATE_LIMITED_RPC_CODE,
          `RATE_LIMITED: Rate limit exceeded for "${name}". Retry after ${rate.retryAfterSeconds}s.`,
          { traceId, reasonCode: "RATE_LIMITED", retryAfterSeconds: rate.retryAfterSeconds, limit: rate.limit }
        );
      }

      // --- Step 3.5: Tool Definition Pinning (rug-pull check) ---
      if (features?.pinningManager) {
        const pinCheck = features.pinningManager.checkToolAllowed(name);
        if (pinCheck.record) {
          scoreCtx.pinStatus = pinCheck.record.status;
          scoreCtx.hasSquattingFlag = pinCheck.record.squattingFlags.length > 0;
        }
        if (!pinCheck.allowed) {
          const latencyMs = Date.now() - startedAt;
          const reasonCode = pinCheck.reasonCode ?? "TOOL_RUG_PULL_DETECTED";
          await persistAudit(auditLogger, {
            traceId, userId: identity.userId, roles: identity.roles, tool: name,
            ...(args !== undefined ? { args } : {}),
            decision: reasonCode === "TOOL_PIN_PENDING" ? "pending_approval" : "blocked",
            reasonCode,
            findings: pinCheck.record?.poisoningFindings ?? [],
            latencyMs,
            trustScore: computeCallTrustScore(scoreCtx),
          });
          console.warn(`[gateway] tools/call ${reasonCode} user=${identity.userId} tool=${name} (${latencyMs}ms)`);
          throw new ProtocolError(POLICY_DENIED_RPC_CODE, `${reasonCode}: ${pinCheck.reason}`, {
            traceId, reasonCode, tool: name,
          });
        }
      }

      // --- Step 4: Scan arguments for secrets & prompt injection ---
      const inspection = await inspectToolArgumentsWithGemini(name, args);
      if (!inspection.passed) {
        const latencyMs = Date.now() - startedAt;
        const reasonCode = inspection.reasonCode ?? "SECRET_IN_ARGUMENTS";
        scoreCtx.hasArgSecret = reasonCode === "SECRET_IN_ARGUMENTS";
        scoreCtx.hasArgInjection = reasonCode === "PROMPT_INJECTION_IN_ARGUMENTS";
        await persistAudit(auditLogger, {
          traceId, userId: identity.userId, roles: identity.roles, tool: name,
          ...(args !== undefined ? { args } : {}),
          decision: "deny", reasonCode, findings: inspection.findings, latencyMs,
          trustScore: computeCallTrustScore({ ...scoreCtx, findings: inspection.findings }),
        });
        console.warn(`[gateway] tools/call ${reasonCode} user=${identity.userId} tool=${name} (${latencyMs}ms)`);
        throw new ProtocolError(POLICY_DENIED_RPC_CODE, `${reasonCode}: ${inspection.reason}`, {
          traceId, reasonCode, findings: inspection.findings,
        });
      }

      // --- Step 4.2: Multi-Turn Chain Analysis (Feature 2) ---
      if (features?.chainAnalyzer?.isEnabled()) {
        const chainEval = features.chainAnalyzer.evaluateCall(
          sessionId,
          identity.userId,
          name,
          args
        );
        scoreCtx.sessionAction = chainEval.action;
        scoreCtx.sessionRiskScore = chainEval.riskScore;
        if (chainEval.findings.length > 0) {
          dryRunFindings = [...dryRunFindings, ...chainEval.findings];
        }
        if (chainEval.action === "block") {
          const latencyMs = Date.now() - startedAt;
          features.chainAnalyzer.recordOutcome(sessionId, identity.userId, name, args, {
            denied: true,
            hadInjection: false,
          });
          await persistAudit(auditLogger, {
            traceId, userId: identity.userId, roles: identity.roles, tool: name,
            ...(args !== undefined ? { args } : {}),
            decision: "blocked",
            reasonCode: "SESSION_RISK_BLOCKED",
            findings: dryRunFindings,
            latencyMs,
            trustScore: computeCallTrustScore({ ...scoreCtx, findings: dryRunFindings }),
          });
          throw new ProtocolError(
            POLICY_DENIED_RPC_CODE,
            `SESSION_RISK_BLOCKED: Session risk score (${chainEval.riskScore}) exceeded block threshold`,
            { traceId, reasonCode: "SESSION_RISK_BLOCKED", riskScore: chainEval.riskScore }
          );
        }
        if (chainEval.action === "require_approval") {
          requiresHumanApproval = true;
          approvalReason = `Session risk score (${chainEval.riskScore}) requires human approval`;
        }
      }

      // --- Step 4.5: Human-in-the-Loop Approval (Feature 4) ---
      if (requiresHumanApproval && features?.approvalManager?.isEnabled()) {
        const pending = await features.approvalManager.createPendingRequest({
          requesterId: identity.userId,
          requesterRoles: identity.roles,
          tool: name,
          ...(args !== undefined ? { args } : {}),
          reason: approvalReason,
        });

        const decided = await features.approvalManager.waitForDecision(pending.id);
        if (decided.status !== "approved") {
          const latencyMs = Date.now() - startedAt;
          const code = decided.status === "expired" ? "APPROVAL_EXPIRED" : "APPROVAL_DENIED";
          throw new ProtocolError(
            POLICY_DENIED_RPC_CODE,
            `${code}: ${decided.decisionComment ?? "Request was not approved"}`,
            { traceId, reasonCode: code, approvalId: pending.id, status: decided.status }
          );
        }

        // Single-use consumption bound to exact request hash
        await features.approvalManager.consumeApproved(pending.id, identity.userId, name, args);
      }

      // --- Steps 5 & 6: Call upstream + filter the response ---
      try {
        const { result, entry } = await upstreamManager.callTool(name, args);
        const filtered = await applyResponseFiltersWithGemini(name, result, policyEngine.getResponseFilters());
        const latencyMs = Date.now() - startedAt;
        const hadInjection = filtered.findings.some(
          (f) => f.category === "prompt_injection" && (f.action !== "allow" || f.injectionDetected === true)
        );
        features?.chainAnalyzer?.recordOutcome(sessionId, identity.userId, name, args, {
          denied: filtered.blocked,
          hadInjection,
        });

        if (filtered.blocked) {
          await persistAudit(auditLogger, {
            traceId, userId: identity.userId, roles: identity.roles, tool: name,
            ...(args !== undefined ? { args } : {}),
            decision: "blocked", reasonCode: "RESPONSE_BLOCKED", findings: filtered.findings, latencyMs,
            trustScore: computeCallTrustScore({ ...scoreCtx, responseBlocked: true, findings: filtered.findings }),
          });
          console.warn(`[gateway] tools/call RESPONSE_BLOCKED user=${identity.userId} tool=${name} (${latencyMs}ms)`);
          throw new ProtocolError(POLICY_DENIED_RPC_CODE, filtered.blockReason ?? "RESPONSE_BLOCKED", {
            traceId, reasonCode: "RESPONSE_BLOCKED", findings: filtered.findings,
          });
        }

        const hasActionableFinding = filtered.findings.some(
          (f) => f.action !== "allow" && f.action !== "fallback_deterministic"
        );

        const combinedFindings = [...dryRunFindings, ...filtered.findings];
        await persistAudit(auditLogger, {
          traceId, userId: identity.userId, roles: identity.roles, tool: name,
          ...(args !== undefined ? { args } : {}),
          decision: filtered.redacted ? "allow_redacted" : "allow",
          reasonCode: result.isError ? "UPSTREAM_TOOL_ERROR" : hasActionableFinding ? "ALLOWED_WITH_FINDINGS" : "ALLOWED",
          findings: combinedFindings, latencyMs,
          trustScore: computeCallTrustScore({
            ...scoreCtx,
            responseRedacted: filtered.redacted,
            findings: combinedFindings,
          }),
        });

        console.log(`[gateway] tools/call ${filtered.redacted ? "ALLOW_REDACTED" : "ALLOW"} user=${identity.userId} role=${decision.matchedRole ?? "-"} ${name} findings=${filtered.findings.length} (${latencyMs}ms)`);
        return server.projectCallToolResult(filtered.result, entry.tool.outputSchema);

      } catch (err) {
        if (err instanceof ProtocolError) throw err;

        const latencyMs = Date.now() - startedAt;

        if (err instanceof UnknownToolError) {
          await persistAudit(auditLogger, {
            traceId, userId: identity.userId, roles: identity.roles, tool: name,
            ...(args !== undefined ? { args } : {}),
            decision: "upstream_error", reasonCode: "UNKNOWN_TOOL", latencyMs,
          });
          console.warn(`[gateway] tools/call ${name} -> unknown (${latencyMs}ms)`);
          throw new ProtocolError(ProtocolErrorCode.InvalidParams, err.message);
        }

        if (err instanceof UpstreamUnavailableError) {
          await persistAudit(auditLogger, {
            traceId, userId: identity.userId, roles: identity.roles, tool: name,
            ...(args !== undefined ? { args } : {}),
            decision: "upstream_error", reasonCode: "UPSTREAM_UNAVAILABLE", latencyMs,
          });
          console.error(`[gateway] tools/call ${name} -> unavailable (${latencyMs}ms)`);
          throw new ProtocolError(ProtocolErrorCode.InternalError, err.message);
        }

        const message = err instanceof Error ? err.message : String(err);
        await persistAudit(auditLogger, {
          traceId, userId: identity.userId, roles: identity.roles, tool: name,
          ...(args !== undefined ? { args } : {}),
          decision: "upstream_error", reasonCode: "UPSTREAM_EXECUTION_ERROR", latencyMs,
        });
        console.error(`[gateway] tools/call ${name} failed (${latencyMs}ms):`, message);
        throw new ProtocolError(ProtocolErrorCode.InternalError, `Upstream tool execution failed: ${message}`);
      }
    });

    return server;
  };
}
