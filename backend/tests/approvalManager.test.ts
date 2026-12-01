import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { ApprovalError, ApprovalManager } from "../src/approval/approvalManager.js";
import { AuditLogger } from "../src/audit/logger.js";
import { FileAuditStore } from "../src/audit/store.js";

describe("ApprovalManager (Feature 4)", () => {
  it("holds a pending request, wakes up on admin approval, and enforces single-use request hash binding", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-appr-"));
    const logger = new AuditLogger(new FileAuditStore(path.join(tmpDir, "audit.jsonl")));
    const mgr = new ApprovalManager({ enabled: true, defaultTimeoutMs: 5000 }, logger);

    const pending = await mgr.createPendingRequest({
      requesterId: "rohan",
      requesterRoles: ["dev-agent"],
      tool: "jira.delete_issue",
      args: { issueId: "SUP-142", apiKey: "sk-secret12345678901234567890" },
      reason: "Requires human approval",
    });

    // Secrets must be redacted in stored pending args
    assert.equal(pending.argsRedacted["apiKey"], "[REDACTED]");
    assert.equal(pending.status, "pending");

    const waitPromise = mgr.waitForDecision(pending.id);
    await mgr.approve(pending.id, "vikram", "Approved for ticket cleanup");

    const decided = await waitPromise;
    assert.equal(decided.status, "approved");
    assert.equal(decided.decidedBy, "vikram");

    // Hash mismatch must fail
    await assert.rejects(
      () => mgr.consumeApproved(pending.id, "rohan", "jira.delete_issue", { issueId: "SUP-999" }),
      (err: unknown) => err instanceof ApprovalError && err.code === "APPROVAL_HASH_MISMATCH"
    );

    // Exact args succeed once
    const consumed = await mgr.consumeApproved(pending.id, "rohan", "jira.delete_issue", {
      issueId: "SUP-142",
      apiKey: "sk-secret12345678901234567890",
    });
    assert.equal(consumed.status, "executed");

    // Second use must fail (single-use)
    await assert.rejects(
      () =>
        mgr.consumeApproved(pending.id, "rohan", "jira.delete_issue", {
          issueId: "SUP-142",
          apiKey: "sk-secret12345678901234567890",
        }),
      (err: unknown) => err instanceof ApprovalError && err.code === "APPROVAL_NOT_PENDING"
    );

    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("rejects self-approval and audits the attempt", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-appr-self-"));
    const logger = new AuditLogger(new FileAuditStore(path.join(tmpDir, "audit.jsonl")));
    const mgr = new ApprovalManager({ enabled: true, defaultTimeoutMs: 5000 }, logger);

    const pending = await mgr.createPendingRequest({
      requesterId: "vikram",
      requesterRoles: ["admin-agent"],
      tool: "jira.delete_issue",
      reason: "Test self-approval",
    });

    await assert.rejects(
      () => mgr.approve(pending.id, "vikram"),
      (err: unknown) => err instanceof ApprovalError && err.code === "SELF_APPROVAL_FORBIDDEN"
    );

    const { events } = await logger.query({ limit: 20 });
    assert.ok(events.some((e) => e.reasonCode === "APPROVAL_SELF_APPROVE_BLOCKED"));

    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("defaults to deny (expired) when approval times out", async () => {
    const mgr = new ApprovalManager({ enabled: true, defaultTimeoutMs: 30 });

    const pending = await mgr.createPendingRequest({
      requesterId: "priya",
      requesterRoles: ["support-agent"],
      tool: "jira.delete_issue",
      reason: "Timeout test",
      timeoutMs: 30,
    });

    const decided = await mgr.waitForDecision(pending.id, 30);
    assert.equal(decided.status, "expired");
    assert.equal(mgr.getRequest(pending.id)?.status, "expired");
  });
});
