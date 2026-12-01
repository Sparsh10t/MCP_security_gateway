import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import { canonicalJson, sha256Hex } from "../audit/hashChain.js";
import type { AuditLogger } from "../audit/logger.js";
import { redactAndHashArgs } from "../audit/redactor.js";
import { getPostgresPool, isPostgresConnected } from "../services/postgres.js";

export type ApprovalStatus = "pending" | "approved" | "denied" | "executed" | "expired";

export interface ApprovalRequestRecord {
  id: string;
  tool: string;
  argsRedacted: Record<string, unknown>;
  requestHash: string;
  requesterId: string;
  requesterRoles: string[];
  reason: string;
  status: ApprovalStatus;
  createdAt: string;
  expiresAt: string;
  decidedBy?: string;
  decisionComment?: string;
  decidedAt?: string;
}

export class ApprovalError extends Error {
  constructor(
    public readonly code:
      | "SELF_APPROVAL_FORBIDDEN"
      | "APPROVAL_NOT_FOUND"
      | "APPROVAL_NOT_PENDING"
      | "APPROVAL_EXPIRED"
      | "APPROVAL_HASH_MISMATCH",
    message: string
  ) {
    super(message);
    this.name = "ApprovalError";
  }
}

export function computeRequestHash(
  requesterId: string,
  tool: string,
  args?: Record<string, unknown>
): string {
  return sha256Hex(
    canonicalJson({
      requesterId,
      tool,
      args: args ?? {},
    })
  );
}

export class ApprovalManager {
  private readonly queue = new Map<string, ApprovalRequestRecord>();
  private readonly emitter = new EventEmitter();
  private readonly enabled: boolean;
  private readonly defaultTimeoutMs: number;
  private auditLogger: AuditLogger | undefined;

  constructor(
    options: { enabled: boolean; defaultTimeoutMs?: number },
    auditLogger?: AuditLogger
  ) {
    this.enabled = options.enabled;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 300_000;
    this.auditLogger = auditLogger;
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  async loadFromPostgres(): Promise<void> {
    if (!isPostgresConnected()) return;
    try {
      const res = await getPostgresPool().query<{
        id: string;
        tool: string;
        args_redacted: Record<string, unknown>;
        request_hash: string;
        requester_id: string;
        requester_roles: string[];
        reason: string;
        status: ApprovalStatus;
        created_at: Date | string;
        expires_at: Date | string;
        decided_by: string | null;
        decision_comment: string | null;
        decided_at: Date | string | null;
      }>(`SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT 200`);

      for (const row of res.rows) {
        this.queue.set(row.id, {
          id: row.id,
          tool: row.tool,
          argsRedacted: row.args_redacted ?? {},
          requestHash: row.request_hash,
          requesterId: row.requester_id,
          requesterRoles: row.requester_roles ?? [],
          reason: row.reason,
          status: row.status,
          createdAt: new Date(row.created_at).toISOString(),
          expiresAt: new Date(row.expires_at).toISOString(),
          ...(row.decided_by ? { decidedBy: row.decided_by } : {}),
          ...(row.decision_comment ? { decisionComment: row.decision_comment } : {}),
          ...(row.decided_at ? { decidedAt: new Date(row.decided_at).toISOString() } : {}),
        });
      }
    } catch (err) {
      console.error("[approval] postgres load failed:", err instanceof Error ? err.message : String(err));
    }
  }

  private async persist(record: ApprovalRequestRecord): Promise<void> {
    if (!isPostgresConnected()) return;
    try {
      await getPostgresPool().query(
        `INSERT INTO approval_requests (
          id, tool, args_redacted, request_hash, requester_id, requester_roles,
          reason, status, created_at, expires_at, decided_by, decision_comment, decided_at
        ) VALUES ($1,$2,$3::jsonb,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
        ON CONFLICT (id) DO UPDATE SET
          status = EXCLUDED.status,
          decided_by = EXCLUDED.decided_by,
          decision_comment = EXCLUDED.decision_comment,
          decided_at = EXCLUDED.decided_at`,
        [
          record.id,
          record.tool,
          JSON.stringify(record.argsRedacted),
          record.requestHash,
          record.requesterId,
          record.requesterRoles,
          record.reason,
          record.status,
          record.createdAt,
          record.expiresAt,
          record.decidedBy ?? null,
          record.decisionComment ?? null,
          record.decidedAt ?? null,
        ]
      );
    } catch (err) {
      console.error("[approval] postgres persist failed:", err instanceof Error ? err.message : String(err));
    }
  }

  private async logAudit(
    userId: string,
    roles: string[],
    tool: string,
    decision: "pending_approval" | "allow" | "deny",
    reasonCode: string,
    detail: string,
    args?: Record<string, unknown>
  ): Promise<void> {
    if (!this.auditLogger) return;
    await this.auditLogger
      .log({
        traceId: `appr-${Date.now()}`,
        userId,
        roles,
        tool,
        ...(args !== undefined ? { args } : {}),
        decision,
        reasonCode,
        findings: [
          {
            detector: "approval.v1",
            category: "human_approval",
            severity: decision === "deny" ? "high" : "medium",
            action: decision,
            detail,
          },
        ],
        latencyMs: 0,
      })
      .catch(() => { });
  }

  async createPendingRequest(params: {
    requesterId: string;
    requesterRoles: string[];
    tool: string;
    args?: Record<string, unknown>;
    reason: string;
    timeoutMs?: number;
  }): Promise<ApprovalRequestRecord> {
    const id = crypto.randomUUID();
    const now = Date.now();
    const ttl = params.timeoutMs ?? this.defaultTimeoutMs;
    const { argsRedacted } = redactAndHashArgs(params.args);
    const requestHash = computeRequestHash(params.requesterId, params.tool, params.args);

    const record: ApprovalRequestRecord = {
      id,
      tool: params.tool,
      argsRedacted,
      requestHash,
      requesterId: params.requesterId,
      requesterRoles: params.requesterRoles,
      reason: params.reason,
      status: "pending",
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttl).toISOString(),
    };

    this.queue.set(id, record);
    await this.persist(record);
    await this.logAudit(
      params.requesterId,
      params.requesterRoles,
      params.tool,
      "pending_approval",
      "APPROVAL_REQUESTED",
      `id=${id}`,
      params.args
    );

    return record;
  }

  private expireIfNeeded(record: ApprovalRequestRecord): ApprovalRequestRecord {
    if (record.status === "pending" && Date.now() >= new Date(record.expiresAt).getTime()) {
      record.status = "expired";
      record.decidedAt = new Date().toISOString();
      record.decisionComment = "Timed out (fail-closed deny)";
    }
    return record;
  }

  listRequests(statusFilter?: ApprovalStatus): ApprovalRequestRecord[] {
    const out: ApprovalRequestRecord[] = [];
    for (const rec of this.queue.values()) {
      const updated = this.expireIfNeeded(rec);
      if (!statusFilter || updated.status === statusFilter) {
        out.push({ ...updated });
      }
    }
    return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  getRequest(id: string): ApprovalRequestRecord | undefined {
    const rec = this.queue.get(id);
    if (!rec) return undefined;
    return { ...this.expireIfNeeded(rec) };
  }

  async approve(
    id: string,
    adminUserId: string,
    comment?: string
  ): Promise<ApprovalRequestRecord> {
    const rec = this.queue.get(id);
    if (!rec) {
      throw new ApprovalError("APPROVAL_NOT_FOUND", `Approval request "${id}" not found`);
    }

    this.expireIfNeeded(rec);
    if (rec.status === "expired") {
      await this.persist(rec);
      throw new ApprovalError("APPROVAL_EXPIRED", `Approval request "${id}" has expired`);
    }
    if (rec.status !== "pending") {
      throw new ApprovalError(
        "APPROVAL_NOT_PENDING",
        `Approval request "${id}" is already ${rec.status}`
      );
    }

    // Requesters cannot approve their own requests
    if (rec.requesterId === adminUserId) {
      await this.logAudit(
        adminUserId,
        ["admin"],
        rec.tool,
        "deny",
        "APPROVAL_SELF_APPROVE_BLOCKED",
        `id=${id}`
      );
      throw new ApprovalError(
        "SELF_APPROVAL_FORBIDDEN",
        "Requesters cannot approve their own requests"
      );
    }

    rec.status = "approved";
    rec.decidedBy = adminUserId;
    rec.decidedAt = new Date().toISOString();
    if (comment) rec.decisionComment = comment;

    await this.persist(rec);
    await this.logAudit(
      adminUserId,
      ["admin"],
      rec.tool,
      "allow",
      "APPROVAL_GRANTED",
      `id=${id} requester=${rec.requesterId}`
    );

    this.emitter.emit(`decided:${id}`, { ...rec });
    return { ...rec };
  }

  async deny(
    id: string,
    adminUserId: string,
    comment?: string
  ): Promise<ApprovalRequestRecord> {
    const rec = this.queue.get(id);
    if (!rec) {
      throw new ApprovalError("APPROVAL_NOT_FOUND", `Approval request "${id}" not found`);
    }

    this.expireIfNeeded(rec);
    if (rec.status !== "pending") {
      throw new ApprovalError(
        "APPROVAL_NOT_PENDING",
        `Approval request "${id}" is already ${rec.status}`
      );
    }

    rec.status = "denied";
    rec.decidedBy = adminUserId;
    rec.decidedAt = new Date().toISOString();
    rec.decisionComment = comment ?? "Denied by administrator";

    await this.persist(rec);
    await this.logAudit(
      adminUserId,
      ["admin"],
      rec.tool,
      "deny",
      "APPROVAL_DENIED",
      `id=${id} comment=${rec.decisionComment}`
    );

    this.emitter.emit(`decided:${id}`, { ...rec });
    return { ...rec };
  }

  /**
   * Single-use consumption bound to the exact request hash.
   */
  async consumeApproved(
    id: string,
    requesterId: string,
    tool: string,
    args?: Record<string, unknown>
  ): Promise<ApprovalRequestRecord> {
    const rec = this.queue.get(id);
    if (!rec) {
      throw new ApprovalError("APPROVAL_NOT_FOUND", `Approval "${id}" not found`);
    }
    this.expireIfNeeded(rec);
    if (rec.status === "expired") {
      await this.persist(rec);
      throw new ApprovalError("APPROVAL_EXPIRED", `Approval "${id}" expired`);
    }
    if (rec.status !== "approved") {
      throw new ApprovalError(
        "APPROVAL_NOT_PENDING",
        `Approval "${id}" cannot be executed (status=${rec.status})`
      );
    }

    const expectedHash = computeRequestHash(requesterId, tool, args);
    if (expectedHash !== rec.requestHash) {
      throw new ApprovalError(
        "APPROVAL_HASH_MISMATCH",
        "Request payload does not match the approved request hash"
      );
    }

    rec.status = "executed";
    await this.persist(rec);
    return { ...rec };
  }

  /**
   * Holds the request until approved, denied, or expired.
   */
  async waitForDecision(
    id: string,
    timeoutMs?: number
  ): Promise<ApprovalRequestRecord> {
    const rec = this.queue.get(id);
    if (!rec) {
      throw new ApprovalError("APPROVAL_NOT_FOUND", `Approval "${id}" not found`);
    }
    this.expireIfNeeded(rec);
    if (rec.status !== "pending") {
      return { ...rec };
    }

    const remainingMs = Math.max(
      1,
      Math.min(
        timeoutMs ?? this.defaultTimeoutMs,
        new Date(rec.expiresAt).getTime() - Date.now()
      )
    );

    return new Promise((resolve) => {
      let settled = false;
      const onDecided = (updated: ApprovalRequestRecord) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(updated);
      };

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        this.emitter.off(`decided:${id}`, onDecided);
        this.expireIfNeeded(rec);
        void this.persist(rec);
        void this.logAudit(
          rec.requesterId,
          rec.requesterRoles,
          rec.tool,
          "deny",
          "APPROVAL_EXPIRED",
          `id=${id}`
        );
        resolve({ ...rec });
      }, remainingMs);

      this.emitter.once(`decided:${id}`, onDecided);
    });
  }
}
