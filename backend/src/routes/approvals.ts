import { Router } from "express";
import * as z from "zod/v4";
import {
  ApprovalError,
  type ApprovalManager,
  type ApprovalStatus,
} from "../approval/approvalManager.js";
import {
  requireAdminAuth,
  requireJwtAuth,
  type AuthenticatedRequest,
} from "../middleware/authMiddleware.js";

const decisionBodySchema = z.object({
  comment: z.string().max(500).optional(),
});

export function createApprovalsRouter(approvalManager: ApprovalManager): Router {
  const router = Router();

  router.get("/api/approvals", requireJwtAuth, (req, res) => {
    const statusParam = req.query["status"];
    const validStatuses: ApprovalStatus[] = [
      "pending",
      "approved",
      "denied",
      "executed",
      "expired",
    ];
    const filter =
      typeof statusParam === "string" &&
      validStatuses.includes(statusParam as ApprovalStatus)
        ? (statusParam as ApprovalStatus)
        : undefined;

    res.json({
      enabled: approvalManager.isEnabled(),
      approvals: approvalManager.listRequests(filter),
    });
  });

  router.post(
    "/api/approvals/:id/approve",
    requireAdminAuth,
    async (req: AuthenticatedRequest, res, next) => {
      try {
        const parsed = decisionBodySchema.safeParse(req.body ?? {});
        if (!parsed.success) {
          res.status(400).json({ error: "invalid_body", details: parsed.error.message });
          return;
        }
        const id = String(req.params["id"] ?? "");
        const adminId = req.identity?.userId ?? "admin";
        const updated = await approvalManager.approve(
          id,
          adminId,
          parsed.data.comment
        );
        res.json({ ok: true, approval: updated });
      } catch (err) {
        if (err instanceof ApprovalError) {
          const status =
            err.code === "SELF_APPROVAL_FORBIDDEN"
              ? 403
              : err.code === "APPROVAL_NOT_FOUND"
                ? 404
                : 409;
          res.status(status).json({ error: err.code, message: err.message });
          return;
        }
        next(err);
      }
    }
  );

  router.post(
    "/api/approvals/:id/deny",
    requireAdminAuth,
    async (req: AuthenticatedRequest, res, next) => {
      try {
        const parsed = decisionBodySchema.safeParse(req.body ?? {});
        if (!parsed.success) {
          res.status(400).json({ error: "invalid_body", details: parsed.error.message });
          return;
        }
        const id = String(req.params["id"] ?? "");
        const adminId = req.identity?.userId ?? "admin";
        const updated = await approvalManager.deny(
          id,
          adminId,
          parsed.data.comment
        );
        res.json({ ok: true, approval: updated });
      } catch (err) {
        if (err instanceof ApprovalError) {
          const status = err.code === "APPROVAL_NOT_FOUND" ? 404 : 409;
          res.status(status).json({ error: err.code, message: err.message });
          return;
        }
        next(err);
      }
    }
  );

  return router;
}
