/**
 * POST /api/audit
 *
 * Body: { password: string }
 *
 * Returns a strength + breach report. The raw password never leaves this
 * function scope; we explicitly do NOT log it.
 */

import type { Request, Response, NextFunction } from "express";
import { auditPassword } from "../services/audit.service";

export async function postAudit(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const { password } = req.body ?? {};

    if (typeof password !== "string" || password.length === 0) {
      res.status(400).json({
        error: "bad_request",
        message: "Field `password` is required and must be a non-empty string",
      });
      return;
    }

    if (password.length > 1024) {
      res.status(400).json({
        error: "bad_request",
        message: "Password exceeds 1024 characters",
      });
      return;
    }

    const report = await auditPassword(password);
    res.status(200).json(report);
  } catch (err) {
    next(err);
  }
}
