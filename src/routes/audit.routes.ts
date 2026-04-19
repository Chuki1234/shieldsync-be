/**
 * /api/audit — strict per-IP rate limit (5 req / minute) because each call
 * triggers an outbound Enzoic request and runs zxcvbn (CPU-bound).
 */

import { Router } from "express";
import rateLimit from "express-rate-limit";
import { postAudit } from "../controllers/audit.controller";

const auditLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "rate_limited",
    message: "Too many audit requests — try again in a minute.",
  },
});

const router = Router();

/**
 * @openapi
 * /api/audit:
 *   post:
 *     tags: [Audit]
 *     summary: Audit a password (strength + leak check)
 *     description: |
 *       Returns a zxcvbn strength score (0-4) plus a leak-status report
 *       computed via the Enzoic Passwords API in K-Anonymity mode.
 *
 *       **Privacy:** the raw password is processed only in memory.
 *       Only the first 10 hex characters of `SHA-256(password)` are sent
 *       to Enzoic — the full hash never leaves this server.
 *
 *       **Rate limit:** 5 requests per minute per IP.
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [password]
 *             properties:
 *               password:
 *                 type: string
 *                 minLength: 1
 *                 maxLength: 1024
 *                 example: "Tr0ub4dor&3xK!9p"
 *     responses:
 *       200:
 *         description: Audit report (strength + breach + recommendation).
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/AuditReport'
 *       400:
 *         $ref: '#/components/responses/BadRequest'
 *       429:
 *         $ref: '#/components/responses/RateLimited'
 */
router.post("/", auditLimiter, postAudit);

export default router;
