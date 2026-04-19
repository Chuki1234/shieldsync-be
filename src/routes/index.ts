/**
 * Top-level API router. Mounts feature routers under /api/*.
 */

import { Router } from "express";
import auditRoutes from "./audit.routes";
import vaultRoutes from "./vault.routes";

const router = Router();

/**
 * @openapi
 * /api/health:
 *   get:
 *     tags: [Health]
 *     summary: Liveness probe
 *     responses:
 *       200:
 *         description: Service is up.
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 ok: { type: boolean, example: true }
 *                 service: { type: string, example: "pwnguard-be" }
 */
router.get("/health", (_req, res) => {
  res.status(200).json({ ok: true, service: "pwnguard-be" });
});

router.use("/audit", auditRoutes);
router.use("/vault", vaultRoutes);

export default router;
