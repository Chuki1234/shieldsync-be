/**
 * /api/vault — protected vault CRUD.
 *
 * All handlers run after `requireAuth`, so RLS enforcement plus an
 * explicit per-user filter give us defence-in-depth.
 */

import { Router } from "express";
import rateLimit from "express-rate-limit";
import { requireAuth } from "../middleware/auth.middleware";
import {
  deleteVault,
  getVault,
  postVault,
} from "../controllers/vault.controller";

const vaultLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "rate_limited",
    message: "Too many vault requests — slow down.",
  },
});

const router = Router();

router.use(requireAuth);
router.use(vaultLimiter);

/**
 * @openapi
 * /api/vault:
 *   get:
 *     tags: [Vault]
 *     summary: List the caller's vault entries (decrypted)
 *     description: |
 *       Returns every entry whose `user_id` matches the JWT subject,
 *       sorted by `created_at` desc. Each entry's `encrypted_val`
 *       (AES-256-GCM ciphertext stored in Postgres) is decrypted in
 *       memory and returned as plaintext `password`.
 *     security:
 *       - bearerAuth: []
 *     responses:
 *       200:
 *         description: Vault entries.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/VaultListResponse'
 *       401:
 *         $ref: '#/components/responses/Unauthorized'
 *   post:
 *     tags: [Vault]
 *     summary: Create a new vault entry
 *     description: |
 *       Encrypts `password` with AES-256-GCM (random 12-byte IV per record,
 *       128-bit auth tag) and stores it under the authenticated user.
 *     security:
 *       - bearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [label, password]
 *             properties:
 *               label:
 *                 type: string
 *                 minLength: 1
 *                 maxLength: 120
 *                 example: "GitHub"
 *               password:
 *                 type: string
 *                 minLength: 1
 *                 maxLength: 1024
 *                 example: "Tr0ub4dor&3xK!9p"
 *     responses:
 *       201:
 *         description: Created entry.
 *         content:
 *           application/json:
 *             schema:
 *               $ref: '#/components/schemas/VaultSingleResponse'
 *       400:
 *         $ref: '#/components/responses/BadRequest'
 *       401:
 *         $ref: '#/components/responses/Unauthorized'
 */
router.get("/", getVault);
router.post("/", postVault);

/**
 * @openapi
 * /api/vault/{id}:
 *   delete:
 *     tags: [Vault]
 *     summary: Delete a vault entry
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema:
 *           type: string
 *           format: uuid
 *     responses:
 *       200:
 *         description: Deletion confirmed.
 *         content:
 *           application/json:
 *             schema:
 *               type: object
 *               properties:
 *                 ok: { type: boolean, example: true }
 *                 id: { type: string, format: uuid }
 *       400:
 *         $ref: '#/components/responses/BadRequest'
 *       401:
 *         $ref: '#/components/responses/Unauthorized'
 *       404:
 *         description: No entry with that id belongs to the caller.
 */
router.delete("/:id", deleteVault);

export default router;
