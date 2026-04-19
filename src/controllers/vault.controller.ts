/**
 * Vault controllers (all routes are protected by `requireAuth`, so
 * `req.auth` is guaranteed to exist when these handlers run).
 */

import type { Request, Response, NextFunction } from "express";
import {
  createVaultEntry,
  deleteVaultEntry,
  listVault,
} from "../services/vault.service";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function getVault(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const auth = req.auth!;
    const entries = await listVault(auth.supabase, auth.userId);
    res.status(200).json({ entries });
  } catch (err) {
    next(err);
  }
}

export async function postVault(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const auth = req.auth!;
    const { label, password } = req.body ?? {};

    if (typeof label !== "string" || label.trim().length === 0) {
      res.status(400).json({
        error: "bad_request",
        message: "Field `label` is required",
      });
      return;
    }
    if (label.length > 120) {
      res.status(400).json({
        error: "bad_request",
        message: "`label` must be ≤ 120 characters",
      });
      return;
    }
    if (typeof password !== "string" || password.length === 0) {
      res.status(400).json({
        error: "bad_request",
        message: "Field `password` is required",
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

    const entry = await createVaultEntry(
      auth.supabase,
      auth.userId,
      label.trim(),
      password,
    );
    res.status(201).json({ entry });
  } catch (err) {
    next(err);
  }
}

export async function deleteVault(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const auth = req.auth!;
    const { id } = req.params;

    if (!UUID_RE.test(id)) {
      res.status(400).json({
        error: "bad_request",
        message: "`id` must be a valid UUID",
      });
      return;
    }

    const removed = await deleteVaultEntry(auth.supabase, auth.userId, id);
    if (!removed) {
      res.status(404).json({
        error: "not_found",
        message: "No vault entry with that id belongs to you",
      });
      return;
    }

    res.status(200).json({ ok: true, id });
  } catch (err) {
    next(err);
  }
}
