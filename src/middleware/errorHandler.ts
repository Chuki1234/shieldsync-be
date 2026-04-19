/**
 * Centralised Express error handler.
 *
 * Keeps secrets / stack traces out of the response in production while
 * still surfacing useful info in development.
 */

import type { NextFunction, Request, Response } from "express";
import { isProd } from "../config/env";

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function errorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  // _next is required by Express for it to recognise this as an error handler.
  _next: NextFunction,
): void {
  const message =
    err instanceof Error ? err.message : "Internal server error";

  // Redact in prod — never echo raw errors that may contain provider details.
  console.error("[error]", message);

  res.status(500).json({
    error: "internal_error",
    message: isProd ? "Something went wrong" : message,
  });
}

export function notFoundHandler(_req: Request, res: Response): void {
  res.status(404).json({ error: "not_found", message: "Route not found" });
}
