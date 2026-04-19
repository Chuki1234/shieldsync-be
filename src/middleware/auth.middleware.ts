/**
 * Auth middleware — verifies a Supabase JWT.
 *
 * Expects:  Authorization: Bearer <access_token>
 *
 * On success it attaches:
 *   req.auth = { userId, token, supabase }
 *
 * `supabase` is an anon-key client carrying the user's JWT — use this for
 * all DB calls in protected routes so RLS is enforced.
 */

import type { NextFunction, Request, Response } from "express";
import type { SupabaseClient } from "@supabase/supabase-js";
import { supabaseAdmin, supabaseForToken } from "../config/supabase";

export type AuthContext = {
  userId: string;
  token: string;
  supabase: SupabaseClient;
};

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

export async function requireAuth(
  req: Request,
  res: Response,
  next: NextFunction,
): Promise<void> {
  const header = req.header("authorization") || req.header("Authorization");

  if (!header || !header.toLowerCase().startsWith("bearer ")) {
    res.status(401).json({
      error: "unauthorized",
      message: "Missing or malformed Authorization header",
    });
    return;
  }

  const token = header.slice("bearer ".length).trim();
  if (!token) {
    res.status(401).json({
      error: "unauthorized",
      message: "Empty bearer token",
    });
    return;
  }

  try {
    // Use the admin client only as a JWT verifier — it does NOT scope queries.
    const { data, error } = await supabaseAdmin.auth.getUser(token);

    if (error || !data?.user) {
      res.status(401).json({
        error: "unauthorized",
        message: "Invalid or expired token",
      });
      return;
    }

    req.auth = {
      userId: data.user.id,
      token,
      supabase: supabaseForToken(token),
    };
    next();
  } catch {
    res.status(401).json({
      error: "unauthorized",
      message: "Token verification failed",
    });
  }
}
