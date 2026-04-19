/**
 * Vault service — DB CRUD over `saved_passwords`.
 *
 * All DB calls go through a per-request Supabase client bound to the
 * caller's JWT, so RLS is enforced even if we forget an `.eq("user_id", uid)`.
 *
 * The plain-text password never touches the DB or any log line:
 *   - on write we encrypt() before inserting;
 *   - on read we decrypt() in-memory just before responding.
 */

import type { SupabaseClient } from "@supabase/supabase-js";
import { decrypt, encrypt } from "../utils/crypto";
import { scoreStrength } from "./audit.service";

export type VaultRowDb = {
  id: string;
  user_id: string;
  label: string;
  encrypted_val: string;
  strength_score: number;
  created_at: string;
};

export type VaultEntry = {
  id: string;
  label: string;
  password: string;
  strength_score: number;
  created_at: string;
};

const TABLE = "saved_passwords";

export async function listVault(
  client: SupabaseClient,
  userId: string,
): Promise<VaultEntry[]> {
  const { data, error } = await client
    .from(TABLE)
    .select("id, user_id, label, encrypted_val, strength_score, created_at")
    .eq("user_id", userId)
    .order("created_at", { ascending: false });

  if (error) throw new Error(`[vault] list failed: ${error.message}`);

  const rows = (data ?? []) as VaultRowDb[];
  return rows.map((r) => ({
    id: r.id,
    label: r.label,
    password: decrypt(r.encrypted_val),
    strength_score: r.strength_score,
    created_at: r.created_at,
  }));
}

export async function createVaultEntry(
  client: SupabaseClient,
  userId: string,
  label: string,
  plaintextPassword: string,
): Promise<VaultEntry> {
  const encrypted_val = encrypt(plaintextPassword);
  const strength_score = scoreStrength(plaintextPassword).score;

  const { data, error } = await client
    .from(TABLE)
    .insert({
      user_id: userId,
      label,
      encrypted_val,
      strength_score,
    })
    .select("id, user_id, label, encrypted_val, strength_score, created_at")
    .single();

  if (error || !data) {
    throw new Error(`[vault] insert failed: ${error?.message ?? "no data"}`);
  }

  const row = data as VaultRowDb;
  return {
    id: row.id,
    label: row.label,
    // Echo back the plaintext we just stored — saves the FE a round trip.
    password: plaintextPassword,
    strength_score: row.strength_score,
    created_at: row.created_at,
  };
}

export async function deleteVaultEntry(
  client: SupabaseClient,
  userId: string,
  id: string,
): Promise<boolean> {
  const { data, error } = await client
    .from(TABLE)
    .delete()
    .eq("id", id)
    .eq("user_id", userId)
    .select("id");

  if (error) throw new Error(`[vault] delete failed: ${error.message}`);

  return Array.isArray(data) && data.length > 0;
}
