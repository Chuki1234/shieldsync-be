/**
 * Supabase client factories.
 *
 * Two clients are exported:
 *
 *   1. `supabaseAdmin` — uses the SERVICE_ROLE key. Bypasses RLS. Used only
 *      when we have already verified the caller's identity via the auth
 *      middleware and we explicitly scope queries by `user_id`.
 *
 *   2. `supabaseForToken(jwt)` — anon-key client with the user's JWT
 *      attached. RLS still applies; a great defence-in-depth layer so a
 *      coding mistake (e.g. forgotten `.eq("user_id", uid)`) cannot leak
 *      another user's row.
 */

import { createClient, SupabaseClient } from "@supabase/supabase-js";
import { env } from "./env";

export const supabaseAdmin: SupabaseClient = createClient(
  env.supabase.url,
  env.supabase.serviceRoleKey,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  },
);

export function supabaseForToken(accessToken: string): SupabaseClient {
  return createClient(env.supabase.url, env.supabase.anonKey, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
    global: {
      headers: { Authorization: `Bearer ${accessToken}` },
    },
  });
}
