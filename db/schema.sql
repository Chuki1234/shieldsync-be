-- =====================================================================
-- ShieldSync / PwnGuard — Supabase schema
-- Run this script in the Supabase SQL Editor.
-- Idempotent: safe to re-run.
-- =====================================================================

-- pgcrypto gives us gen_random_uuid().
create extension if not exists "pgcrypto";

-- ---------------------------------------------------------------------
-- Table: saved_passwords
-- ---------------------------------------------------------------------
create table if not exists public.saved_passwords (
    id              uuid        primary key default gen_random_uuid(),
    user_id         uuid        not null
                                references auth.users(id)
                                on delete cascade,
    label           text        not null check (char_length(label) between 1 and 120),
    encrypted_val   text        not null,
    strength_score  int         not null default 0
                                check (strength_score between 0 and 4),
    created_at      timestamptz not null default now()
);

-- Hot-path index for "give me a user's vault, newest first".
create index if not exists saved_passwords_user_created_idx
    on public.saved_passwords (user_id, created_at desc);

-- ---------------------------------------------------------------------
-- Row Level Security
-- ---------------------------------------------------------------------
alter table public.saved_passwords enable row level security;

-- Drop & recreate so the script is idempotent.
drop policy if exists "saved_passwords_select_own"
    on public.saved_passwords;
drop policy if exists "saved_passwords_insert_own"
    on public.saved_passwords;
drop policy if exists "saved_passwords_delete_own"
    on public.saved_passwords;

create policy "saved_passwords_select_own"
    on public.saved_passwords
    for select
    to authenticated
    using (user_id = auth.uid());

create policy "saved_passwords_insert_own"
    on public.saved_passwords
    for insert
    to authenticated
    with check (user_id = auth.uid());

create policy "saved_passwords_delete_own"
    on public.saved_passwords
    for delete
    to authenticated
    using (user_id = auth.uid());

-- NOTE: no UPDATE policy on purpose. Mutating an encrypted blob in place
-- is rarely what you want; the current API only supports rotate-by-replace
-- (DELETE + POST). Add a policy here later if/when that changes.
