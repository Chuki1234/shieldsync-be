# PwnGuard / ShieldSync — Backend

Express.js + TypeScript backend for the ShieldSync password security tool.
Talks to a Supabase Postgres database and the **Enzoic Passwords API**.

## Security architecture

| Property               | How it's implemented                                                      |
| ---------------------- | ------------------------------------------------------------------------- |
| Zero-knowledge logging | Plaintext passwords never appear in any `console.*` / log call            |
| K-Anonymity            | Only the first **10 hex chars of `SHA-256(password)`** are sent to Enzoic (`POST /v1/passwords`) |
| Provider isolation     | A single `LeakProvider` façade — Enzoic auth/quota errors degrade to `breach.status = "unavailable"` instead of crashing |
| End-to-end at rest     | `AES-256-GCM` with random per-record 12-byte IV + 16-byte auth tag        |
| Auth                   | Supabase JWT verified via `supabase.auth.getUser(token)`                  |
| Defence-in-depth       | Postgres Row Level Security (RLS) on `saved_passwords`                    |
| Abuse                  | Strict per-IP rate limit on `/api/audit` (5/min) + Helmet + CORS allowlist |

## Folder layout

```
pwnguard-be/
├── db/
│   └── schema.sql              # Run this in Supabase SQL Editor
├── src/
│   ├── config/
│   │   ├── env.ts              # Strongly-typed env loader + validation
│   │   ├── supabase.ts         # admin + per-token Supabase clients
│   │   └── swagger.ts          # OpenAPI 3.0 spec (built from JSDoc)
│   ├── controllers/            # Thin HTTP layer (parse → call service → respond)
│   │   ├── audit.controller.ts
│   │   └── vault.controller.ts
│   ├── middleware/
│   │   ├── auth.middleware.ts  # requireAuth (Supabase JWT)
│   │   └── errorHandler.ts
│   ├── routes/                 # Express routers + JSDoc swagger annotations
│   │   ├── audit.routes.ts
│   │   ├── vault.routes.ts
│   │   └── index.ts
│   ├── services/               # Pure business logic, no HTTP types
│   │   ├── audit.service.ts    # zxcvbn + leak orchestration
│   │   ├── leak.service.ts     # Enzoic K-Anonymity client (modular)
│   │   └── vault.service.ts    # encrypt → store, read → decrypt
│   ├── utils/
│   │   └── crypto.ts           # AES-256-GCM encrypt/decrypt
│   ├── app.ts                  # Express app factory + Swagger UI
│   └── server.ts               # Process entry point
├── .env.example
├── package.json
└── tsconfig.json
```

## Setup

1. **Install deps**

   ```bash
   npm install
   ```

2. **Create the DB**

   Open the Supabase SQL Editor for your project and run the contents of
   [`db/schema.sql`](./db/schema.sql). It creates the `saved_passwords` table,
   the supporting index, and the three RLS policies (select/insert/delete own).

3. **Get an Enzoic API key**

   Sign up at <https://www.enzoic.com> (Free Tier is fine for dev) and copy
   your `API Key` + `API Secret` into `.env`.

4. **Configure environment**

   ```bash
   cp .env.example .env
   ```

   Fill in:

   - `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`
   - `ENZOIC_API_KEY`, `ENZOIC_API_SECRET`
   - `MASTER_ENCRYPTION_KEY` — 32 char string, or generate hex:
     ```bash
     node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
     ```
   - `CORS_ORIGIN` — defaults to `http://localhost:3000`

5. **Run dev**

   ```bash
   npm run dev
   ```

   - API:        `http://localhost:5000/api`
   - Swagger UI: `http://localhost:5000/api-docs`
   - Raw spec:   `http://localhost:5000/api-docs.json`

## API

> Full interactive docs live at **`/api-docs`** (Swagger UI). Click
> **Authorize** and paste a Supabase JWT to test the protected vault routes.

### `GET /api/health`

Liveness probe. Returns `{ ok: true, service: "pwnguard-be" }`.

### `POST /api/audit`

Public, rate-limited to **5 req/minute/IP**.

```http
POST /api/audit
Content-Type: application/json

{ "password": "Tr0ub4dor&3xK!9p" }
```

Response:

```json
{
  "strength": {
    "score": 4,
    "label": "Very strong",
    "guessesLog10": 14.2,
    "crackTimeDisplay": "centuries",
    "warning": "",
    "suggestions": []
  },
  "breach": {
    "status": "safe",
    "pwned": false,
    "count": 0,
    "provider": "enzoic"
  },
  "recommendRotation": false
}
```

If Enzoic is unreachable / quota-exhausted you'll get
`breach.status = "unavailable"` plus a `message` — the strength report is
still returned and the server stays up.

### Vault (protected — `Authorization: Bearer <supabase_jwt>`)

| Method | Path                | Body                                  | Description                          |
| ------ | ------------------- | ------------------------------------- | ------------------------------------ |
| GET    | `/api/vault`        | —                                     | Returns the caller's entries (decrypted) |
| POST   | `/api/vault`        | `{ "label": string, "password": string }` | Encrypts + stores a new entry       |
| DELETE | `/api/vault/:id`    | —                                     | Removes the caller's entry (UUID)    |

## Scripts

| Script              | Description                       |
| ------------------- | --------------------------------- |
| `npm run dev`       | Hot-reload dev server (`tsx watch`) |
| `npm run build`     | Compile TypeScript to `dist/`     |
| `npm start`         | Run compiled JS                   |
| `npm run typecheck` | TS type check, no emit            |
