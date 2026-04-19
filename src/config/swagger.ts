/**
 * Swagger / OpenAPI 3.0 configuration.
 *
 * Spec is built at runtime by `swagger-jsdoc` from JSDoc `@openapi`
 * annotations attached to each route file. This keeps the docs adjacent
 * to the handler they describe, so they don't drift.
 *
 * The spec exposes a single `bearerAuth` security scheme so testers can
 * paste a Supabase access-token directly in the Swagger UI "Authorize"
 * dialog and hit the protected `/api/vault` endpoints.
 */

import path from "path";
import swaggerJsdoc, { type Options } from "swagger-jsdoc";
import { env } from "./env";

const swaggerOptions: Options = {
  definition: {
    openapi: "3.0.3",
    info: {
      title: "ShieldSync / PwnGuard API",
      version: "0.2.0",
      description:
        "Password security backend.\n\n" +
        "**Security architecture**\n" +
        "- Zero-knowledge logging — plaintext passwords never touch any log line.\n" +
        "- K-Anonymity — only the first 10 hex chars of `SHA-256(password)` are sent " +
        "to the Enzoic Passwords API.\n" +
        "- AES-256-GCM at rest for vault entries.\n" +
        "- Supabase JWT auth + Postgres RLS for defence-in-depth.",
      contact: { name: "ShieldSync" },
    },
    servers: [
      {
        url: `http://localhost:${env.port}`,
        description: "Local dev server",
      },
    ],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          bearerFormat: "JWT",
          description:
            "Supabase access token (JWT) issued by `supabase.auth.signInWith*`. " +
            "Paste it WITHOUT the `Bearer ` prefix.",
        },
      },
      schemas: {
        Error: {
          type: "object",
          properties: {
            error: { type: "string", example: "bad_request" },
            message: { type: "string", example: "Field `password` is required" },
          },
        },
        StrengthReport: {
          type: "object",
          properties: {
            score: { type: "integer", minimum: 0, maximum: 4, example: 4 },
            label: {
              type: "string",
              enum: ["Very weak", "Weak", "Fair", "Strong", "Very strong"],
              example: "Very strong",
            },
            guessesLog10: { type: "number", example: 14.2 },
            crackTimeDisplay: { type: "string", example: "centuries" },
            warning: { type: "string", example: "" },
            suggestions: {
              type: "array",
              items: { type: "string" },
              example: ["Add another word or two."],
            },
          },
        },
        BreachReport: {
          type: "object",
          properties: {
            status: {
              type: "string",
              enum: ["safe", "pwned", "unavailable"],
              example: "safe",
              description:
                "`unavailable` is returned when the Enzoic provider " +
                "is misconfigured or unreachable (server still responds).",
            },
            pwned: { type: "boolean", example: false },
            count: {
              type: "integer",
              description: "Number of exposures the password appears in.",
              example: 0,
            },
            message: {
              type: "string",
              description: "Only present when `status === 'unavailable'`.",
              example: "Enzoic rate limit / quota exceeded — try again later.",
            },
            provider: { type: "string", example: "enzoic" },
          },
        },
        AuditReport: {
          type: "object",
          properties: {
            strength: { $ref: "#/components/schemas/StrengthReport" },
            breach: { $ref: "#/components/schemas/BreachReport" },
            recommendRotation: { type: "boolean", example: false },
          },
        },
        VaultEntry: {
          type: "object",
          description:
            "A single decrypted vault entry. The server stores `encrypted_val` " +
            "(AES-256-GCM ciphertext) in Postgres and decrypts on read.",
          properties: {
            id: { type: "string", format: "uuid" },
            label: { type: "string", example: "GitHub" },
            password: {
              type: "string",
              description:
                "Plaintext password — only ever returned to the authenticated owner.",
              example: "Tr0ub4dor&3xK!9p",
            },
            strength_score: {
              type: "integer",
              minimum: 0,
              maximum: 4,
              example: 4,
            },
            created_at: { type: "string", format: "date-time" },
          },
        },
        VaultListResponse: {
          type: "object",
          properties: {
            entries: {
              type: "array",
              items: { $ref: "#/components/schemas/VaultEntry" },
            },
          },
        },
        VaultSingleResponse: {
          type: "object",
          properties: {
            entry: { $ref: "#/components/schemas/VaultEntry" },
          },
        },
      },
      responses: {
        Unauthorized: {
          description: "Missing or invalid bearer token.",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
        BadRequest: {
          description: "Validation failed.",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
        RateLimited: {
          description: "Too many requests — back off.",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/Error" },
            },
          },
        },
      },
    },
    tags: [
      { name: "Audit", description: "Password strength + leak audit (public, rate-limited)" },
      { name: "Vault", description: "Encrypted password storage (auth required)" },
      { name: "Health", description: "Liveness probe" },
    ],
  },
  apis: [
    // Globs are resolved relative to the cwd. We use absolute paths so they
    // work both during dev (tsx, .ts files) and prod (node, .js files).
    path.join(__dirname, "..", "routes", "*.ts"),
    path.join(__dirname, "..", "routes", "*.js"),
    path.join(__dirname, "..", "controllers", "*.ts"),
    path.join(__dirname, "..", "controllers", "*.js"),
  ],
};

export const swaggerSpec = swaggerJsdoc(swaggerOptions);
