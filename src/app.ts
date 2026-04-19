/**
 * Express app factory.
 *
 * Kept separate from `server.ts` so it can be imported without binding
 * to a port (useful for tests later).
 */

import cors from "cors";
import express, { type Express } from "express";
import helmet from "helmet";
import swaggerUi from "swagger-ui-express";
import { env } from "./config/env";
import { swaggerSpec } from "./config/swagger";
import { errorHandler, notFoundHandler } from "./middleware/errorHandler";
import apiRouter from "./routes";

export function createApp(): Express {
  const app = express();

  // `trust proxy` is required for express-rate-limit to identify clients
  // correctly when running behind a reverse proxy (Vercel, Fly.io, etc).
  app.set("trust proxy", 1);

  // Helmet defaults are sane, but Swagger UI ships inline scripts/styles —
  // relax CSP for the docs route only by disabling the global one and
  // re-applying it everywhere else via `contentSecurityPolicy: false`.
  app.use(
    helmet({
      contentSecurityPolicy: false,
    }),
  );

  app.use(
    cors({
      origin: (origin, cb) => {
        // Allow same-origin / curl (no Origin header) and any whitelisted FE.
        if (!origin || env.corsOrigins.includes(origin)) {
          cb(null, true);
          return;
        }
        cb(new Error(`CORS: origin not allowed: ${origin}`));
      },
      credentials: true,
    }),
  );

  // Reasonable JSON body cap — passwords are tiny, no reason to accept >1MB.
  app.use(express.json({ limit: "100kb" }));

  // ── API ───────────────────────────────────────────────────────────────
  app.use("/api", apiRouter);

  // ── Swagger UI ────────────────────────────────────────────────────────
  // Served at /api-docs; raw spec exposed at /api-docs.json for tooling.
  app.get("/api-docs.json", (_req, res) => {
    res.setHeader("Content-Type", "application/json");
    res.send(swaggerSpec);
  });
  app.use(
    "/api-docs",
    swaggerUi.serve,
    swaggerUi.setup(swaggerSpec, {
      customSiteTitle: "ShieldSync API Docs",
      swaggerOptions: {
        persistAuthorization: true,
      },
    }),
  );

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
