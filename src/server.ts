/**
 * Process entry point — boots the HTTP server.
 */

import { createApp } from "./app";
import { env } from "./config/env";

const app = createApp();

app.listen(env.port, () => {
  console.log(
    `[pwnguard-be] Listening on http://localhost:${env.port} (${env.nodeEnv})`,
  );
  console.log(
    `[pwnguard-be] API docs:    http://localhost:${env.port}/api-docs`,
  );
  console.log(`[pwnguard-be] CORS origins: ${env.corsOrigins.join(", ")}`);
});
