import "server-only";

import { Pool } from "pg";
import { readFileSync } from "node:fs";
import { join } from "node:path";

let pool: Pool | undefined;

export function getOAuthDatabase(): Pool {

  if (pool) return pool;

  const required = [
    "OAUTH_DB_HOST",
    "OAUTH_DB_PORT",
    "OAUTH_DB_NAME",
    "OAUTH_DB_USER",
    "OAUTH_DB_PASSWORD"
  ];

  for (const name of required) {
    if (!process.env[name]) {
      throw new Error("OAuth database configuration missing");
    }
  }

  pool = new Pool({
    host: process.env.OAUTH_DB_HOST?.trim(),
    port: Number(process.env.OAUTH_DB_PORT?.trim()),
    database: process.env.OAUTH_DB_NAME?.trim(),
    user: process.env.OAUTH_DB_USER?.trim(),
    password: process.env.OAUTH_DB_PASSWORD,

    ssl: {
      rejectUnauthorized: true,
      ca: readFileSync(
        join(process.cwd(), "supabase-ca.crt"),
        "utf8"
      )
    },

    max: 2,
    idleTimeoutMillis: 10000,
    connectionTimeoutMillis: 10000,
    statement_timeout: 10000
  });

  pool.on("error", () => {
    console.error("OAuth database connection error");
  });

  return pool;
}
