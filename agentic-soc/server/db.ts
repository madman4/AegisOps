import { createHash } from "node:crypto";
import pg from "pg";
import { SCHEMA_SQL } from "./schema.js";

const { Pool } = pg;

export const pool = new Pool({
  ...(process.env.DATABASE_URL
    ? { connectionString: process.env.DATABASE_URL }
    : {
        host: process.env.DB_HOST,
        port: Number(process.env.DB_PORT ?? 5432),
        database: process.env.DB_NAME,
        user: process.env.DB_USER,
        password: process.env.DB_PASSWORD,
      }),
  max: Number(process.env.DB_POOL_SIZE ?? 10),
  connectionTimeoutMillis: Number(process.env.DB_CONNECT_TIMEOUT_MS ?? 5_000),
  idleTimeoutMillis: 30_000,
  ssl: process.env.DB_SSL === "true" ? { rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== "false" } : undefined,
});

export function stableKey(value: unknown) {
  return createHash("sha256").update(JSON.stringify(value)).digest("hex");
}

async function ensureDatabaseExists() {
  if (process.env.DATABASE_URL) return;
  const dbName = String(process.env.DB_NAME || "").trim();
  if (!dbName || !/^[a-zA-Z0-9_]+$/.test(dbName) || dbName === "postgres") return;
  const adminPool = new Pool({
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT ?? 5432),
    database: "postgres",
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    max: 1,
    connectionTimeoutMillis: Number(process.env.DB_CONNECT_TIMEOUT_MS ?? 5_000),
    ssl: process.env.DB_SSL === "true" ? { rejectUnauthorized: process.env.DB_SSL_REJECT_UNAUTHORIZED !== "false" } : undefined,
  });
  try {
    const exists = await adminPool.query("SELECT 1 FROM pg_database WHERE datname = $1", [dbName]);
    if (exists.rowCount === 0) {
      await adminPool.query(`CREATE DATABASE "${dbName}"`);
      console.log(`[AgenticSOC DB] Auto-created PostgreSQL database "${dbName}".`);
    }
  } finally {
    await adminPool.end();
  }
}

export async function migrate() {
  if (!process.env.DATABASE_URL && !process.env.DB_HOST)
    throw new Error("缺少 DATABASE_URL 或 DB_HOST，拒绝以无数据库模式启动");
  await ensureDatabaseExists();
  await pool.query(SCHEMA_SQL);
}

export async function databaseHealth() {
  const started = Date.now();
  const result = await pool.query<{ now: string; version: number }>(
    "SELECT now()::text AS now, COALESCE(MAX(version), 0)::int AS version FROM schema_migrations",
  );
  return {
    ok: true,
    latencyMs: Date.now() - started,
    serverTime: result.rows[0]?.now,
    schemaVersion: result.rows[0]?.version ?? 0,
  };
}

