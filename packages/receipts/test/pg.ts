// The database of a test that runs on Postgres. By default it is PGlite in this process. With TEST_DATABASE_URL set,
// it is a new, empty database on that server, through one pg connection: one connection with no `connect`, as PGlite
// is, so a store runs the same statements on both. CI sets the variable in its Postgres job. Many connections at once
// are the subject of log-store-postgres.test.ts. The databases stay on the server after the run, so point
// TEST_DATABASE_URL only at a throwaway server, such as the service container of the CI job.
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { PGlite } from "@electric-sql/pglite";

export interface TestDb {
  query(text: string, values?: unknown[]): Promise<{ rows: any[] }>;
  close(): Promise<void>;
}

interface PgClient {
  connect(): Promise<void>;
  query(text: string, values?: unknown[]): Promise<{ rows: any[] }>;
  end(): Promise<void>;
}

export async function testDb(): Promise<TestDb> {
  const url = process.env.TEST_DATABASE_URL;
  if (!url) return new PGlite();
  // pg is an optional peer with no bundled types; loaded the way the CLI loads it
  const { Client } = createRequire(import.meta.url)("pg") as { Client: new (o: { connectionString: string }) => PgClient };
  const open = async (u: string) => {
    const c = new Client({ connectionString: u });
    await c.connect();
    return c;
  };
  const name = `test_${randomBytes(8).toString("hex")}`;
  const admin = await open(url);
  try {
    await admin.query(`CREATE DATABASE ${name}`);
  } finally {
    await admin.end();
  }
  const at = new URL(url);
  at.pathname = `/${name}`;
  const c = await open(at.toString());
  return { query: (text, values) => c.query(text, values), close: () => c.end() };
}
