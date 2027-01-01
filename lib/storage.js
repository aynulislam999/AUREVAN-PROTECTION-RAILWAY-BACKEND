/**
 * AUREVAN PROTECTION — Persistent Storage
 * ------------------------------------------------------------------
 * Uses Node.js's built-in `node:sqlite` module (stable-enough-to-ship
 * as of Node 22; still flagged "experimental" upstream) so there is
 * ZERO extra dependency to install on Railway. The database file lives
 * on a Railway Volume (see DEPLOYMENT-GUIDE.md) — never on the
 * container's ephemeral filesystem, which is wiped on every deploy.
 *
 * If you'd rather run Postgres (recommended once you have real
 * traffic — SQLite does not handle concurrent writers from multiple
 * instances), swap this module for a `pg` client. Every function below
 * is a small, self-contained query, so the swap is mechanical.
 */
import { DatabaseSync } from "node:sqlite";
import path from "node:path";
import fs from "node:fs";

const DB_PATH = process.env.DATABASE_PATH || path.join(process.cwd(), "data", "aurevan.sqlite");
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

const db = new DatabaseSync(DB_PATH);

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  protection_level TEXT NOT NULL,
  domain_lock TEXT,
  build_key TEXT NOT NULL,
  archived INTEGER NOT NULL DEFAULT 0,
  archive_reason TEXT,
  manifest_json TEXT,
  public_key_json TEXT,
  protected_zip_b64 TEXT,
  compatibility_report_json TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
);
`);

export function createUser({ id, email, passwordHash }) {
  db.prepare("INSERT INTO users (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)")
    .run(id, email, passwordHash, new Date().toISOString());
}

export function getUserByEmail(email) {
  return db.prepare("SELECT * FROM users WHERE email = ?").get(email) || null;
}

export function getUserById(id) {
  return db.prepare("SELECT * FROM users WHERE id = ?").get(id) || null;
}

export function createProject(project) {
  db.prepare(`
    INSERT INTO projects
      (id, user_id, name, protection_level, domain_lock, build_key, archived, archive_reason,
       manifest_json, public_key_json, protected_zip_b64, compatibility_report_json, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    project.id, project.userId, project.name, project.protectionLevel, project.domainLock || null,
    project.buildKey, project.archived ? 1 : 0, project.archiveReason || null,
    JSON.stringify(project.manifest), JSON.stringify(project.publicKeyJwk),
    project.protectedZipB64, JSON.stringify(project.compatibilityReport), project.createdAt
  );
}

export function listProjectsForUser(userId) {
  const rows = db.prepare(
    "SELECT id, name, protection_level, domain_lock, archived, archive_reason, created_at FROM projects WHERE user_id = ? ORDER BY created_at DESC"
  ).all(userId);
  return rows;
}

export function getProjectForUser(projectId, userId) {
  // the user_id check here is THE cross-user isolation guarantee — every
  // NON-ADMIN read of a project MUST go through this function, never a
  // bare "SELECT ... WHERE id = ?".
  return db.prepare("SELECT * FROM projects WHERE id = ? AND user_id = ?").get(projectId, userId) || null;
}

/**
 * ADMIN-ONLY: looks up a project across ALL users, with no ownership
 * check. Only ever call this from a route already gated by requireAdmin()
 * in server.js — never expose this to a regular authenticated user.
 */
export function getProjectByIdAdmin(projectId) {
  return db.prepare("SELECT * FROM projects WHERE id = ?").get(projectId) || null;
}

/** ADMIN-ONLY: lists every project across every user. Same caveat as above. */
export function listAllProjectsAdmin() {
  return db.prepare(
    "SELECT id, user_id, name, protection_level, domain_lock, archived, archive_reason, created_at FROM projects ORDER BY created_at DESC"
  ).all();
}

export const _db = db; // exported for tests only
