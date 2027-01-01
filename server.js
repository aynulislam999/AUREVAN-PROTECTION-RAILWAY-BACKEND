/**
 * AUREVAN PROTECTION — Backend (Railway)
 * ------------------------------------------------------------------
 * Deliberately built on Node.js built-ins only (http, crypto, sqlite,
 * zlib, https) — no Express, no npm install step required. This means:
 *   (a) it runs here in this sandbox with `node server.js`, so the
 *       routes below are REAL and were ACTUALLY exercised against a
 *       running server (see /tests/test-backend-api.mjs) — not just
 *       written and hoped to work.
 *   (b) on Railway it starts with zero build step: `node backend/server.js`.
 * If your team prefers Express/Fastify conventions, this is a thin
 * enough layer that porting it is mechanical — see DEPLOYMENT-GUIDE.md.
 */
import http from "node:http";
import crypto from "node:crypto";
import { rateLimit } from "./lib/ratelimit.js";
import { hashPassword, verifyPassword, issueSessionToken, verifySessionToken, generateInternalId, verifyAdminKey } from "./lib/auth.js";
import * as storage from "./lib/storage.js";
import { archiveProjectSource, fetchArchivedSource } from "./lib/github.js";
import { applyCorsHeaders, handlePreflight } from "./lib/cors.js";

import { generateSigningKeyPair } from "./lib/engine/crypto-engine.js";
import { obfuscate } from "./lib/engine/obfuscator.js";
import { buildManifestUnsigned, signManifest } from "./lib/engine/manifest.js";
import { readZip, writeZip, ZipSecurityError } from "./lib/engine/zip-lite.js";
import { gateScripts, GUARD_MARKER_ATTR } from "./lib/engine/script-gate.js";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RUNTIME_GUARD_TEMPLATE = fs.readFileSync(path.join(__dirname, "lib", "engine", "runtime-guard-template.js"), "utf8");
const ADMIN_API_KEY = process.env.ADMIN_API_KEY || null;
if (!ADMIN_API_KEY) {
  console.warn("WARNING: ADMIN_API_KEY is not set — admin endpoints (GitHub source restore, cross-user project listing) are disabled.");
}

/**
 * Neutralizes every other <script> tag on the page (see script-gate.js),
 * then injects the ONE unblocked script: the runtime guard, marked with
 * GUARD_MARKER_ATTR so gateScripts() (if ever re-run) would never touch
 * it. Order matters: gating must happen BEFORE the guard tag is added, or
 * the guard would gate itself.
 */
function protectHtml(html, runtimeGuardScriptTag) {
  const { html: gated, gatedCount } = gateScripts(html);
  let out;
  if (/<head[^>]*>/i.test(gated)) {
    out = gated.replace(/<head[^>]*>/i, (m) => m + runtimeGuardScriptTag);
  } else if (/<html[^>]*>/i.test(gated)) {
    out = gated.replace(/<html[^>]*>/i, (m) => m + "<head>" + runtimeGuardScriptTag + "</head>");
  } else {
    out = runtimeGuardScriptTag + gated; // last resort: still ship the check, even without a proper <head>
  }
  return { html: out, gatedCount };
}

const PORT = Number(process.env.PORT || 8787);
const APP_SECRET = process.env.APP_SECRET;
if (!APP_SECRET) {
  console.error("FATAL: APP_SECRET environment variable is required (used to sign session tokens). Refusing to start.");
  process.exit(1);
}

const MAX_BODY_BYTES = Number(process.env.MAX_UPLOAD_BYTES || 50 * 1024 * 1024); // 50 MB

// A single server-held ECDSA keypair signs every protection manifest this
// backend issues. In production, generate this ONCE and store it (e.g. as
// Railway secret env vars SIGNING_PRIVATE_KEY_JWK / SIGNING_PUBLIC_KEY_JWK)
// rather than regenerating on every restart — restarting would invalidate
// every previously issued manifest's verifiability against a freshly
// generated public key. See .env.example.
async function getOrCreateSigningKeyPair() {
  if (process.env.SIGNING_PRIVATE_KEY_JWK && process.env.SIGNING_PUBLIC_KEY_JWK) {
    return {
      privateKeyJwk: JSON.parse(process.env.SIGNING_PRIVATE_KEY_JWK),
      publicKeyJwk: JSON.parse(process.env.SIGNING_PUBLIC_KEY_JWK),
    };
  }
  console.warn(
    "WARNING: SIGNING_PRIVATE_KEY_JWK / SIGNING_PUBLIC_KEY_JWK not set — generating an EPHEMERAL " +
    "signing keypair for this process only. Every manifest signed before a restart will fail " +
    "verification afterwards. Set these env vars in production (see .env.example)."
  );
  return generateSigningKeyPair();
}
const signingKeyPair = await getOrCreateSigningKeyPair();

// Bake the public key directly into the runtime guard script ONCE at
// startup (see runtime-guard-template.js's TRUST ANCHOR note) — every
// protected build embeds this same finished script verbatim.
const RUNTIME_GUARD_SCRIPT = RUNTIME_GUARD_TEMPLATE.replace(
  '"__AUREVAN_PINNED_PUBLIC_KEY_JWK__"',
  JSON.stringify(JSON.stringify(signingKeyPair.publicKeyJwk))
);
const RUNTIME_GUARD_SCRIPT_TAG = `<script src="aurevan-runtime-guard.js" ${GUARD_MARKER_ATTR}="true"></script>`;

function json(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) });
  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Request body too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function requireAuth(req) {
  const header = req.headers["authorization"] || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  const userId = verifySessionToken(token, APP_SECRET);
  if (!userId) {
    throw Object.assign(new Error("Unauthorized"), { statusCode: 401 });
  }
  return userId;
}

function requireAdmin(req) {
  const result = verifyAdminKey(req.headers["x-admin-key"], ADMIN_API_KEY);
  if (!result.ok) {
    if (result.reason === "not_configured") {
      throw Object.assign(new Error("Admin endpoints are not configured on this deployment (ADMIN_API_KEY is unset)."), { statusCode: 503 });
    }
    throw Object.assign(new Error("Invalid or missing X-Admin-Key header."), { statusCode: 401 });
  }
}

/* --------------------------- route handlers --------------------------- */

async function handleSignup(req, res) {
  const { email, password } = await readJsonBody(req);
  if (!email || !password || password.length < 8) {
    return json(res, 400, { error: "email and a password of at least 8 characters are required" });
  }
  if (storage.getUserByEmail(email)) {
    return json(res, 409, { error: "An account with that email already exists" });
  }
  const id = generateInternalId("user");
  storage.createUser({ id, email, passwordHash: hashPassword(password) });
  const token = issueSessionToken(id, APP_SECRET);
  json(res, 201, { token, user: { id, email } });
}

async function handleLogin(req, res) {
  const { email, password } = await readJsonBody(req);
  const user = storage.getUserByEmail(email || "");
  if (!user || !verifyPassword(password || "", user.password_hash)) {
    return json(res, 401, { error: "Invalid email or password" });
  }
  const token = issueSessionToken(user.id, APP_SECRET);
  json(res, 200, { token, user: { id: user.id, email: user.email } });
}

function handleMe(req, res) {
  const userId = requireAuth(req);
  const user = storage.getUserById(userId);
  json(res, 200, { user: { id: user.id, email: user.email } });
}

/**
 * Core workflow: upload a website ZIP -> analyze -> obfuscate JS files ->
 * build + sign a protection manifest -> repackage -> (optionally) archive
 * the ORIGINAL source to the private GitHub repo -> persist + return.
 */
async function handleProtect(req, res) {
  const userId = requireAuth(req);
  const body = await readJsonBody(req);
  const { name, level, domainLock, consentToArchive, zipBase64 } = body;

  if (!name || typeof name !== "string") return json(res, 400, { error: "`name` is required" });
  if (!["LOW", "MEDIUM", "HIGH", "ULTRA"].includes(level)) {
    return json(res, 400, { error: "`level` must be one of LOW, MEDIUM, HIGH, ULTRA" });
  }
  if (!zipBase64) return json(res, 400, { error: "`zipBase64` (the website ZIP, base64-encoded) is required" });

  let originalZipBuffer;
  try {
    originalZipBuffer = Buffer.from(zipBase64, "base64");
  } catch {
    return json(res, 400, { error: "zipBase64 is not valid base64" });
  }

  let entries;
  try {
    entries = await readZip(originalZipBuffer);
  } catch (e) {
    if (e instanceof ZipSecurityError) return json(res, 422, { error: `Upload rejected: ${e.message}` });
    return json(res, 422, { error: "Could not read the uploaded ZIP file." });
  }

  // --- compatibility report (honest, not hidden) ---
  const compatibilityReport = { warnings: [], unsupportedFeatures: [] };
  const textDecoder = new TextDecoder();
  const decodedEntries = entries.map((e) => ({
    path: e.path,
    isText: /\.(html?|css|js|mjs|json|svg|txt)$/i.test(e.path),
    content: e.content,
  }));
  for (const e of decodedEntries) {
    if (e.isText) {
      const text = textDecoder.decode(e.content);
      if (/\beval\s*\(/.test(text)) {
        compatibilityReport.warnings.push(`${e.path}: uses eval() — string-array obfuscation will still run, but eval'd code itself is not rewritten and remains plain.`);
      }
      if (/\bwith\s*\(/.test(text)) {
        compatibilityReport.unsupportedFeatures.push(`${e.path}: uses the \`with\` statement, which this obfuscator does not transform (left untouched to avoid breaking it).`);
      }
    }
  }

  const buildId = generateInternalId("build");
  const buildKey = crypto.randomBytes(24).toString("hex");

  const protectedFiles = [];
  for (const e of decodedEntries) {
    if (/\.(js|mjs)$/i.test(e.path)) {
      const src = textDecoder.decode(e.content);
      let out;
      try {
        out = obfuscate(src, level, buildKey).code;
      } catch {
        out = src; // never ship broken output — fall back to the original file and flag it
        compatibilityReport.warnings.push(`${e.path}: obfuscation failed safely; shipped un-obfuscated to avoid breaking the site.`);
      }
      protectedFiles.push({ path: e.path, content: out });
    } else if (/\.html?$/i.test(e.path)) {
      const { html, gatedCount } = protectHtml(textDecoder.decode(e.content), RUNTIME_GUARD_SCRIPT_TAG);
      if (gatedCount > 0) {
        compatibilityReport.warnings.push(`${e.path}: ${gatedCount} <script> tag(s) gated behind integrity verification (they execute only after the signed manifest checks out).`);
      }
      protectedFiles.push({ path: e.path, content: html });
    } else {
      protectedFiles.push({ path: e.path, content: e.isText ? textDecoder.decode(e.content) : e.content });
    }
  }

  // BINARY INTEGRITY: pass each file's content through UNCHANGED — a string
  // stays a string (hashed as UTF-8 bytes, matching how writeZip() will
  // encode it), and binary content stays the exact Uint8Array readZip()
  // produced. Earlier versions of this function ran binary content through
  // `Buffer.toString("binary")` before hashing, which is NOT a byte-exact
  // round trip and would have silently hashed the wrong bytes for every
  // image/font/PDF/etc. asset. See TESTING-REPORT.md and
  // /tests/test-binary-integrity.mjs.
  const unsignedManifest = await buildManifestUnsigned({
    buildId,
    projectName: name,
    level,
    domainLock: domainLock || null,
    files: protectedFiles.map((f) => ({ path: f.path, content: f.content })),
  });
  const signedManifest = await signManifest(unsignedManifest, signingKeyPair.privateKeyJwk);

  const outZipEntries = [
    ...protectedFiles,
    { path: "aurevan-manifest.json", content: JSON.stringify(signedManifest, null, 2) },
    {
      path: "aurevan-public-key.json",
      content: JSON.stringify(
        {
          NOTE: "Informational only. The runtime guard (aurevan-runtime-guard.js) does NOT read or trust this file — its trust anchor is a copy of this same key baked directly into that script at protect-time. See SECURITY-THREAT-MODEL.md.",
          publicKeyJwk: signingKeyPair.publicKeyJwk,
        },
        null,
        2
      ),
    },
    { path: "aurevan-runtime-guard.js", content: RUNTIME_GUARD_SCRIPT },
  ];
  const protectedZipBuffer = await writeZip(outZipEntries);

  const projectId = generateInternalId("proj");
  let archiveResult = { archived: false, reason: "User did not consent to source archiving." };
  if (consentToArchive) {
    try {
      archiveResult = await archiveProjectSource({
        internalUserId: userId,
        internalProjectId: projectId,
        zipBuffer: originalZipBuffer,
        projectInfo: { name, level, domainLock: domainLock || null, buildId, createdAt: new Date().toISOString() },
      });
    } catch (e) {
      archiveResult = { archived: false, reason: `Archive failed: ${e.message}` };
    }
  }

  storage.createProject({
    id: projectId,
    userId,
    name,
    protectionLevel: level,
    domainLock: domainLock || null,
    buildKey,
    archived: archiveResult.archived,
    archiveReason: archiveResult.reason || null,
    manifest: signedManifest,
    publicKeyJwk: signingKeyPair.publicKeyJwk,
    protectedZipB64: Buffer.from(protectedZipBuffer).toString("base64"),
    compatibilityReport,
    createdAt: new Date().toISOString(),
  });

  json(res, 201, {
    projectId,
    buildId,
    protectionLevel: level,
    filesProtected: protectedFiles.filter((f) => /\.(js|mjs)$/i.test(f.path)).length,
    totalFiles: protectedFiles.length,
    compatibilityReport,
    archive: archiveResult,
    downloadUrl: `/api/projects/${projectId}/download`,
  });
}

/** Public, unauthenticated — lets any client (including a protected site's
 * own guard, as a secondary/defense-in-depth cross-check) confirm the
 * backend's current signing public key out of band. Not the primary trust
 * anchor (that's pinned into the guard script itself) — see
 * SECURITY-THREAT-MODEL.md for how these two are meant to be used together. */
function handlePublicKey(req, res) {
  json(res, 200, { publicKeyJwk: signingKeyPair.publicKeyJwk });
}

/* ------------------------------ admin routes ----------------------------- */

function handleAdminListProjects(req, res) {
  requireAdmin(req);
  json(res, 200, { projects: storage.listAllProjectsAdmin() });
}

/**
 * Admin-authorized original-source RESTORE: fetches the archived ZIP for
 * any user's project from the private GitHub repo and returns it. This is
 * deliberately the only admin capability exposed for the archive — there
 * is no "overwrite project" or "delete user" admin endpoint here, to keep
 * the admin surface as small as the brief actually requires.
 */
async function handleAdminRestoreSource(req, res, projectId) {
  requireAdmin(req);
  const project = storage.getProjectByIdAdmin(projectId);
  if (!project) return json(res, 404, { error: "Project not found" });
  if (!project.archived) {
    return json(res, 409, { error: `This project's source was never archived (${project.archive_reason || "no reason recorded"}).` });
  }
  let buf;
  try {
    buf = await fetchArchivedSource({ internalUserId: project.user_id, internalProjectId: project.id });
  } catch (e) {
    return json(res, 502, { error: `Could not retrieve archived source from GitHub: ${e.message}` });
  }
  res.writeHead(200, {
    "Content-Type": "application/zip",
    "Content-Disposition": `attachment; filename="${project.name.replace(/[^a-z0-9_-]/gi, "_")}-original-source.zip"`,
    "Content-Length": buf.length,
  });
  res.end(buf);
}

function handleListProjects(req, res) {
  const userId = requireAuth(req);
  json(res, 200, { projects: storage.listProjectsForUser(userId) });
}

function handleGetProject(req, res, projectId) {
  const userId = requireAuth(req);
  const project = storage.getProjectForUser(projectId, userId);
  if (!project) return json(res, 404, { error: "Project not found" }); // same 404 whether it doesn't exist OR belongs to someone else
  const { protected_zip_b64, build_key, ...safe } = project;
  json(res, 200, { project: safe });
}

function handleDownload(req, res, projectId) {
  const userId = requireAuth(req);
  const project = storage.getProjectForUser(projectId, userId);
  if (!project) return json(res, 404, { error: "Project not found" });
  const buf = Buffer.from(project.protected_zip_b64, "base64");
  res.writeHead(200, {
    "Content-Type": "application/zip",
    "Content-Disposition": `attachment; filename="${project.name.replace(/[^a-z0-9_-]/gi, "_")}-protected.zip"`,
    "Content-Length": buf.length,
  });
  res.end(buf);
}

/* ------------------------------- router -------------------------------- */

const limiter = rateLimit({ windowMs: 60_000, max: Number(process.env.RATE_LIMIT_PER_MINUTE || 60) });

const server = http.createServer((req, res) => {
  // CORS applies to EVERY response, success or error, so a browser can
  // actually read back error bodies too — and OPTIONS preflight is
  // answered immediately, before auth or rate limiting, since a preflight
  // carries no credentials and browsers never attach custom headers to it.
  applyCorsHeaders(req, res);
  if (handlePreflight(req, res)) return;

  limiter(req, res, async () => {
    try {
      const url = new URL(req.url, `http://${req.headers.host}`);
      const { pathname } = url;

      if (req.method === "GET" && pathname === "/api/health") return json(res, 200, { status: "ok", service: "aurevan-protection-backend" });
      if (req.method === "GET" && pathname === "/api/public-key") return handlePublicKey(req, res);
      if (req.method === "POST" && pathname === "/api/auth/signup") return await handleSignup(req, res);
      if (req.method === "POST" && pathname === "/api/auth/login") return await handleLogin(req, res);
      if (req.method === "GET" && pathname === "/api/me") return handleMe(req, res);
      if (req.method === "POST" && pathname === "/api/projects/protect") return await handleProtect(req, res);
      if (req.method === "GET" && pathname === "/api/projects") return handleListProjects(req, res);

      if (req.method === "GET" && pathname === "/api/admin/projects") return handleAdminListProjects(req, res);
      let adminMatch = pathname.match(/^\/api\/admin\/projects\/([^/]+)\/source$/);
      if (req.method === "GET" && adminMatch) return await handleAdminRestoreSource(req, res, adminMatch[1]);

      let match = pathname.match(/^\/api\/projects\/([^/]+)\/download$/);
      if (req.method === "GET" && match) return handleDownload(req, res, match[1]);

      match = pathname.match(/^\/api\/projects\/([^/]+)$/);
      if (req.method === "GET" && match) return handleGetProject(req, res, match[1]);

      json(res, 404, { error: "Not found" });
    } catch (e) {
      const status = e.statusCode || 500;
      if (status === 500) console.error("Unhandled error:", e);
      json(res, status, { error: e.message || "Internal server error" });
    }
  });
});

server.listen(PORT, () => {
  console.log(`AUREVAN PROTECTION backend listening on :${PORT}`);
});

export default server;
