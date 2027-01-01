/**
 * AUREVAN PROTECTION — Protection Manifest
 * ------------------------------------------------------------------
 * A protected build is never "protected" by a single visible string.
 * It's protected by THIS manifest: a signed, hashed record of exactly
 * what the build should contain. The runtime loader re-derives the
 * same hashes at load time and refuses to execute if anything differs
 * or if the signature doesn't check out against the backend's public key.
 */
import { sha256Hex, signString, verifyString } from "./crypto-engine.js";

export const MANIFEST_VERSION = 1;

/**
 * Build the manifest object for a set of protected files.
 * `files` is an array of { path, content } where content is a string.
 * Does NOT sign it — signing requires the private key and must happen
 * on the backend (see backend/lib/manifest.js), never in the browser.
 */
export async function buildManifestUnsigned({ buildId, projectName, level, domainLock, files }) {
  const fileEntries = [];
  for (const f of files) {
    fileEntries.push({ path: f.path, sha256: await sha256Hex(f.content), bytes: f.content.length });
  }
  fileEntries.sort((a, b) => (a.path < b.path ? -1 : 1));
  return {
    manifestVersion: MANIFEST_VERSION,
    buildId,
    projectName,
    protectionLevel: level,
    domainLock: domainLock || null,
    createdAt: new Date().toISOString(),
    files: fileEntries,
  };
}

/** Canonical JSON (stable key order) so signing is deterministic. */
export function canonicalize(manifest) {
  const sortedFiles = [...manifest.files].sort((a, b) => (a.path < b.path ? -1 : 1));
  const ordered = {
    manifestVersion: manifest.manifestVersion,
    buildId: manifest.buildId,
    projectName: manifest.projectName,
    protectionLevel: manifest.protectionLevel,
    domainLock: manifest.domainLock,
    createdAt: manifest.createdAt,
    files: sortedFiles,
  };
  return JSON.stringify(ordered);
}

export async function signManifest(manifest, privateKeyJwk) {
  const canonical = canonicalize(manifest);
  const signature = await signString(canonical, privateKeyJwk);
  return { ...manifest, signature };
}

/**
 * Verify a signed manifest AGAINST a set of actual files (re-hashing them)
 * and against the backend's public key. Returns { valid, reason }.
 * This is the function the runtime tamper-check loader calls.
 */
export async function verifyManifest(signedManifest, publicKeyJwk, actualFiles) {
  if (!signedManifest || !signedManifest.signature) {
    return { valid: false, reason: "Protection manifest is missing." };
  }
  const { signature, ...unsigned } = signedManifest;
  const canonical = canonicalize(unsigned);
  const sigOk = await verifyString(canonical, signature, publicKeyJwk);
  if (!sigOk) {
    return { valid: false, reason: "Protection manifest signature is invalid." };
  }
  if (actualFiles) {
    const actualByPath = new Map(actualFiles.map((f) => [f.path, f.content]));
    for (const entry of unsigned.files) {
      const content = actualByPath.get(entry.path);
      if (content === undefined) {
        return { valid: false, reason: `Protected file missing: ${entry.path}` };
      }
      const hash = await sha256Hex(content);
      if (hash !== entry.sha256) {
        return { valid: false, reason: `Protected file modified: ${entry.path}` };
      }
    }
  }
  if (unsigned.domainLock) {
    const host = typeof window !== "undefined" ? window.location.hostname : null;
    if (host && host !== unsigned.domainLock && !host.endsWith("." + unsigned.domainLock)) {
      return { valid: false, reason: `Domain lock violation: expected ${unsigned.domainLock}, running on ${host}` };
    }
  }
  return { valid: true, reason: "ok" };
}

/**
 * NOTE: the actual runtime loader embedded in protected builds lives in
 * runtime-guard-template.js, not here. That version (a) pins the backend's
 * public key directly into the script instead of trusting a sibling
 * "aurevan-public-key.json" file, and (b) hashes every file's raw bytes
 * (arrayBuffer) rather than decoding to text first, so binary assets
 * (images, fonts, PDFs) verify correctly. An earlier version of this
 * function duplicated that logic with both of those bugs; it has been
 * removed rather than left here to drift out of sync and mislead anyone
 * reading this file as "the" loader.
 */
