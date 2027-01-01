import crypto from "node:crypto";

const SCRYPT_KEYLEN = 64;

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  return `${salt.toString("hex")}:${hash.toString("hex")}`;
}

export function verifyPassword(password, stored) {
  const [saltHex, hashHex] = stored.split(":");
  const salt = Buffer.from(saltHex, "hex");
  const expected = Buffer.from(hashHex, "hex");
  const actual = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  // timing-safe comparison — never use `===` on secrets
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

/**
 * Session tokens: `<userId>.<expiryEpochMs>.<hmacSignature>`.
 * Stateless (no DB lookup needed to validate), but the secret lives only
 * server-side (APP_SECRET env var) so tokens can't be forged.
 */
export function issueSessionToken(userId, secret, ttlMs = 1000 * 60 * 60 * 24 * 7) {
  const expiry = Date.now() + ttlMs;
  const payload = `${userId}.${expiry}`;
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
  return `${payload}.${sig}`;
}

export function verifySessionToken(token, secret) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [userId, expiryStr, sig] = parts;
  const payload = `${userId}.${expiryStr}`;
  const expectedSig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
  const sigBuf = Buffer.from(sig, "hex");
  const expectedBuf = Buffer.from(expectedSig, "hex");
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;
  if (Date.now() > Number(expiryStr)) return null;
  return userId;
}

export function generateInternalId(prefix) {
  return `${prefix}_${crypto.randomBytes(9).toString("hex")}`;
}

/**
 * Admin auth is DELIBERATELY separate from user session tokens — an admin
 * key is a single shared secret for whoever operates this deployment, not
 * tied to any user account. Checked via a fixed header (X-Admin-Key)
 * against ADMIN_API_KEY, using a timing-safe comparison. If ADMIN_API_KEY
 * isn't set, admin endpoints are disabled outright (503), never silently
 * open.
 */
export function verifyAdminKey(providedKey, configuredKey) {
  if (!configuredKey) return { ok: false, reason: "not_configured" };
  if (!providedKey || typeof providedKey !== "string") return { ok: false, reason: "missing" };
  const a = Buffer.from(providedKey);
  const b = Buffer.from(configuredKey);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false, reason: "invalid" };
  return { ok: true };
}
