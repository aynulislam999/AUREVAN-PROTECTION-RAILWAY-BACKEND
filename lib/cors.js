/**
 * AUREVAN PROTECTION — CORS
 * ------------------------------------------------------------------
 * Configurable via ALLOWED_ORIGINS (comma-separated exact origins, e.g.
 * "https://app.example.com,https://staging.example.com"). No origin is
 * trusted by default — an empty/unset ALLOWED_ORIGINS means cross-origin
 * browser requests are correctly blocked by the browser (the API still
 * works fine for same-origin requests and non-browser clients; this
 * module only controls what a BROWSER is allowed to read back).
 *
 * `ALLOWED_ORIGINS=*` is supported as an explicit opt-in for fully public
 * APIs, but is NOT the default and is logged loudly on startup because it
 * means any website can call this API from a visitor's browser using
 * whatever session token that visitor's browser happens to hold.
 */
const rawList = (process.env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
export const CORS_WILDCARD = rawList.includes("*");
const allowList = new Set(rawList.filter((o) => o !== "*"));

if (CORS_WILDCARD) {
  console.warn(
    "WARNING: ALLOWED_ORIGINS=* — this API will respond to cross-origin requests from ANY website. " +
    "Prefer an explicit comma-separated origin list in production."
  );
} else if (allowList.size === 0) {
  console.warn(
    "WARNING: ALLOWED_ORIGINS is not set — no cross-origin browser requests will be allowed. " +
    "Set it to your frontend's exact origin(s) once deployed (see RAILWAY-ENVIRONMENT-VARIABLES.md)."
  );
}

/** Returns the origin to reflect back, or null if this origin is not allowed. */
export function resolveAllowedOrigin(origin) {
  if (!origin) return null;
  if (CORS_WILDCARD) return origin; // reflect (never literal "*") — safe even though we send no cookies/credentials
  return allowList.has(origin) ? origin : null;
}

const ALLOWED_METHODS = "GET, POST, OPTIONS";
const ALLOWED_HEADERS = "Content-Type, Authorization, X-Admin-Key";

/** Sets the right CORS response headers for the given request, on every response (not just preflight). */
export function applyCorsHeaders(req, res) {
  const origin = req.headers.origin;
  const allowed = resolveAllowedOrigin(origin);
  if (allowed) {
    res.setHeader("Access-Control-Allow-Origin", allowed);
  }
  // Always vary on Origin: even when we don't allow it, caches/CDNs must not
  // serve one origin's disallowed response to a different (allowed) origin.
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", ALLOWED_METHODS);
  res.setHeader("Access-Control-Allow-Headers", ALLOWED_HEADERS);
  res.setHeader("Access-Control-Max-Age", "600");
}

/**
 * Handles an OPTIONS preflight request fully (headers + 204 response).
 * Returns true if it handled the request (caller should stop), false if
 * this wasn't a preflight request.
 */
export function handlePreflight(req, res) {
  if (req.method !== "OPTIONS") return false;
  applyCorsHeaders(req, res);
  res.writeHead(204);
  res.end();
  return true;
}

export const _internal = { allowList, CORS_WILDCARD };
