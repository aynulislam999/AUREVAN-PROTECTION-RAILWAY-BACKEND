/**
 * Simple in-memory sliding-window rate limiter.
 * NOTE: in-memory means limits are per-process. Railway can scale this
 * service to multiple instances; if you do, move this to Redis (a few
 * lines using INCR + EXPIRE) — documented in DEPLOYMENT-GUIDE.md.
 */
const buckets = new Map();

export function rateLimit({ windowMs = 60_000, max = 60 } = {}) {
  return (req, res, next) => {
    const key = req.socket.remoteAddress || "unknown";
    const now = Date.now();
    let bucket = buckets.get(key);
    if (!bucket) { bucket = []; buckets.set(key, bucket); }
    while (bucket.length && bucket[0] <= now - windowMs) bucket.shift();
    if (bucket.length >= max) {
      res.writeHead(429, { "Content-Type": "application/json", "Retry-After": Math.ceil(windowMs / 1000) });
      res.end(JSON.stringify({ error: "Too many requests. Please slow down." }));
      return;
    }
    bucket.push(now);
    next();
  };
}

// periodic cleanup so the map doesn't grow unbounded on a long-lived process
setInterval(() => {
  const now = Date.now();
  for (const [key, bucket] of buckets) {
    if (!bucket.length || bucket[bucket.length - 1] <= now - 10 * 60_000) buckets.delete(key);
  }
}, 5 * 60_000).unref();
