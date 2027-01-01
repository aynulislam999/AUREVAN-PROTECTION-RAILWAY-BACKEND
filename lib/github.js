/**
 * AUREVAN PROTECTION — Private GitHub Source Archive
 * ------------------------------------------------------------------
 * HONESTY NOTE: this module makes real calls to the GitHub REST API
 * using Node's built-in `https` module (no octokit dependency, so
 * zero install step on Railway). It has NOT been exercised against
 * the live GitHub API in this sandbox — this environment has no
 * outbound network access at all, so there was no way to test it
 * here. The logic follows GitHub's documented Contents API exactly
 * (https://docs.github.com/en/rest/repos/contents) and is written
 * defensively, but you should do one real end-to-end archive-and-
 * retrieve test against your actual private repo before relying on
 * it in production.
 *
 * Required env vars (see .env.example):
 *   GITHUB_TOKEN        — fine-grained PAT with Contents: read/write
 *                          on the ONE private repo used for archiving
 *   GITHUB_OWNER         — repo owner (user or org)
 *   GITHUB_REPO          — repo name
 */
import https from "node:https";

function request(options, body) {
  return new Promise((resolve, reject) => {
    const req = https.request(options, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        let parsed;
        try { parsed = data ? JSON.parse(data) : {}; } catch { parsed = { raw: data }; }
        resolve({ status: res.statusCode, body: parsed });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

function githubConfigured() {
  return Boolean(process.env.GITHUB_TOKEN && process.env.GITHUB_OWNER && process.env.GITHUB_REPO);
}

function authHeaders() {
  return {
    "User-Agent": "AUREVAN-PROTECTION-Backend",
    Authorization: `Bearer ${process.env.GITHUB_TOKEN}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

/**
 * Archive one user's project source ZIP (already a Buffer) to:
 *   users/<internalUserId>/projects/<internalProjectId>/original-source.zip
 *   users/<internalUserId>/projects/<internalProjectId>/project-info.json
 *
 * Internal IDs must be server-generated (never user-supplied) — this is
 * what actually prevents cross-user path/traversal access, not any
 * client-side check. GitHub only confirms the archive via its own
 * response (a non-2xx response is treated as a hard failure, never
 * silently swallowed) — this matters because the caller MUST NOT mark
 * a project as "archived" until GitHub itself has said so.
 */
export async function archiveProjectSource({ internalUserId, internalProjectId, zipBuffer, projectInfo }) {
  if (!githubConfigured()) {
    return { archived: false, reason: "GitHub archive not configured (GITHUB_TOKEN/OWNER/REPO env vars missing)." };
  }
  if (!/^[a-zA-Z0-9_-]+$/.test(internalUserId) || !/^[a-zA-Z0-9_-]+$/.test(internalProjectId)) {
    // Defense in depth: even though these IDs are meant to be server-generated,
    // never let a malformed ID reach a GitHub file path.
    throw new Error("Invalid internal user/project ID — refusing to build a GitHub path from it.");
  }

  const base = `users/${internalUserId}/projects/${internalProjectId}`;
  const owner = process.env.GITHUB_OWNER;
  const repo = process.env.GITHUB_REPO;

  const zipResult = await putFile({
    owner, repo,
    path: `${base}/original-source.zip`,
    contentBase64: Buffer.from(zipBuffer).toString("base64"),
    message: `Archive source for ${internalUserId}/${internalProjectId}`,
  });
  if (zipResult.status < 200 || zipResult.status >= 300) {
    return { archived: false, reason: `GitHub rejected the source upload (HTTP ${zipResult.status}): ${JSON.stringify(zipResult.body).slice(0, 300)}` };
  }

  const infoResult = await putFile({
    owner, repo,
    path: `${base}/project-info.json`,
    contentBase64: Buffer.from(JSON.stringify(projectInfo, null, 2)).toString("base64"),
    message: `Update project-info for ${internalUserId}/${internalProjectId}`,
  });
  if (infoResult.status < 200 || infoResult.status >= 300) {
    return { archived: false, reason: `GitHub accepted the source but rejected project-info.json (HTTP ${infoResult.status}).` };
  }

  // Only now — after BOTH calls returned 2xx — do we report success.
  return { archived: true, path: base, commitSha: zipResult.body?.commit?.sha || null };
}

async function putFile({ owner, repo, path, contentBase64, message }) {
  // GitHub's Contents API requires the current file's `sha` to UPDATE an
  // existing file; omit it to create. We always try a GET first.
  const existing = await request({
    hostname: "api.github.com",
    path: `/repos/${owner}/${repo}/contents/${encodeURIComponent(path)}`,
    method: "GET",
    headers: authHeaders(),
  });
  const sha = existing.status === 200 ? existing.body.sha : undefined;

  const payload = JSON.stringify({ message, content: contentBase64, sha, branch: process.env.GITHUB_BRANCH || "main" });
  return request(
    {
      hostname: "api.github.com",
      path: `/repos/${owner}/${repo}/contents/${encodeURIComponent(path)}`,
      method: "PUT",
      headers: { ...authHeaders(), "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) },
    },
    payload
  );
}

/** Retrieve an archived project's source ZIP. Used by the admin-only recovery endpoint. */
export async function fetchArchivedSource({ internalUserId, internalProjectId }) {
  if (!githubConfigured()) throw new Error("GitHub archive not configured.");
  const owner = process.env.GITHUB_OWNER;
  const repo = process.env.GITHUB_REPO;
  const path = `users/${internalUserId}/projects/${internalProjectId}/original-source.zip`;
  const res = await request({
    hostname: "api.github.com",
    path: `/repos/${owner}/${repo}/contents/${encodeURIComponent(path)}`,
    method: "GET",
    headers: authHeaders(),
  });
  if (res.status !== 200) throw new Error(`GitHub returned HTTP ${res.status} fetching archived source.`);
  return Buffer.from(res.body.content, "base64");
}

export const _internal = { githubConfigured };
