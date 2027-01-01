/**
 * AUREVAN PROTECTION — Runtime Guard (embedded in every protected build)
 * ------------------------------------------------------------------
 * TRUST ANCHOR: the ECDSA public key used to verify the manifest's
 * signature is PINNED DIRECTLY INTO THIS FILE at protect-time (see the
 * literal JWK on the line below, substituted by the backend) — it is
 * NOT read from a sibling "aurevan-public-key.json" file on the same
 * static host. That file is still shipped for transparency/debugging,
 * but it is explicitly NOT trusted by this script: if it were, whoever
 * can overwrite files on the static host (which is exactly the threat
 * this guard defends against) could swap in their own keypair, re-sign
 * a forged manifest with it, and have this guard "verify" their forgery.
 * By baking the key into the one file most deployments treat as the
 * tamper-evident anchor itself, swapping a single sibling JSON file is
 * no longer enough to defeat verification. See SECURITY-THREAT-MODEL.md
 * for the full threat model, including what this does NOT protect
 * against (someone who can rewrite THIS file too).
 *
 * BINARY INTEGRITY: every protected file is fetched as raw bytes
 * (arrayBuffer) and hashed directly — never decoded to text first. A
 * PNG/WOFF2/ICO/etc. decoded through TextDecoder/TextEncoder would not
 * round-trip byte-for-byte (invalid UTF-8 sequences get replaced), which
 * would either break real assets or silently weaken the integrity check.
 * Hashing the exact bytes that were fetched avoids both.
 *
 * EXECUTION GATING: other <script> tags on this page were neutralized
 * at protect-time (type="aurevan/blocked" — see script-gate.js) so the
 * browser cannot execute them on its own. reactivateScripts() below is
 * called ONLY after a successful manifest verification, restoring them
 * in document order. This is what actually prevents script execution
 * before verification — CSS visibility alone does not (the browser
 * fetches/executes <script> tags during parsing regardless of any
 * script's own async work).
 */
(function () {
  "use strict";

  // Substituted verbatim by the backend at protect-time — see
  // server.js's `embedPinnedPublicKey`. Left as a placeholder here so
  // this template file itself stays valid, inert JSON-parseable JS.
  var PINNED_PUBLIC_KEY_JWK = "__AUREVAN_PINNED_PUBLIC_KEY_JWK__";

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function toHex(buf) {
    return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  function canonicalize(m) {
    return JSON.stringify({
      manifestVersion: m.manifestVersion, buildId: m.buildId, projectName: m.projectName,
      protectionLevel: m.protectionLevel, domainLock: m.domainLock, createdAt: m.createdAt,
      files: [...m.files].sort((a, b) => (a.path < b.path ? -1 : 1)),
    });
  }
  async function verifySignature(message, signatureB64, publicKeyJwk) {
    const key = await crypto.subtle.importKey("jwk", publicKeyJwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, b64ToBytes(signatureB64), new TextEncoder().encode(message));
  }

  // --- script execution gate: kept as a single, clearly-named function so
  // /tests/test-script-gate.mjs can extract and run this EXACT shipped code
  // (not a reimplementation) against a mock DOM. Keep in sync with the
  // canonical copy in script-gate.js if you change this. ---
  function aurevanReactivateScripts(doc) {
    const blocked = Array.from(doc.querySelectorAll('script[type="aurevan/blocked"]'));
    let reactivated = 0;
    for (const oldEl of blocked) {
      const s = doc.createElement("script");
      const origType = oldEl.getAttribute("data-aurevan-type");
      if (origType) s.setAttribute("type", origType);
      const src = oldEl.getAttribute("data-aurevan-src");
      if (src) s.setAttribute("src", src);
      else s.textContent = oldEl.textContent;
      oldEl.replaceWith(s);
      reactivated++;
    }
    return reactivated;
  }

  function blockScreen(reason) {
    return (
      '<div style="position:fixed;inset:0;background:#fff;color:#0f172a;display:grid;place-items:center;' +
      'text-align:center;padding:24px;font-family:system-ui,sans-serif;z-index:999999;">' +
      '<div style="max-width:440px;">' +
      '<h1 style="color:#dc2626;font-size:22px;margin:0 0 10px;">PROTECTION REMOVED</h1>' +
      "<p style=\"margin:0 0 6px;\">Protection verification failed.</p>" +
      '<p style="color:#475569;font-size:14px;">This website\'s protection identity has been removed or modified. ' +
      "Execution has been blocked to protect the original content.</p>" +
      '<p style="font-family:ui-monospace,monospace;font-size:12px;color:#64748b;margin-top:18px;">' +
      "Status: INTEGRITY VERIFICATION FAILED</p>" +
      '<p style="font-size:13px;color:#64748b;">Please contact the website owner.</p>' +
      "</div></div>"
    );
  }

  // Hide the page the instant this script runs (it must be the first thing
  // in <head>, and unblocked — it is the one script exempt from gating) so
  // protected content never flashes on screen before the manifest check
  // completes. Reveal it only on a successful verification.
  var _styleTag = document.createElement("style");
  _styleTag.id = "aurevan-guard-style";
  _styleTag.textContent = "html{visibility:hidden !important;}";
  document.documentElement.appendChild(_styleTag);

  function reveal() {
    var tag = document.getElementById("aurevan-guard-style");
    if (tag) tag.remove();
  }

  async function run() {
    try {
      const manifestRes = await fetch("aurevan-manifest.json", { cache: "no-store" });
      if (!manifestRes.ok) throw new Error("manifest missing");
      const manifest = await manifestRes.json();

      const publicKeyJwk = JSON.parse(PINNED_PUBLIC_KEY_JWK); // pinned in THIS file, not fetched from a sibling file

      const { signature, ...unsigned } = manifest;
      const sigOk = await verifySignature(canonicalize(unsigned), signature, publicKeyJwk);
      if (!sigOk) throw new Error("signature invalid");

      if (unsigned.domainLock) {
        const host = window.location.hostname;
        if (host !== unsigned.domainLock && !host.endsWith("." + unsigned.domainLock)) {
          throw new Error("domain lock violation");
        }
      }

      // Byte-exact integrity check for every protected file, including
      // binary assets (images, fonts, PDFs, ...) — arrayBuffer, never text().
      for (const entry of unsigned.files) {
        const r = await fetch(entry.path, { cache: "no-store" });
        if (!r.ok) throw new Error("missing protected file: " + entry.path);
        const buf = await r.arrayBuffer();
        const hash = toHex(await crypto.subtle.digest("SHA-256", buf));
        if (hash !== entry.sha256) throw new Error("modified protected file: " + entry.path);
      }

      reveal(); // all checks passed
      aurevanReactivateScripts(document); // only now do other scripts on this page get to run
    } catch (e) {
      document.documentElement.innerHTML = blockScreen(e.message);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", run);
  } else {
    run();
  }
})();
