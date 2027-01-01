/**
 * AUREVAN PROTECTION — Script Gate
 * ------------------------------------------------------------------
 * Hiding a page with CSS (visibility:hidden) does NOT stop the browser
 * from fetching and EXECUTING <script> tags in parse order — that
 * happens regardless of any inline script's own async work. To actually
 * "prevent scripts from executing before required integrity
 * verification" (not just hide the page visually), every real <script>
 * tag in a protected HTML file is neutralized at protect-time:
 *
 *   <script src="app.js"></script>
 *     -> <script type="aurevan/blocked" data-aurevan-src="app.js"></script>
 *
 *   <script>doThing();</script>
 *     -> <script type="aurevan/blocked">doThing();</script>
 *
 * `type="aurevan/blocked"` is not a type the browser recognizes as
 * executable, so these become inert data blocks — the browser parses
 * them but never fetches `src=` or runs the body. The runtime guard
 * (runtime-guard-template.js) calls reactivateScripts() ONLY after the
 * signed manifest verifies, which swaps each blocked element for a real
 * <script> — restoring normal execution, in document order.
 *
 * KNOWN LIMITATION (disclosed, not hidden): this is a regex-based HTML
 * transform, not a full HTML parser. It assumes script bodies don't
 * contain a literal, unescaped "</script>" — which is also required by
 * the HTML spec itself (authors must write "<\/script>" inside inline
 * script content), so this matches real-world markup but is not a
 * formal parser guarantee.
 */

const SCRIPT_TAG_RE = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const NON_EXECUTABLE_TYPES = new Set(["application/json", "application/ld+json", "importmap", "speculationrules"]);
export const GUARD_MARKER_ATTR = "data-aurevan-guard";

function parseAttrs(attrString) {
  const attrs = {};
  const re = /([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrString)) !== null) {
    attrs[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? "";
  }
  return attrs;
}

function escapeAttr(s) {
  return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;");
}

/**
 * Neutralize every executable <script> tag in `html`, except the guard
 * tag itself (identified by GUARD_MARKER_ATTR, so it's injected with
 * that attribute and always runs immediately/unblocked).
 */
export function gateScripts(html) {
  let gatedCount = 0;
  const out = html.replace(SCRIPT_TAG_RE, (full, attrString, body) => {
    if (attrString.includes(GUARD_MARKER_ATTR)) return full; // never gate our own guard tag
    const attrs = parseAttrs(attrString);
    const type = (attrs.type || "").toLowerCase();
    if (NON_EXECUTABLE_TYPES.has(type)) return full; // structured data blocks — leave untouched, not a security concern

    gatedCount++;
    const origTypeAttr = attrs.type ? ` data-aurevan-type="${escapeAttr(attrs.type)}"` : "";
    if (attrs.src) {
      return `<script type="aurevan/blocked" data-aurevan-src="${escapeAttr(attrs.src)}"${origTypeAttr}></script>`;
    }
    return `<script type="aurevan/blocked"${origTypeAttr}>${body}</script>`;
  });
  return { html: out, gatedCount };
}

/**
 * Browser-side reactivation. Parameterized over a minimal document-like
 * interface (`querySelectorAll`, `createElement`, and elements supporting
 * `getAttribute`/`setAttribute`/`textContent`/`replaceWith`) so this exact
 * function can be unit-tested with a lightweight mock DOM, with no real
 * browser required — see /tests/test-script-gate.mjs, which extracts and
 * runs this SAME function from the literal shipped runtime-guard file.
 */
export function reactivateScripts(doc) {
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
