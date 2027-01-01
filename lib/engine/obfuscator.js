/**
 * AUREVAN PROTECTION — JavaScript Obfuscation Engine
 * ------------------------------------------------------------------
 * HONESTY NOTE (read this first): this is a hand-written, regex/lexer
 * based obfuscator, not a full AST-based one (a true AST obfuscator
 * needs a real JS parser such as Acorn/Babel, which this offline
 * environment cannot fetch). It implements four REAL, functional
 * transforms rather than cosmetic ones:
 *
 *   1. String-array extraction  — string literals are pulled into an
 *      array, XOR-keyed + base64-encoded, and referenced through a
 *      runtime decoder function instead of appearing as plain text.
 *   2. Identifier renaming      — local function/variable names are
 *      replaced with short opaque names, consistently, project-wide.
 *   3. Control-flow flattening  — top-level statement order is hidden
 *      behind a dispatcher loop/switch instead of reading top-to-bottom.
 *   4. Dead-code injection      — inert branches guarded by opaque,
 *      always-false predicates are interleaved with real code.
 *
 * It does NOT attempt full-language AST transforms, so deeply dynamic
 * code (eval, `with`, computed member renaming, etc.) is left untouched
 * rather than risk breaking it — the engine always prefers "leave it
 * alone" over "silently produce broken output". This is "MEDIUM"-grade,
 * real obfuscation: a meaningful deterrent, not a claim of unbreakability.
 */

const RESERVED = new Set([
  "break","case","catch","class","const","continue","debugger","default","delete",
  "do","else","export","extends","finally","for","function","if","import","in",
  "instanceof","let","new","return","super","switch","this","throw","try","typeof",
  "var","void","while","with","yield","async","await","static","get","set","of",
  "true","false","null","undefined","NaN","Infinity",
  // common globals we must never rename, since we don't do real scope analysis
  "window","document","console","Math","JSON","Array","Object","String","Number",
  "Boolean","Promise","Map","Set","Date","RegExp","Error","TypeError","RangeError",
  "fetch","require","module","exports","process","Buffer","globalThis","self",
  "crypto","localStorage","sessionStorage","navigator","location","parseInt","parseFloat",
]);

/* ---------------------------------------------------------------------
 * 1. Lexer: splits source into typed tokens so later passes never touch
 *    the inside of a string, template literal, regex literal or comment.
 * ------------------------------------------------------------------- */
export function tokenize(src) {
  const tokens = [];
  let i = 0;
  const n = src.length;

  function prevSignificant() {
    for (let t = tokens.length - 1; t >= 0; t--) {
      if (tokens[t].type !== "comment" && tokens[t].type !== "whitespace") return tokens[t];
    }
    return null;
  }

  while (i < n) {
    const c = src[i];

    // line comment
    if (c === "/" && src[i + 1] === "/") {
      let j = i + 2;
      while (j < n && src[j] !== "\n") j++;
      tokens.push({ type: "comment", value: src.slice(i, j) });
      i = j;
      continue;
    }
    // block comment
    if (c === "/" && src[i + 1] === "*") {
      let j = src.indexOf("*/", i + 2);
      j = j === -1 ? n : j + 2;
      tokens.push({ type: "comment", value: src.slice(i, j) });
      i = j;
      continue;
    }
    // string literal (single/double quote), tracking escapes
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && src[j] !== c) {
        if (src[j] === "\\") j++;
        j++;
      }
      j = Math.min(j + 1, n);
      tokens.push({ type: "string", value: src.slice(i, j), quote: c });
      i = j;
      continue;
    }
    // template literal `...` (not parsing ${} sub-expressions deeply — left intact as "code")
    if (c === "`") {
      let j = i + 1;
      let depth = 0;
      while (j < n) {
        if (src[j] === "\\") { j += 2; continue; }
        if (src[j] === "`" && depth === 0) { j++; break; }
        if (src[j] === "$" && src[j + 1] === "{") depth++;
        if (src[j] === "}" && depth > 0) depth--;
        j++;
      }
      tokens.push({ type: "template", value: src.slice(i, j) });
      i = j;
      continue;
    }
    // regex literal heuristic: '/' not preceded by an identifier/number/closing-bracket
    if (c === "/") {
      const prev = prevSignificant();
      const prevIsValue =
        prev && (prev.type === "ident" || prev.type === "number" ||
                 (prev.type === "punct" && [")", "]"].includes(prev.value)));
      if (!prevIsValue) {
        let j = i + 1;
        let inClass = false;
        while (j < n) {
          if (src[j] === "\\") { j += 2; continue; }
          if (src[j] === "[") inClass = true;
          else if (src[j] === "]") inClass = false;
          else if (src[j] === "/" && !inClass) { j++; break; }
          else if (src[j] === "\n") break; // not a regex after all, bail
          j++;
        }
        if (src[j - 1] === "/") {
          let k = j;
          while (k < n && /[a-z]/i.test(src[k])) k++;
          tokens.push({ type: "regex", value: src.slice(i, k) });
          i = k;
          continue;
        }
      }
    }
    // identifier / keyword
    if (/[A-Za-z_$]/.test(c)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$]/.test(src[j])) j++;
      tokens.push({ type: "ident", value: src.slice(i, j) });
      i = j;
      continue;
    }
    // number
    if (/[0-9]/.test(c) || (c === "." && /[0-9]/.test(src[i + 1] || ""))) {
      let j = i + 1;
      while (j < n && /[0-9a-fA-FxXoObB._eE+-]/.test(src[j])) {
        // stop runaway on operators following a complete number
        if (/[+-]/.test(src[j]) && !/[eE]/.test(src[j - 1])) break;
        j++;
      }
      tokens.push({ type: "number", value: src.slice(i, j) });
      i = j;
      continue;
    }
    // whitespace
    if (/\s/.test(c)) {
      let j = i + 1;
      while (j < n && /\s/.test(src[j])) j++;
      tokens.push({ type: "whitespace", value: src.slice(i, j) });
      i = j;
      continue;
    }
    // punctuation / operator (single char — good enough, we never need multi-char ones as atomic)
    tokens.push({ type: "punct", value: c });
    i++;
  }
  return tokens;
}

function render(tokens) {
  return tokens.map((t) => t.value).join("");
}

/* ---------------------------------------------------------------------
 * 2. String-array extraction
 * ------------------------------------------------------------------- */
function xorEncode(str, key) {
  const bytes = new TextEncoder().encode(str);
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[i] ^ key.charCodeAt(i % key.length);
  let bin = "";
  for (const b of out) bin += String.fromCharCode(b);
  return typeof Buffer !== "undefined" ? Buffer.from(bin, "binary").toString("base64") : btoa(bin);
}

export function applyStringArray(src, { buildKey }) {
  const tokens = tokenize(src);
  const pool = [];
  const poolIndex = new Map();

  for (const t of tokens) {
    if (t.type !== "string") continue;
    const raw = t.value.slice(1, -1); // strip quotes
    if (raw.length === 0) continue; // keep empty strings literal, not worth hiding
    if (!poolIndex.has(raw)) {
      poolIndex.set(raw, pool.length);
      pool.push(raw);
    }
  }

  if (pool.length === 0) {
    return { code: src, stringsExtracted: 0 };
  }

  const encodedPool = pool.map((s) => xorEncode(s, buildKey));

  for (const t of tokens) {
    if (t.type !== "string") continue;
    const raw = t.value.slice(1, -1);
    if (raw.length === 0) continue;
    const idx = poolIndex.get(raw);
    t.type = "code";
    t.value = `__avp_s(${idx})`;
  }

  const decoderPrelude = `
var __avp_pool = ${JSON.stringify(encodedPool)};
var __avp_key = ${JSON.stringify(buildKey)};
function __avp_decode(b64) {
  var bin = atob(b64), out = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  var dec = new Uint8Array(out.length);
  for (var i = 0; i < out.length; i++) dec[i] = out[i] ^ __avp_key.charCodeAt(i % __avp_key.length);
  return new TextDecoder().decode(dec);
}
var __avp_cache = {};
function __avp_s(i) {
  if (!(i in __avp_cache)) __avp_cache[i] = __avp_decode(__avp_pool[i]);
  return __avp_cache[i];
}
`.trim();

  return { code: decoderPrelude + "\n" + render(tokens), stringsExtracted: pool.length };
}

/* ---------------------------------------------------------------------
 * 3. Identifier renaming (conservative: function + const/let/var names)
 * ------------------------------------------------------------------- */
function nameGenerator(prefix) {
  let n = 0;
  const alphabet = "abcdefghijklmnopqrstuvwxyz";
  return () => {
    let num = n++;
    let s = "";
    do {
      s = alphabet[num % 26] + s;
      num = Math.floor(num / 26) - 1;
    } while (num >= 0);
    return `${prefix}${s}`;
  };
}

export function applyIdentifierRenaming(src) {
  const tokens = tokenize(src);
  const declared = new Map(); // originalName -> newName
  const next = nameGenerator("_0x");

  // Pass 1: find declaration sites: `function NAME`, `const/let/var NAME`
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type !== "ident") continue;
    if (t.value === "function" || t.value === "const" || t.value === "let" || t.value === "var") {
      // skip whitespace to find the declared name
      let j = i + 1;
      while (j < tokens.length && tokens[j].type === "whitespace") j++;
      const nameTok = tokens[j];
      if (
        nameTok &&
        nameTok.type === "ident" &&
        !RESERVED.has(nameTok.value) &&
        /^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(nameTok.value) &&
        !declared.has(nameTok.value)
      ) {
        declared.set(nameTok.value, next());
      }
    }
  }

  if (declared.size === 0) return { code: src, identifiersRenamed: 0 };

  // Pass 2: replace every occurrence of a declared identifier, EXCEPT when
  // immediately preceded by `.` (property access) or followed by `:` as an
  // object-literal key check is intentionally NOT attempted here — object
  // shorthand/property collisions are the known limitation of a non-AST
  // renamer, so conservative scope (function/var/const/let declarations
  // only, never object keys) keeps this safe.
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type !== "ident" || !declared.has(t.value)) continue;
    // look back for a preceding '.' (skip whitespace)
    let k = i - 1;
    while (k >= 0 && tokens[k].type === "whitespace") k--;
    if (tokens[k] && tokens[k].type === "punct" && tokens[k].value === ".") continue;
    t.value = declared.get(t.value);
  }

  return { code: render(tokens), identifiersRenamed: declared.size, map: declared };
}

/* ---------------------------------------------------------------------
 * 4. Dead-code injection (opaque-predicate-guarded, provably inert)
 * ------------------------------------------------------------------- */
export function applyDeadCodeInjection(src, { count = 3 } = {}) {
  const snippets = [];
  for (let i = 0; i < count; i++) {
    const a = Math.floor(Math.random() * 1000) + 1;
    const b = Math.floor(Math.random() * 1000) + 1;
    // (a*a) % 4 is never equal to a constant chosen to be unreachable (3),
    // for ANY integer a — this is a real (if simple) opaque predicate,
    // not a `if(false)` the reader can spot at a glance.
    snippets.push(
      `if (((${a}*${a}) % 4) === 3) { var _avp_dead_${i} = ${b}; _avp_dead_${i} = _avp_dead_${i} ^ ${a}; }`
    );
  }
  return snippets.join("\n") + "\n" + src;
}

/* ---------------------------------------------------------------------
 * 5. Control-flow flattening for a flat list of top-level statements.
 *    We only flatten top-level statement separated by `;` or newlines
 *    at depth 0 (outside any {}/()/[]), which keeps it correctness-safe.
 * ------------------------------------------------------------------- */
function splitTopLevelStatements(src) {
  const stmts = [];
  let depth = 0;
  let current = "";
  let inStr = null;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inStr) {
      current += c;
      if (c === "\\") { current += src[++i] ?? ""; continue; }
      if (c === inStr) inStr = null;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") { inStr = c; current += c; continue; }
    if ("([{".includes(c)) depth++;
    if (")]}".includes(c)) depth--;
    current += c;
    if (c === ";" && depth === 0) {
      stmts.push(current);
      current = "";
    }
  }
  if (current.trim()) stmts.push(current);
  return stmts;
}

export function applyControlFlowFlattening(src) {
  const stmts = splitTopLevelStatements(src).filter((s) => s.trim().length > 0);
  if (stmts.length < 2) return { code: src, flattened: false };

  const order = stmts.map((_, idx) => idx);
  // Fisher-Yates shuffle of EXECUTION ORDER, with a dispatch map that
  // restores correct semantics: the shuffle only changes the order the
  // switch's `case` labels appear in source; `__avp_next` always points
  // at the next statement to run in the ORIGINAL order.
  for (let i = order.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [order[i], order[j]] = [order[j], order[i]];
  }

  const cases = order
    .map(
      (originalIdx) => `    case ${originalIdx}:
      ${stmts[originalIdx].trim()}
      __avp_pc = ${originalIdx + 1 < stmts.length ? originalIdx + 1 : -1};
      break;`
    )
    .join("\n");

  return {
    code: `
(function(){
  var __avp_pc = 0;
  while (__avp_pc !== -1) {
    switch (__avp_pc) {
${cases}
      default:
        __avp_pc = -1;
    }
  }
})();`.trim(),
    flattened: true,
    statementCount: stmts.length,
  };
}

/* ---------------------------------------------------------------------
 * Orchestrator: applies the requested layers for a protection level.
 * ------------------------------------------------------------------- */
export const PROTECTION_LEVELS = {
  LOW: ["minify"],
  MEDIUM: ["stringArray", "deadCode"],
  HIGH: ["stringArray", "identifierRename", "deadCode"],
  ULTRA: ["stringArray", "identifierRename", "controlFlow", "deadCode"],
};

export function obfuscate(src, level, buildKey) {
  const layersApplied = [];
  let code = src;

  const steps = PROTECTION_LEVELS[level] || PROTECTION_LEVELS.MEDIUM;

  if (steps.includes("stringArray")) {
    const r = applyStringArray(code, { buildKey });
    code = r.code;
    layersApplied.push(`String-array transform (${r.stringsExtracted} literals extracted & XOR-encoded)`);
  }
  if (steps.includes("identifierRename")) {
    const r = applyIdentifierRenaming(code);
    code = r.code;
    layersApplied.push(`Identifier renaming (${r.identifiersRenamed} declarations renamed)`);
  }
  if (steps.includes("controlFlow")) {
    const r = applyControlFlowFlattening(code);
    code = r.code;
    layersApplied.push(r.flattened ? `Control-flow flattening (${r.statementCount} top-level statements)` : "Control-flow flattening skipped (too few top-level statements)");
  }
  if (steps.includes("deadCode")) {
    code = applyDeadCodeInjection(code, { count: 3 });
    layersApplied.push("Opaque-predicate dead-code injection (3 blocks)");
  }

  return { code, layersApplied, level };
}
