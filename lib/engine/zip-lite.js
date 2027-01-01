/**
 * AUREVAN PROTECTION — zip-lite
 * ------------------------------------------------------------------
 * A minimal, dependency-free ZIP reader/writer supporting the STORE
 * (0) and DEFLATE (8) methods, which covers the overwhelming majority
 * of real-world website ZIPs. No external library, so it has no
 * supply-chain surface and works identically in the browser (via
 * CompressionStream/DecompressionStream) and in Node (via zlib) —
 * see the two thin platform adapters at the bottom of this file.
 *
 * This module is where the brief's security requirements actually
 * live:
 *   - rejects path traversal ("../", absolute paths, drive letters)
 *   - enforces a maximum file count and maximum uncompressed size
 *   - enforces a maximum compression ratio (zip-bomb guard)
 */

const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_EOCD = 0x06054b50;

export class ZipSecurityError extends Error {}

export function isSafeZipPath(path) {
  if (!path || path.length === 0) return false;
  if (path.startsWith("/") || path.startsWith("\\")) return false;
  if (/^[a-zA-Z]:/.test(path)) return false; // Windows drive letter
  const parts = path.split(/[/\\]/);
  if (parts.includes("..")) return false;
  if (parts.some((p) => p === "")) return false; // no // or trailing weirdness
  return true;
}

function readUInt16LE(buf, off) { return buf[off] | (buf[off + 1] << 8); }
function readUInt32LE(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}
function writeUInt16LE(arr, off, val) { arr[off] = val & 0xff; arr[off + 1] = (val >> 8) & 0xff; }
function writeUInt32LE(arr, off, val) {
  arr[off] = val & 0xff; arr[off + 1] = (val >> 8) & 0xff;
  arr[off + 2] = (val >> 16) & 0xff; arr[off + 3] = (val >> 24) & 0xff;
}

// --- platform adapters -------------------------------------------------
async function inflateRaw(bytes) {
  if (typeof globalThis.DecompressionStream === "function") {
    const ds = new DecompressionStream("deflate-raw");
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  const zlib = await import("node:zlib");
  return new Uint8Array(zlib.inflateRawSync(Buffer.from(bytes)));
}
async function deflateRaw(bytes) {
  if (typeof globalThis.CompressionStream === "function") {
    const cs = new CompressionStream("deflate-raw");
    const stream = new Blob([bytes]).stream().pipeThrough(cs);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  const zlib = await import("node:zlib");
  return new Uint8Array(zlib.deflateRawSync(Buffer.from(bytes)));
}
function crc32(bytes) {
  let crc = ~0;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i];
    for (let b = 0; b < 8; b++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (~crc) >>> 0;
}

export const DEFAULT_LIMITS = Object.freeze({
  maxFiles: 5000,
  maxUncompressedTotalBytes: 500 * 1024 * 1024, // 500 MB
  maxSingleFileBytes: 100 * 1024 * 1024, // 100 MB
  maxCompressionRatio: 200, // uncompressed/compressed above this => suspected zip bomb
});

/**
 * Parse a ZIP buffer into { path, content: Uint8Array }[] with full
 * validation. Throws ZipSecurityError on anything unsafe — callers
 * must treat that as "reject the whole upload", never "skip the entry".
 */
export async function readZip(buffer, limits = DEFAULT_LIMITS) {
  const buf = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  // find End Of Central Directory (scan from the end — comment field means it's not fixed-offset)
  let eocdOff = -1;
  for (let i = buf.length - 22; i >= 0 && i >= buf.length - 22 - 65536; i--) {
    if (readUInt32LE(buf, i) === SIG_EOCD) { eocdOff = i; break; }
  }
  if (eocdOff === -1) throw new ZipSecurityError("Not a valid ZIP file (End Of Central Directory not found).");

  const totalEntries = readUInt16LE(buf, eocdOff + 10);
  const centralDirOffset = readUInt32LE(buf, eocdOff + 16);

  if (totalEntries > limits.maxFiles) {
    throw new ZipSecurityError(`ZIP contains ${totalEntries} entries, exceeding the ${limits.maxFiles}-file limit.`);
  }

  const entries = [];
  let off = centralDirOffset;
  let totalUncompressed = 0;
  let totalCompressed = 0;

  for (let i = 0; i < totalEntries; i++) {
    if (readUInt32LE(buf, off) !== SIG_CENTRAL) {
      throw new ZipSecurityError("Corrupted central directory record.");
    }
    const method = readUInt16LE(buf, off + 10);
    const compSize = readUInt32LE(buf, off + 20);
    const uncompSize = readUInt32LE(buf, off + 24);
    const nameLen = readUInt16LE(buf, off + 28);
    const extraLen = readUInt16LE(buf, off + 30);
    const commentLen = readUInt16LE(buf, off + 32);
    const localHeaderOffset = readUInt32LE(buf, off + 42);
    const name = new TextDecoder().decode(buf.slice(off + 46, off + 46 + nameLen));
    off += 46 + nameLen + extraLen + commentLen;

    const isDir = name.endsWith("/");
    if (isDir) continue;

    if (!isSafeZipPath(name)) {
      throw new ZipSecurityError(`Unsafe path in ZIP entry, rejecting whole archive: "${name}"`);
    }
    if (uncompSize > limits.maxSingleFileBytes) {
      throw new ZipSecurityError(`Entry "${name}" (${uncompSize} bytes) exceeds the single-file limit.`);
    }
    if (compSize > 0 && uncompSize / Math.max(compSize, 1) > limits.maxCompressionRatio) {
      throw new ZipSecurityError(`Entry "${name}" has a compression ratio of ${(uncompSize / compSize).toFixed(0)}:1 — rejected as a suspected zip bomb.`);
    }
    totalUncompressed += uncompSize;
    totalCompressed += compSize;
    if (totalUncompressed > limits.maxUncompressedTotalBytes) {
      throw new ZipSecurityError(`Archive's total uncompressed size exceeds the ${limits.maxUncompressedTotalBytes}-byte limit.`);
    }

    // read local header to find real data start (name/extra len can differ in rare tools)
    const lNameLen = readUInt16LE(buf, localHeaderOffset + 26);
    const lExtraLen = readUInt16LE(buf, localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
    const raw = buf.slice(dataStart, dataStart + compSize);

    let content;
    if (method === 0) content = raw;
    else if (method === 8) content = await inflateRaw(raw);
    else throw new ZipSecurityError(`Entry "${name}" uses unsupported compression method ${method}.`);

    if (content.length !== uncompSize) {
      throw new ZipSecurityError(`Entry "${name}" decompressed size mismatch — possible corruption or tampering.`);
    }

    entries.push({ path: name, content });
  }

  if (totalCompressed > 0 && totalUncompressed / Math.max(totalCompressed, 1) > limits.maxCompressionRatio) {
    throw new ZipSecurityError("Archive's overall compression ratio is suspiciously high — rejected as a suspected zip bomb.");
  }

  return entries;
}

/** Build a ZIP buffer (STORE method — simple and fast; good for already-encrypted payloads which don't compress anyway). */
export async function writeZip(entries, { compress = true } = {}) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { path, content } of entries) {
    if (!isSafeZipPath(path)) throw new ZipSecurityError(`Refusing to write unsafe path: "${path}"`);
    const nameBytes = new TextEncoder().encode(path);
    const data = content instanceof Uint8Array ? content : new TextEncoder().encode(content);
    const crc = crc32(data);
    let method = 0;
    let payload = data;
    if (compress) {
      const deflated = await deflateRaw(data);
      if (deflated.length < data.length) { method = 8; payload = deflated; }
    }

    const local = new Uint8Array(30 + nameBytes.length);
    writeUInt32LE(local, 0, SIG_LOCAL);
    writeUInt16LE(local, 4, 20); // version needed
    writeUInt16LE(local, 6, 0); // flags
    writeUInt16LE(local, 8, method);
    writeUInt16LE(local, 10, 0); writeUInt16LE(local, 12, 0); // mod time/date
    writeUInt32LE(local, 14, crc);
    writeUInt32LE(local, 18, payload.length);
    writeUInt32LE(local, 22, data.length);
    writeUInt16LE(local, 26, nameBytes.length);
    writeUInt16LE(local, 28, 0);
    local.set(nameBytes, 30);

    localParts.push(local, payload);

    const central = new Uint8Array(46 + nameBytes.length);
    writeUInt32LE(central, 0, SIG_CENTRAL);
    writeUInt16LE(central, 4, 20); writeUInt16LE(central, 6, 20);
    writeUInt16LE(central, 8, 0);
    writeUInt16LE(central, 10, method);
    writeUInt16LE(central, 12, 0); writeUInt16LE(central, 14, 0);
    writeUInt32LE(central, 16, crc);
    writeUInt32LE(central, 20, payload.length);
    writeUInt32LE(central, 24, data.length);
    writeUInt16LE(central, 28, nameBytes.length);
    writeUInt32LE(central, 42, offset);
    central.set(nameBytes, 46);
    centralParts.push(central);

    offset += local.length + payload.length;
  }

  const centralStart = offset;
  let centralSize = 0;
  for (const c of centralParts) centralSize += c.length;

  const eocd = new Uint8Array(22);
  writeUInt32LE(eocd, 0, SIG_EOCD);
  writeUInt16LE(eocd, 8, entries.length);
  writeUInt16LE(eocd, 10, entries.length);
  writeUInt32LE(eocd, 12, centralSize);
  writeUInt32LE(eocd, 16, centralStart);

  const total = offset + centralSize + 22;
  const out = new Uint8Array(total);
  let p = 0;
  for (const part of localParts) { out.set(part, p); p += part.length; }
  for (const part of centralParts) { out.set(part, p); p += part.length; }
  out.set(eocd, p);
  return out;
}
