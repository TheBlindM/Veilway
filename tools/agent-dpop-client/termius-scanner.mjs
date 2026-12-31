// Zero-leakage local Termius desktop SSH configuration scanner (ADR-0030).
// Supports both Chromium IndexedDB backends:
//   1. LevelDB (`IndexedDB/file__0.indexeddb.leveldb`, bypassing `LOCK` & `idb_cmp1`)
//   2. Chromium 153+ SQLite (`IndexedDB/file__0`, replaying `-wal` on temp snapshot + Zstd/Snappy)
// Node >= 22, zero third-party npm dependencies.

import { execFile } from "node:child_process";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  readdirSync,
  closeSync,
  readSync,
  rmSync,
  statSync,
} from "node:fs";
import { homedir, tmpdir, userInfo } from "node:os";
import { basename, join } from "node:path";
import { promisify } from "node:util";
import * as zlib from "node:zlib";

const execute = promisify(execFile);

const TERMIUS_ENVELOPE_VERSION = 0x04;
const NONCE_BYTES = 24;
const POLY1305_TAG_BYTES = 16;
const ENVELOPE_HEADER_BYTES = 2 + NONCE_BYTES;
const MIN_ENVELOPE_BYTES = ENVELOPE_HEADER_BYTES + POLY1305_TAG_BYTES; // 42 bytes -> 56 chars base64
const BASE64_CLEAN_RE = /^[A-Za-z0-9+/]+=*$/;

const LEVELDB_LOG_BLOCK_BYTES = 32 * 1024;
const LEVELDB_LOG_HEADER_BYTES = 7;
const LEVELDB_FOOTER_BYTES = 48;
const LEVELDB_TABLE_MAGIC = 0xdb4775248b80fb57n;
const MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024;
const MAX_TABLE_FILE_BYTES = 64 * 1024 * 1024;

const SQLITE_MAGIC = Buffer.from("SQLite format 3\0", "latin1");
const BLINK_TRAILER_OFFSET_TAG = 0xfe;
const BLINK_TRAILER_OFFSET_BYTES = 13; // 0xfe + u64 offset + u32 size

const SOFTWARE_KEY_ALGO_TO_MODE = {
  "ssh-ed25519": "ED25519",
  "ssh-rsa": "RSA",
  "ecdsa-sha2-nistp256": "ECDSA",
  "ecdsa-sha2-nistp384": "ECDSA",
  "ecdsa-sha2-nistp521": "ECDSA",
};

function currentOsUser() {
  try {
    return userInfo().username || process.env.USER || process.env.USERNAME || "root";
  } catch {
    return process.env.USER || process.env.USERNAME || "root";
  }
}

// ---------------------------------------------------------------------------
// 1. Pure-JS NaCl / libsodium `XSalsa20-Poly1305` (`crypto_secretbox_easy`)
// ---------------------------------------------------------------------------

const SIGMA0 = 0x61707865;
const SIGMA1 = 0x3320646e;
const SIGMA2 = 0x79622d32;
const SIGMA3 = 0x6b206574;
const POLY1305_P = (1n << 130n) - 5n;
const POLY1305_CLAMP = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
const MASK_128 = (1n << 128n) - 1n;

function rotl32(v, c) {
  return ((v << c) | (v >>> (32 - c))) >>> 0;
}

function salsa20Rounds(x) {
  for (let i = 0; i < 10; i++) {
    // Column round
    x[4] ^= rotl32((x[0] + x[12]) | 0, 7);
    x[8] ^= rotl32((x[4] + x[0]) | 0, 9);
    x[12] ^= rotl32((x[8] + x[4]) | 0, 13);
    x[0] ^= rotl32((x[12] + x[8]) | 0, 18);

    x[9] ^= rotl32((x[5] + x[1]) | 0, 7);
    x[13] ^= rotl32((x[9] + x[5]) | 0, 9);
    x[1] ^= rotl32((x[13] + x[9]) | 0, 13);
    x[5] ^= rotl32((x[1] + x[13]) | 0, 18);

    x[14] ^= rotl32((x[10] + x[6]) | 0, 7);
    x[2] ^= rotl32((x[14] + x[10]) | 0, 9);
    x[6] ^= rotl32((x[2] + x[14]) | 0, 13);
    x[10] ^= rotl32((x[6] + x[2]) | 0, 18);

    x[3] ^= rotl32((x[15] + x[11]) | 0, 7);
    x[7] ^= rotl32((x[3] + x[15]) | 0, 9);
    x[11] ^= rotl32((x[7] + x[3]) | 0, 13);
    x[15] ^= rotl32((x[11] + x[7]) | 0, 18);

    // Row round
    x[1] ^= rotl32((x[0] + x[3]) | 0, 7);
    x[2] ^= rotl32((x[1] + x[0]) | 0, 9);
    x[3] ^= rotl32((x[2] + x[1]) | 0, 13);
    x[0] ^= rotl32((x[3] + x[2]) | 0, 18);

    x[6] ^= rotl32((x[5] + x[4]) | 0, 7);
    x[7] ^= rotl32((x[6] + x[5]) | 0, 9);
    x[4] ^= rotl32((x[7] + x[6]) | 0, 13);
    x[5] ^= rotl32((x[4] + x[7]) | 0, 18);

    x[11] ^= rotl32((x[10] + x[9]) | 0, 7);
    x[8] ^= rotl32((x[11] + x[10]) | 0, 9);
    x[9] ^= rotl32((x[8] + x[11]) | 0, 13);
    x[10] ^= rotl32((x[9] + x[8]) | 0, 18);

    x[12] ^= rotl32((x[15] + x[14]) | 0, 7);
    x[13] ^= rotl32((x[12] + x[15]) | 0, 9);
    x[14] ^= rotl32((x[13] + x[12]) | 0, 13);
    x[15] ^= rotl32((x[14] + x[13]) | 0, 18);
  }
}

function hsalsa20(key32, nonce16) {
  const x = new Uint32Array(16);
  x[0] = SIGMA0;
  x[1] = key32.readUInt32LE(0);
  x[2] = key32.readUInt32LE(4);
  x[3] = key32.readUInt32LE(8);
  x[4] = key32.readUInt32LE(12);
  x[5] = SIGMA1;
  x[6] = nonce16.readUInt32LE(0);
  x[7] = nonce16.readUInt32LE(4);
  x[8] = nonce16.readUInt32LE(8);
  x[9] = nonce16.readUInt32LE(12);
  x[10] = SIGMA2;
  x[11] = key32.readUInt32LE(16);
  x[12] = key32.readUInt32LE(20);
  x[13] = key32.readUInt32LE(24);
  x[14] = key32.readUInt32LE(28);
  x[15] = SIGMA3;

  salsa20Rounds(x);

  const subkey = Buffer.allocUnsafe(32);
  subkey.writeUInt32LE(x[0], 0);
  subkey.writeUInt32LE(x[5], 4);
  subkey.writeUInt32LE(x[10], 8);
  subkey.writeUInt32LE(x[15], 12);
  subkey.writeUInt32LE(x[6], 16);
  subkey.writeUInt32LE(x[7], 20);
  subkey.writeUInt32LE(x[8], 24);
  subkey.writeUInt32LE(x[9], 28);
  return subkey;
}

function salsa20Block(subkey32, nonce8, counterLo, counterHi, outBuf) {
  const s = new Uint32Array(16);
  s[0] = SIGMA0;
  s[1] = subkey32.readUInt32LE(0);
  s[2] = subkey32.readUInt32LE(4);
  s[3] = subkey32.readUInt32LE(8);
  s[4] = subkey32.readUInt32LE(12);
  s[5] = SIGMA1;
  s[6] = nonce8.readUInt32LE(0);
  s[7] = nonce8.readUInt32LE(4);
  s[8] = counterLo >>> 0;
  s[9] = counterHi >>> 0;
  s[10] = SIGMA2;
  s[11] = subkey32.readUInt32LE(16);
  s[12] = subkey32.readUInt32LE(20);
  s[13] = subkey32.readUInt32LE(24);
  s[14] = subkey32.readUInt32LE(28);
  s[15] = SIGMA3;

  const x = new Uint32Array(s);
  salsa20Rounds(x);
  for (let i = 0; i < 16; i++) {
    outBuf.writeUInt32LE((x[i] + s[i]) >>> 0, i * 4);
  }
}

function xsalsa20Keystream(key32, nonce24, totalBytes) {
  const subkey = hsalsa20(key32, nonce24.subarray(0, 16));
  const nonce8 = nonce24.subarray(16, 24);
  const out = Buffer.allocUnsafe(totalBytes);
  const block = Buffer.allocUnsafe(64);
  let counter = 0;
  for (let off = 0; off < totalBytes; off += 64) {
    const lo = counter >>> 0;
    const hi = Math.floor(counter / 0x100000000) >>> 0;
    salsa20Block(subkey, nonce8, lo, hi, block);
    const take = Math.min(64, totalBytes - off);
    block.copy(out, off, 0, take);
    counter++;
  }
  subkey.fill(0);
  block.fill(0);
  return out;
}

function readLeBigInt(buf) {
  let n = 0n;
  for (let i = buf.length - 1; i >= 0; i--) {
    n = (n << 8n) | BigInt(buf[i]);
  }
  return n;
}

function poly1305Mac(msgBuf, polyKey32) {
  const r = readLeBigInt(polyKey32.subarray(0, 16)) & POLY1305_CLAMP;
  const s = readLeBigInt(polyKey32.subarray(16, 32));
  let acc = 0n;
  for (let off = 0; off < msgBuf.length; off += 16) {
    const chunk = msgBuf.subarray(off, Math.min(off + 16, msgBuf.length));
    const n = readLeBigInt(chunk) + (1n << BigInt(8 * chunk.length));
    acc = ((acc + n) * r) % POLY1305_P;
  }
  let res = (acc + s) & MASK_128;
  const tag = Buffer.allocUnsafe(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(res & 0xffn);
    res >>= 8n;
  }
  return tag;
}

export function secretboxSeal(plaintextBuf, nonce24, key32) {
  const stream = xsalsa20Keystream(key32, nonce24, 32 + plaintextBuf.length);
  const polyKey = stream.subarray(0, 32);
  const cipher = Buffer.allocUnsafe(plaintextBuf.length);
  for (let i = 0; i < plaintextBuf.length; i++) {
    cipher[i] = plaintextBuf[i] ^ stream[32 + i];
  }
  const tag = poly1305Mac(cipher, polyKey);
  stream.fill(0);
  return Buffer.concat([tag, cipher]);
}

export function secretboxOpen(macAndCipherBuf, nonce24, key32) {
  if (!Buffer.isBuffer(macAndCipherBuf) || macAndCipherBuf.length < 16) return null;
  if (!Buffer.isBuffer(nonce24) || nonce24.length !== 24) return null;
  if (!Buffer.isBuffer(key32) || key32.length !== 32) return null;

  const mac = macAndCipherBuf.subarray(0, 16);
  const cipher = macAndCipherBuf.subarray(16);
  const stream = xsalsa20Keystream(key32, nonce24, 32 + cipher.length);
  const polyKey = stream.subarray(0, 32);
  const expectedMac = poly1305Mac(cipher, polyKey);
  if (!timingSafeEqual(mac, expectedMac)) {
    stream.fill(0);
    return null;
  }
  const plain = Buffer.allocUnsafe(cipher.length);
  for (let i = 0; i < cipher.length; i++) {
    plain[i] = cipher[i] ^ stream[32 + i];
  }
  stream.fill(0);
  return plain;
}

export function looksLikeTermiusEnvelope(value) {
  return (
    typeof value === "string" &&
    value.length >= 56 &&
    value.startsWith("BA") &&
    BASE64_CLEAN_RE.test(value)
  );
}

/**
 * Decrypt a Termius `0x04` XSalsa20-Poly1305 base64 field.
 * Returns `string` (including `""` for valid 56-char encrypted empty strings!)
 * or `null` if authentication/format fails.
 */
export function decryptTermiusEnvelope(localKey32, encodedB64) {
  if (!looksLikeTermiusEnvelope(encodedB64)) return null;
  let raw;
  try {
    raw = Buffer.from(encodedB64, "base64");
  } catch {
    return null;
  }
  if (raw.length < MIN_ENVELOPE_BYTES || raw[0] !== TERMIUS_ENVELOPE_VERSION) return null;
  const nonce = raw.subarray(2, ENVELOPE_HEADER_BYTES);
  const body = raw.subarray(ENVELOPE_HEADER_BYTES);
  const plainBuf = secretboxOpen(body, nonce, localKey32);
  if (!plainBuf) return null;
  return plainBuf.toString("utf8").replace(/\0+$/, "");
}

export function encryptTermiusEnvelope(localKey32, plaintext, nonce24 = randomBytes(24)) {
  const plainBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), "utf8");
  const header = Buffer.from([TERMIUS_ENVELOPE_VERSION, 0x01]);
  const sealed = secretboxSeal(plainBuf, nonce24, localKey32);
  return Buffer.concat([header, nonce24, sealed]).toString("base64");
}

// ---------------------------------------------------------------------------
// 2. Pure-JS Raw Snappy Block Decompressor & Test Compressor
// ---------------------------------------------------------------------------

function readVarint(buf, state) {
  let out = 0n;
  for (let shift = 0n; shift < 64n; shift += 7n) {
    if (state.pos >= buf.length) return null;
    const b = buf[state.pos++];
    out |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return out;
  }
  return null;
}

export function snappyUncompress(src) {
  if (!Buffer.isBuffer(src) || src.length === 0) return null;
  const st = { pos: 0 };
  const rawLenBig = readVarint(src, st);
  if (rawLenBig === null || rawLenBig < 0n || rawLenBig > BigInt(MAX_DECOMPRESSED_BYTES)) {
    return null;
  }
  const targetLen = Number(rawLenBig);
  const out = Buffer.allocUnsafe(targetLen);
  let outPos = 0;

  while (st.pos < src.length) {
    const tag = src[st.pos++];
    const tagType = tag & 0x03;
    if (tagType === 0) {
      // Literal
      const lenCode = tag >>> 2;
      let litLen;
      if (lenCode < 60) {
        litLen = lenCode + 1;
      } else {
        const extra = lenCode - 59;
        if (st.pos + extra > src.length) return null;
        let v = 0;
        for (let i = 0; i < extra; i++) {
          v |= src[st.pos++] << (8 * i);
        }
        litLen = (v >>> 0) + 1;
      }
      if (st.pos + litLen > src.length || outPos + litLen > targetLen) return null;
      src.copy(out, outPos, st.pos, st.pos + litLen);
      st.pos += litLen;
      outPos += litLen;
    } else {
      // Back-reference copy
      let copyLen;
      let offset;
      if (tagType === 1) {
        if (st.pos + 1 > src.length) return null;
        copyLen = 4 + ((tag >>> 2) & 0x07);
        offset = ((tag & 0xe0) << 3) | src[st.pos++];
      } else if (tagType === 2) {
        if (st.pos + 2 > src.length) return null;
        copyLen = 1 + (tag >>> 2);
        offset = src[st.pos] | (src[st.pos + 1] << 8);
        st.pos += 2;
      } else {
        if (st.pos + 4 > src.length) return null;
        copyLen = 1 + (tag >>> 2);
        offset = src.readUInt32LE(st.pos);
        st.pos += 4;
      }
      if (offset <= 0 || offset > outPos || outPos + copyLen > targetLen) return null;
      if (offset >= copyLen) {
        out.copy(out, outPos, outPos - offset, outPos - offset + copyLen);
        outPos += copyLen;
      } else {
        // Overlapping RLE repeat copy
        for (let i = 0; i < copyLen; i++) {
          out[outPos] = out[outPos - offset];
          outPos++;
        }
      }
    }
  }
  return outPos === targetLen ? out : null;
}

/**
 * Valid Snappy block encoder (used by unit tests to build Snappy-compressed `.ldb` SSTables).
 */
export function snappyCompress(plainBuf) {
  const chunks = [];
  // Varint uncompressed length
  let remLen = plainBuf.length >>> 0;
  const lenBytes = [];
  do {
    let b = remLen & 0x7f;
    remLen >>>= 7;
    if (remLen !== 0) b |= 0x80;
    lenBytes.push(b);
  } while (remLen !== 0);
  chunks.push(Buffer.from(lenBytes));

  if (plainBuf.length > 0) {
    // Emit literals (with simple back-reference if repeated 16-byte run exists, or pure literals)
    const litLen = plainBuf.length;
    const n = litLen - 1;
    if (n < 60) {
      chunks.push(Buffer.from([n << 2]));
    } else if (n <= 0xff) {
      chunks.push(Buffer.from([60 << 2, n & 0xff]));
    } else if (n <= 0xffff) {
      chunks.push(Buffer.from([61 << 2, n & 0xff, (n >>> 8) & 0xff]));
    } else {
      const hdr = Buffer.allocUnsafe(5);
      hdr[0] = 63 << 2;
      hdr.writeUInt32LE(n >>> 0, 1);
      chunks.push(hdr);
    }
    chunks.push(plainBuf);
  }
  return Buffer.concat(chunks);
}

// ---------------------------------------------------------------------------
// 3. Blink + V8 `ValueSerializer` Structured-Clone Decoder
// ---------------------------------------------------------------------------

export function decodeV8Envelope(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 3) return null;
  const st = { pos: 0 };
  const objectTable = [];

  // Skip Blink (`0xff <ver> [0xfe <12B>]`) and V8 (`0xff <ver>`) headers.
  let sawHeader = false;
  while (st.pos < buf.length && buf[st.pos] === 0xff) {
    sawHeader = true;
    st.pos++;
    if (readVarint(buf, st) === null) return null;
    if (st.pos < buf.length && buf[st.pos] === BLINK_TRAILER_OFFSET_TAG) {
      if (st.pos + BLINK_TRAILER_OFFSET_BYTES > buf.length) return null;
      st.pos += BLINK_TRAILER_OFFSET_BYTES;
    }
  }
  if (!sawHeader) return null;

  function skipPadding() {
    while (st.pos < buf.length && (buf[st.pos] === 0x00 || buf[st.pos] === 0xff)) {
      if (buf[st.pos] === 0xff) {
        st.pos++;
        readVarint(buf, st);
      } else {
        st.pos++;
      }
    }
  }

  function readString(tag) {
    const lenBig = readVarint(buf, st);
    if (lenBig === null || lenBig > BigInt(buf.length - st.pos)) return undefined;
    const len = Number(lenBig);
    const slice = buf.subarray(st.pos, st.pos + len);
    st.pos += len;
    if (tag === 0x22) {
      // '"' OneByteString (Latin-1)
      return slice.toString("latin1");
    }
    if (tag === 0x53) {
      // 'S' Utf8String
      return slice.toString("utf8");
    }
    if (tag === 0x63) {
      // 'c' TwoByteString (UTF-16LE)
      if (len % 2 !== 0) return undefined;
      return slice.toString("utf16le");
    }
    return undefined;
  }

  function readObject() {
    const obj = {};
    objectTable.push(obj);
    while (st.pos < buf.length) {
      skipPadding();
      if (st.pos >= buf.length) return undefined;
      if (buf[st.pos] === 0x7b) {
        // '{' EndJSObject
        st.pos++;
        if (readVarint(buf, st) === null) return undefined;
        return obj;
      }
      const key = readValue();
      if (key === undefined) return undefined;
      const val = readValue();
      if (val === undefined && st.pos > buf.length) return undefined;
      if (val !== undefined) {
        obj[String(key)] = val;
      }
    }
    return undefined;
  }

  function readDenseArray() {
    const lenBig = readVarint(buf, st);
    if (lenBig === null || lenBig > 1_000_000n) return undefined;
    const len = Number(lenBig);
    const arr = [];
    objectTable.push(arr);
    for (let i = 0; i < len; i++) {
      const elem = readValue();
      arr.push(elem === undefined ? null : elem);
    }
    while (st.pos < buf.length) {
      skipPadding();
      if (st.pos >= buf.length) return undefined;
      if (buf[st.pos] === 0x24) {
        // '$' EndDenseJSArray: numProperties varint + length varint
        st.pos++;
        if (readVarint(buf, st) === null) return undefined;
        if (readVarint(buf, st) === null) return undefined;
        return arr;
      }
      const k = readValue();
      if (k === undefined) return undefined;
      readValue();
    }
    return undefined;
  }

  function readSparseArray() {
    const lenBig = readVarint(buf, st);
    if (lenBig === null || lenBig > 10_000_000n) return undefined;
    const arr = [];
    objectTable.push(arr);
    while (st.pos < buf.length) {
      skipPadding();
      if (st.pos >= buf.length) return undefined;
      if (buf[st.pos] === 0x40) {
        // '@' EndSparseJSArray
        st.pos++;
        if (readVarint(buf, st) === null) return undefined;
        if (readVarint(buf, st) === null) return undefined;
        return arr;
      }
      const k = readValue();
      if (k === undefined) return undefined;
      const v = readValue();
      const idx = Number(k);
      if (Number.isInteger(idx) && idx >= 0 && idx < 1_000_000) {
        arr[idx] = v === undefined ? null : v;
      }
    }
    return undefined;
  }

  function readValue() {
    skipPadding();
    if (st.pos >= buf.length) return undefined;
    const tag = buf[st.pos++];
    switch (tag) {
      case 0x22: // '"' Latin-1
      case 0x53: // 'S' UTF-8
      case 0x63: // 'c' UTF-16LE
        return readString(tag);
      case 0x30: // '0' null
      case 0x5f: // '_' undefined -> normalized to null in JSON properties or skipped
      case 0x2d: // '-' hole
        return null;
      case 0x54: // 'T'
        return true;
      case 0x46: // 'F'
        return false;
      case 0x49: {
        // 'I' ZigZag Int32
        const v = readVarint(buf, st);
        if (v === null) return undefined;
        return Number((v >> 1n) ^ -(v & 1n));
      }
      case 0x55: {
        // 'U' Uint32
        const v = readVarint(buf, st);
        if (v === null) return undefined;
        return Number(v);
      }
      case 0x4e: // 'N' Double
      case 0x44: {
        // 'D' Date
        if (st.pos + 8 > buf.length) return undefined;
        const d = buf.readDoubleLE(st.pos);
        st.pos += 8;
        if (tag === 0x44) {
          return Number.isFinite(d) ? new Date(d).toISOString() : null;
        }
        return Number.isFinite(d) ? d : null;
      }
      case 0x5a: {
        // 'Z' BigInt
        const bitfield = readVarint(buf, st);
        if (bitfield === null) return undefined;
        const byteLen = Number(bitfield >> 1n);
        if (st.pos + byteLen > buf.length) return undefined;
        st.pos += byteLen;
        return null;
      }
      case 0x42: {
        // 'B' ArrayBuffer
        const byteLenBig = readVarint(buf, st);
        if (byteLenBig === null || byteLenBig > BigInt(buf.length - st.pos)) return undefined;
        const byteLen = Number(byteLenBig);
        st.pos += byteLen;
        const marker = null;
        objectTable.push(marker);
        return marker;
      }
      case 0x6f: // 'o' JSObject
        return readObject();
      case 0x41: // 'A' Dense JSArray
        return readDenseArray();
      case 0x61: // 'a' Sparse JSArray
        return readSparseArray();
      case 0x5e: {
        // '^' ObjectReference
        const refIdx = readVarint(buf, st);
        if (refIdx === null || Number(refIdx) >= objectTable.length) return undefined;
        return objectTable[Number(refIdx)];
      }
      case 0x3b: {
        // ';' JSMap -> read k,v pairs until ':'
        const m = {};
        objectTable.push(m);
        while (st.pos < buf.length) {
          skipPadding();
          if (buf[st.pos] === 0x3a) {
            st.pos++;
            readVarint(buf, st);
            return m;
          }
          const mk = readValue();
          const mv = readValue();
          if (mk !== undefined && mv !== undefined) m[String(mk)] = mv;
        }
        return undefined;
      }
      case 0x27: {
        // '\'' JSSet -> read values until ','
        const s = [];
        objectTable.push(s);
        while (st.pos < buf.length) {
          skipPadding();
          if (buf[st.pos] === 0x2c) {
            st.pos++;
            readVarint(buf, st);
            return s;
          }
          s.push(readValue());
        }
        return undefined;
      }
      default:
        return undefined;
    }
  }

  const root = readValue();
  return root && typeof root === "object" && !Array.isArray(root) ? root : null;
}

// ---------------------------------------------------------------------------
// 4. Chromium IndexedDB Readers (LevelDB SSTable/WAL + Chromium 153+ SQLite)
// ---------------------------------------------------------------------------

function safeReadBuf(filePath, maxBytes = MAX_TABLE_FILE_BYTES) {
  try {
    const st = statSync(filePath);
    if (!st.isFile() || st.size <= 0 || st.size > maxBytes) return null;
    return readFileSync(filePath);
  } catch {
    return null;
  }
}

function withTempDbSnapshot(srcDir, fn) {
  const tempRoot = mkdtempSync(join(tmpdir(), `vw-termius-${randomUUID().slice(0, 8)}-`));
  try {
    try {
      mkdirSync(tempRoot, { recursive: true, mode: 0o700 });
    } catch {}
    const entries = readdirSync(srcDir, { withFileTypes: true });
    let copied = 0;
    for (const ent of entries) {
      if (!ent.isFile() || ent.name === "LOCK") continue;
      try {
        copyFileSync(join(srcDir, ent.name), join(tempRoot, ent.name));
        copied++;
      } catch {
        // File compacted away mid-copy; ignore.
      }
    }
    if (copied === 0) return [];
    return fn(tempRoot);
  } finally {
    try {
      rmSync(tempRoot, { recursive: true, force: true });
    } catch {}
  }
}

function readLevelDbLogRecords(buf) {
  const records = [];
  let pending = null;
  let pos = 0;
  while (pos + LEVELDB_LOG_HEADER_BYTES <= buf.length) {
    const remInBlock = LEVELDB_LOG_BLOCK_BYTES - (pos % LEVELDB_LOG_BLOCK_BYTES);
    if (remInBlock < LEVELDB_LOG_HEADER_BYTES) {
      pos += remInBlock;
      continue;
    }
    const len = buf.readUInt16LE(pos + 4);
    const kind = buf[pos + 6];
    const start = pos + LEVELDB_LOG_HEADER_BYTES;
    if (start + len > buf.length) break;
    const frag = buf.subarray(start, start + len);
    pos = start + len;
    if (kind === 1) {
      pending = null;
      records.push(frag);
    } else if (kind === 2) {
      pending = [frag];
    } else if (kind === 3 && pending) {
      pending.push(frag);
    } else if (kind === 4 && pending) {
      pending.push(frag);
      records.push(Buffer.concat(pending));
      pending = null;
    }
  }
  return records;
}

function readLenPrefixedSlice(buf, st) {
  const nBig = readVarint(buf, st);
  if (nBig === null || nBig > BigInt(buf.length - st.pos)) return null;
  const n = Number(nBig);
  const out = buf.subarray(st.pos, st.pos + n);
  st.pos += n;
  return out;
}

function parseLevelDbManifest(dir) {
  const currentBuf = safeReadBuf(join(dir, "CURRENT"), 4096);
  if (!currentBuf) return null;
  const manifestName = currentBuf.toString("utf8").trim();
  if (!manifestName) return null;
  const manifestBuf = safeReadBuf(join(dir, manifestName), 16 * 1024 * 1024);
  if (!manifestBuf) return null;

  const liveTables = new Set(); // `${level}:${fileNum}`
  let logNumber = 0n;
  let prevLogNumber = 0n;

  for (const edit of readLevelDbLogRecords(manifestBuf)) {
    const st = { pos: 0 };
    while (st.pos < edit.length) {
      const tag = readVarint(edit, st);
      if (tag === null) break;
      if (tag === 1n) {
        if (!readLenPrefixedSlice(edit, st)) return null;
      } else if (tag === 2n) {
        const v = readVarint(edit, st);
        if (v === null) return null;
        logNumber = v;
      } else if (tag === 3n || tag === 4n || tag === 8n) {
        if (readVarint(edit, st) === null) return null;
      } else if (tag === 9n) {
        const v = readVarint(edit, st);
        if (v === null) return null;
        prevLogNumber = v;
      } else if (tag === 5n) {
        if (readVarint(edit, st) === null || !readLenPrefixedSlice(edit, st)) return null;
      } else if (tag === 6n) {
        const lvl = readVarint(edit, st);
        const num = readVarint(edit, st);
        if (lvl === null || num === null) return null;
        liveTables.delete(`${lvl}:${num}`);
      } else if (tag === 7n) {
        const lvl = readVarint(edit, st);
        const num = readVarint(edit, st);
        const size = readVarint(edit, st);
        const smallest = readLenPrefixedSlice(edit, st);
        const largest = readLenPrefixedSlice(edit, st);
        if (lvl === null || num === null || size === null || !smallest || !largest) return null;
        liveTables.add(`${lvl}:${num}`);
      } else {
        // Unknown tag: stop parsing this edit safely.
        break;
      }
    }
  }

  const fileNumbers = new Set();
  for (const item of liveTables) {
    fileNumbers.add(Number(item.split(":")[1]));
  }
  return { fileNumbers, logNumber, prevLogNumber };
}

function readSstableBlock(tableBuf, handleState) {
  const offsetBig = readVarint(tableBuf, handleState);
  const sizeBig = readVarint(tableBuf, handleState);
  if (offsetBig === null || sizeBig === null) return null;
  const offset = Number(offsetBig);
  const size = Number(sizeBig);
  if (offset < 0 || size < 0 || offset + size + 1 > tableBuf.length) return null;
  const raw = tableBuf.subarray(offset, offset + size);
  const compression = tableBuf[offset + size];
  if (compression === 0) return raw;
  if (compression === 1) return snappyUncompress(raw);
  return null;
}

function parseSstableBlockEntries(blockBuf) {
  if (!blockBuf || blockBuf.length < 4) return null;
  const numRestarts = blockBuf.readUInt32LE(blockBuf.length - 4);
  const entriesEnd = blockBuf.length - 4 - numRestarts * 4;
  if (entriesEnd < 0) return null;

  const st = { pos: 0 };
  let prevKey = Buffer.alloc(0);
  const entries = [];
  const slice = blockBuf.subarray(0, entriesEnd);

  while (st.pos < slice.length) {
    const sharedBig = readVarint(slice, st);
    const nonSharedBig = readVarint(slice, st);
    const valLenBig = readVarint(slice, st);
    if (sharedBig === null || nonSharedBig === null || valLenBig === null) return null;
    const shared = Number(sharedBig);
    const nonShared = Number(nonSharedBig);
    const valLen = Number(valLenBig);
    if (shared > prevKey.length || st.pos + nonShared + valLen > slice.length) return null;
    const key = Buffer.concat([prevKey.subarray(0, shared), slice.subarray(st.pos, st.pos + nonShared)]);
    st.pos += nonShared;
    const val = slice.subarray(st.pos, st.pos + valLen);
    st.pos += valLen;
    prevKey = key;
    entries.push({ key, val });
  }
  return entries;
}

function applyNewestEntry(newestMap, userKeyBuf, seqBig, valBufOrNull) {
  const hexKey = userKeyBuf.toString("hex");
  const prev = newestMap.get(hexKey);
  if (prev && prev.seq >= seqBig) return;
  newestMap.set(hexKey, {
    seq: seqBig,
    key: Buffer.from(userKeyBuf),
    val: valBufOrNull ? Buffer.from(valBufOrNull) : null,
  });
}

function applySstableFile(tableBuf, newestMap) {
  if (!tableBuf || tableBuf.length < LEVELDB_FOOTER_BYTES) return;
  const footerStart = tableBuf.length - LEVELDB_FOOTER_BYTES;
  const magic = tableBuf.readBigUInt64LE(tableBuf.length - 8);
  if (magic !== LEVELDB_TABLE_MAGIC) return;

  const footerSlice = tableBuf.subarray(footerStart, tableBuf.length - 8);
  const fState = { pos: 0 };
  // Skip metaindex BlockHandle (offset, size)
  if (readVarint(footerSlice, fState) === null || readVarint(footerSlice, fState) === null) return;
  // Read index BlockHandle
  const idxOffsetBig = readVarint(footerSlice, fState);
  const idxSizeBig = readVarint(footerSlice, fState);
  if (idxOffsetBig === null || idxSizeBig === null) return;

  // Encode handle bytes back or read directly via helper
  const idxOffset = Number(idxOffsetBig);
  const idxSize = Number(idxSizeBig);
  if (idxOffset + idxSize + 1 > tableBuf.length) return;
  const rawIdx = tableBuf.subarray(idxOffset, idxOffset + idxSize);
  const idxComp = tableBuf[idxOffset + idxSize];
  const indexBlock = idxComp === 0 ? rawIdx : idxComp === 1 ? snappyUncompress(rawIdx) : null;
  const indexEntries = parseSstableBlockEntries(indexBlock);
  if (!indexEntries) return;

  for (const idxEntry of indexEntries) {
    const hState = { pos: 0 };
    const dOffBig = readVarint(idxEntry.val, hState);
    const dSizeBig = readVarint(idxEntry.val, hState);
    if (dOffBig === null || dSizeBig === null) continue;
    const dOff = Number(dOffBig);
    const dSize = Number(dSizeBig);
    if (dOff + dSize + 1 > tableBuf.length) continue;
    const rawData = tableBuf.subarray(dOff, dOff + dSize);
    const dComp = tableBuf[dOff + dSize];
    const dataBlock = dComp === 0 ? rawData : dComp === 1 ? snappyUncompress(rawData) : null;
    const dataEntries = parseSstableBlockEntries(dataBlock);
    if (!dataEntries) continue;

    for (const entry of dataEntries) {
      if (entry.key.length < 8) continue;
      const split = entry.key.length - 8;
      const userKey = entry.key.subarray(0, split);
      const trailer = entry.key.readBigUInt64LE(split);
      const valType = Number(trailer & 0xffn);
      const seq = trailer >> 8n;
      applyNewestEntry(newestMap, userKey, seq, valType === 1 ? entry.val : null);
    }
  }
}

function applyWriteBatchLog(logBuf, newestMap) {
  for (const batch of readLevelDbLogRecords(logBuf)) {
    if (batch.length < 12) continue;
    let seq = batch.readBigUInt64LE(0);
    const st = { pos: 12 };
    while (st.pos < batch.length) {
      const kind = batch[st.pos++];
      if (kind === 0) {
        const k = readLenPrefixedSlice(batch, st);
        if (!k) break;
        applyNewestEntry(newestMap, k, seq, null);
      } else if (kind === 1) {
        const k = readLenPrefixedSlice(batch, st);
        const v = k && readLenPrefixedSlice(batch, st);
        if (!k || !v) break;
        applyNewestEntry(newestMap, k, seq, v);
      } else {
        break;
      }
      seq += 1n;
    }
  }
}

function decodeUtf16Be(buf) {
  if (!buf || buf.length === 0 || buf.length % 2 !== 0) return "";
  const swapped = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i += 2) {
    swapped[i] = buf[i + 1];
    swapped[i + 1] = buf[i];
  }
  return swapped.toString("utf16le");
}

function decodeIdbKeyPrefix(keyBuf) {
  if (!keyBuf || keyBuf.length < 4) return null;
  const typeByte = keyBuf[0];
  const dbBytes = ((typeByte >>> 5) & 0x07) + 1;
  const storeBytes = ((typeByte >>> 2) & 0x07) + 1;
  const idxBytes = (typeByte & 0x03) + 1;
  const headerLen = 1 + dbBytes + storeBytes + idxBytes;
  if (keyBuf.length < headerLen || dbBytes > 6 || storeBytes > 6) return null;
  let pos = 1;
  let dbId = 0;
  for (let i = 0; i < dbBytes; i++) dbId += keyBuf[pos++] * 2 ** (8 * i);
  let storeId = 0;
  for (let i = 0; i < storeBytes; i++) storeId += keyBuf[pos++] * 2 ** (8 * i);
  let indexId = 0;
  for (let i = 0; i < idxBytes; i++) indexId += keyBuf[pos++] * 2 ** (8 * i);
  return { dbId, storeId, indexId, rest: keyBuf.subarray(pos) };
}

function canonicalTermiusTableName(rawName) {
  if (rawName === "deviceBoundPasskeys") return "sshid";
  return rawName;
}

export function readTermiusLevelDbRecords(leveldbDir) {
  return withTempDbSnapshot(leveldbDir, (snapDir) => {
    const manifest = parseLevelDbManifest(snapDir);
    const newestMap = new Map();
    const files = readdirSync(snapDir);

    if (manifest) {
      for (const fileNum of manifest.fileNumbers) {
        const prefix = String(fileNum).padStart(6, "0");
        const ldbPath = existsSync(join(snapDir, `${prefix}.ldb`))
          ? join(snapDir, `${prefix}.ldb`)
          : join(snapDir, `${prefix}.sst`);
        const buf = safeReadBuf(ldbPath);
        if (buf) applySstableFile(buf, newestMap);
      }
    } else {
      for (const name of files.filter((n) => n.endsWith(".ldb") || n.endsWith(".sst")).sort()) {
        const buf = safeReadBuf(join(snapDir, name));
        if (buf) applySstableFile(buf, newestMap);
      }
    }

    const logFiles = files
      .filter((n) => n.endsWith(".log"))
      .map((n) => ({ name: n, num: BigInt(Number.parseInt(n.slice(0, -4), 10) || 0) }))
      .filter((item) =>
        manifest
          ? item.num >= manifest.logNumber ||
            (item.num !== 0n && item.num === manifest.prevLogNumber)
          : true,
      )
      .sort((a, b) => (a.num < b.num ? -1 : a.num > b.num ? 1 : 0));

    for (const lf of logFiles) {
      const buf = safeReadBuf(join(snapDir, lf.name));
      if (buf) applyWriteBatchLog(buf, newestMap);
    }

    // Build `dbId -> tableName` map from Chromium DatabaseMetaData (`0x01`) & ObjectStoreMetaData (`0x32 0x01 0x00`).
    const dbNames = new Map();
    const liveEntries = [];
    for (const item of newestMap.values()) {
      if (!item.val) continue;
      liveEntries.push(item);
      const pfx = decodeIdbKeyPrefix(item.key);
      if (!pfx || pfx.dbId <= 0 || pfx.storeId !== 0 || pfx.indexId !== 0) continue;
      if (pfx.rest.length === 1 && pfx.rest[0] === 0x01) {
        const name = decodeUtf16Be(item.val);
        if (name && !dbNames.has(pfx.dbId)) dbNames.set(pfx.dbId, canonicalTermiusTableName(name));
      } else if (pfx.rest.length >= 3 && pfx.rest[0] === 0x32 && pfx.rest[1] === 0x01 && pfx.rest[2] === 0x00) {
        const name = decodeUtf16Be(item.val);
        if (name) dbNames.set(pfx.dbId, canonicalTermiusTableName(name));
      }
    }

    const out = [];
    for (const item of liveEntries) {
      const pfx = decodeIdbKeyPrefix(item.key);
      if (!pfx || pfx.dbId <= 0 || pfx.storeId !== 1 || pfx.indexId !== 1) continue;
      const tableName = dbNames.get(pfx.dbId);
      if (!tableName) continue;

      // Strip Chromium IndexedDB LevelDB leading record-version varint before Blink `0xff`.
      const st = { pos: 0 };
      if (readVarint(item.val, st) === null || st.pos >= item.val.length) continue;
      const ssvSlice = item.val.subarray(st.pos);
      const obj = decodeV8Envelope(ssvSlice);
      if (!obj) continue;

      // Adopt IndexedDB primary key (`0x03 <f64 LE>`) if object lacks both `id` and `local_id`.
      if (obj.id == null && obj.local_id == null && pfx.rest.length >= 9 && pfx.rest[0] === 0x03) {
        const pk = pfx.rest.readDoubleLE(1);
        if (Number.isFinite(pk) && pk > 0) obj.local_id = Math.trunc(pk);
      }
      out.push({ table: tableName, row: obj });
    }
    return out;
  });
}

function isSqliteHeader(filePath) {
  let fd;
  try {
    const st = statSync(filePath);
    if (!st.isFile() || st.size < 16) return false;
    fd = openSync(filePath, "r");
    const hdr = Buffer.allocUnsafe(16);
    const read = readSync(fd, hdr, 0, 16, 0);
    return read === 16 && hdr.equals(SQLITE_MAGIC);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {}
    }
  }
}

export async function readTermiusSqliteRecords(sqliteDir) {
  let DatabaseSync;
  try {
    ({ DatabaseSync } = await import("node:sqlite"));
  } catch {
    return [];
  }

  return withTempDbSnapshot(sqliteDir, (snapDir) => {
    const out = [];
    for (const fileName of readdirSync(snapDir).sort()) {
      if (fileName.endsWith("-wal") || fileName.endsWith("-shm") || fileName.endsWith("-journal")) {
        continue;
      }
      const fullPath = join(snapDir, fileName);
      if (!isSqliteHeader(fullPath)) continue;

      let db;
      try {
        // Open temp copy read-write so SQLite replays any uncheckpointed `-wal` cleanly!
        db = new DatabaseSync(fullPath, { open: true });
        const metaRow = db.prepare("SELECT name FROM indexed_db_metadata LIMIT 1").get();
        if (!metaRow?.name) continue;
        const nameBuf = Buffer.from(metaRow.name);
        const tableName = canonicalTermiusTableName(nameBuf.toString("utf16le"));
        if (!tableName) continue;

        const rows = db
          .prepare("SELECT compression_type, key, value FROM records WHERE object_store_id = 1")
          .all();
        for (const r of rows) {
          const comp = Number(r.compression_type);
          const rawVal = Buffer.from(r.value);
          let ssvBuf = null;
          if (comp === 0) {
            ssvBuf = rawVal;
          } else if (comp === 1 && typeof zlib.zstdDecompressSync === "function") {
            try {
              ssvBuf = zlib.zstdDecompressSync(rawVal, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
            } catch {
              ssvBuf = null;
            }
          } else if (comp === 2) {
            ssvBuf = snappyUncompress(rawVal);
          }
          if (!ssvBuf) continue;
          const obj = decodeV8Envelope(ssvBuf);
          if (obj) out.push({ table: tableName, row: obj });
        }
      } catch {
        // Corrupt or unsupported SQLite file: skip gracefully.
      } finally {
        try {
          db?.close();
        } catch {}
      }
    }
    return out;
  });
}

// ---------------------------------------------------------------------------
// 5. Cross-Platform Termius Store Discovery & OS Keychain `localKey` Lookup
// ---------------------------------------------------------------------------

export function discoverTermiusStores({ dataDirs, home = homedir() } = {}) {
  const roots = [];
  if (Array.isArray(dataDirs)) {
    for (const dir of dataDirs) {
      if (typeof dir === "string" && dir.trim()) roots.push(dir.trim());
    }
  } else if (process.platform === "darwin") {
    roots.push(join(home, "Library", "Application Support", "Termius"));
    const containersDir = join(home, "Library", "Containers");
    if (existsSync(containersDir)) {
      try {
        for (const ent of readdirSync(containersDir, { withFileTypes: true })) {
          if (ent.isDirectory() && ent.name.toLowerCase().includes("termius")) {
            roots.push(
              join(containersDir, ent.name, "Data", "Library", "Application Support", "Termius"),
            );
          }
        }
      } catch {}
    }
  } else if (process.platform === "win32") {
    const appData = process.env.APPDATA || join(home, "AppData", "Roaming");
    roots.push(join(appData, "Termius"));
    const localAppData = process.env.LOCALAPPDATA || join(home, "AppData", "Local");
    const pkgsDir = join(localAppData, "Packages");
    if (existsSync(pkgsDir)) {
      try {
        for (const ent of readdirSync(pkgsDir, { withFileTypes: true })) {
          if (ent.isDirectory() && ent.name.startsWith("Crystalnix.Termius_")) {
            roots.push(join(pkgsDir, ent.name, "LocalCache", "Roaming", "Termius"));
          }
        }
      } catch {}
    }
  } else {
    const xdg = process.env.XDG_CONFIG_HOME || join(home, ".config");
    roots.push(join(xdg, "Termius"));
    roots.push(join(home, "snap", "termius-app", "current", ".config", "Termius"));
    roots.push(join(home, ".var", "app", "com.termius.Termius", "config", "Termius"));
  }

  const stores = [];
  const seen = new Set();
  for (const root of roots) {
    // Allow `root` to be either `<userData>` (`.../Termius`), `.../IndexedDB`, or the store dir itself.
    const candidates = [
      { kind: "sqlite", dir: join(root, "IndexedDB", "file__0"), userDataDir: root },
      { kind: "leveldb", dir: join(root, "IndexedDB", "file__0.indexeddb.leveldb"), userDataDir: root },
      { kind: "sqlite", dir: join(root, "file__0"), userDataDir: root },
      { kind: "leveldb", dir: join(root, "file__0.indexeddb.leveldb"), userDataDir: root },
    ];
    if (existsSync(join(root, "CURRENT"))) {
      candidates.push({ kind: "leveldb", dir: root, userDataDir: root });
    }
    for (const cand of candidates) {
      if (seen.has(cand.dir)) continue;
      try {
        if (statSync(cand.dir).isDirectory()) {
          seen.add(cand.dir);
          // Prefer SQLite if both exist under the same userData root, matching Chromium migration order.
          stores.push(cand);
          break;
        }
      } catch {}
    }
  }
  return stores;
}

function parseKeyBase64(rawStr) {
  if (typeof rawStr !== "string") return null;
  const trimmed = rawStr.trim();
  if (!trimmed) return null;
  try {
    const buf = Buffer.from(trimmed, "base64");
    return buf.length === 32 ? buf : null;
  } catch {
    return null;
  }
}

function tryReadFlatpakLocalStorageKey(userDataDir) {
  const lsDir = join(userDataDir, "Local Storage", "leveldb");
  if (!existsSync(lsDir)) return null;
  try {
    for (const name of readdirSync(lsDir)) {
      if (!name.endsWith(".ldb") && !name.endsWith(".log")) continue;
      const buf = safeReadBuf(join(lsDir, name), 4 * 1024 * 1024);
      if (!buf) continue;
      const text = buf.toString("latin1");
      const idx = text.indexOf("localKey");
      if (idx >= 0) {
        const windowStr = text.slice(idx, idx + 256);
        const match = /([A-Za-z0-9+/]{43}=)/.exec(windowStr);
        const parsed = match && parseKeyBase64(match[1]);
        if (parsed) return { service: "local-storage", keyBuf: parsed };
      }
    }
  } catch {}
  return null;
}

async function fetchCandidateLocalKeys({ localKey, keychainServices, userDataDir } = {}) {
  if (localKey) {
    const direct = Buffer.isBuffer(localKey) ? (localKey.length === 32 ? localKey : null) : parseKeyBase64(localKey);
    return direct ? [{ service: "injected", keyBuf: direct }] : [];
  }

  const found = [];
  const pushKey = (service, raw) => {
    const keyBuf = parseKeyBase64(raw);
    if (keyBuf && !found.some((f) => f.keyBuf.equals(keyBuf))) {
      found.push({ service, keyBuf });
    }
  };

  if (process.platform === "darwin") {
    const services = keychainServices || [
      "Termius",
      "Termius (MAS)",
      "Termius Beta",
      "com.termius-dmg.mac",
      "com.termius.mac",
    ];
    for (const svc of services) {
      try {
        const { stdout } = await execute(
          "/usr/bin/security",
          ["find-generic-password", "-s", svc, "-a", "localKey", "-w"],
          { timeout: 15000, maxBuffer: 16384 },
        );
        pushKey(svc, stdout);
      } catch {
        // Service not present or user declined prompt.
      }
    }
  } else if (process.platform === "win32") {
    const psScript = [
      "$ErrorActionPreference='Stop'",
      "Add-Type -TypeDefinition @'",
      "using System; using System.Runtime.InteropServices;",
      "public class VwCred {",
      "  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]",
      "  public struct CREDENTIAL { public uint Flags; public uint Type; public string TargetName; public string Comment; public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public uint CredentialBlobSize; public IntPtr CredentialBlob; public uint Persist; public uint AttributeCount; public IntPtr Attributes; public string TargetAlias; public string UserName; }",
      "  [DllImport(\"advapi32.dll\", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CredReadW(string target, uint type, uint flags, out IntPtr cred);",
      "  [DllImport(\"advapi32.dll\")] public static extern void CredFree(IntPtr cred);",
      "  public static string Read(string t) { IntPtr p; if (!CredReadW(t, 1, 0, out p) || p == IntPtr.Zero) return \"\"; try { var c = Marshal.PtrToStructure<CREDENTIAL>(p); byte[] b = new byte[c.CredentialBlobSize]; Marshal.Copy(c.CredentialBlob, b, 0, b.Length); return System.Text.Encoding.UTF8.GetString(b); } finally { CredFree(p); } }",
      "}",
      "'@",
      "[Console]::Out.Write([VwCred]::Read('Termius/localKey'))",
    ].join("\n");
    try {
      const { stdout } = await execute(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", psScript],
        { timeout: 15000, maxBuffer: 16384 },
      );
      pushKey("Termius/localKey", stdout);
    } catch {}
  } else {
    const services = keychainServices || ["termius-app", "Termius", "termius"];
    for (const svc of services) {
      try {
        const { stdout } = await execute(
          "secret-tool",
          ["lookup", "service", svc, "account", "localKey"],
          { timeout: 10000, maxBuffer: 16384 },
        );
        pushKey(svc, stdout);
      } catch {}
    }
    if (found.length === 0 && userDataDir) {
      const fallback = tryReadFlatpakLocalStorageKey(userDataDir);
      if (fallback) found.push(fallback);
    }
  }
  return found;
}

function collectSampleEnvelopes(records, limit = 8) {
  const samples = [];
  for (const { table, row } of records) {
    if (!row || typeof row !== "object") continue;
    for (const [k, v] of Object.entries(row)) {
      if (k === "content") continue;
      if (looksLikeTermiusEnvelope(v)) {
        samples.push(v);
        if (samples.length >= limit) return samples;
      }
    }
  }
  return samples;
}

function selectVerifiedLocalKey(candidates, records) {
  if (candidates.length === 0) return null;
  const samples = collectSampleEnvelopes(records);
  if (samples.length === 0) return candidates[0];
  for (const cand of candidates) {
    for (const sample of samples) {
      if (decryptTermiusEnvelope(cand.keyBuf, sample) !== null) {
        return cand;
      }
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// 6. Relational Normalization (Termius v9 ~ v10.4.x)
// ---------------------------------------------------------------------------

function isDeletedStatus(status) {
  if (typeof status !== "string") return false;
  const lower = status.trim().toLowerCase();
  return lower === "deleted" || lower === "removed" || lower === "delete" || lower === "delete_failed";
}

function intOrNull(val) {
  if (typeof val === "number" && Number.isFinite(val)) return Math.trunc(val);
  if (typeof val === "string" && /^-?\d+$/.test(val.trim())) return Number.parseInt(val.trim(), 10);
  return null;
}

function entityUid(row) {
  const id = intOrNull(row?.id);
  const localId = intOrNull(row?.local_id);
  if (localId !== null) return `local:${localId}`;
  if (id !== null) return `id:${id}`;
  return null;
}

function normalizePackedIpv4(rawHost) {
  if (typeof rawHost !== "string") return "";
  const trimmed = rawHost.trim();
  if (/^\d{7,10}$/.test(trimmed)) {
    const num = Number(trimmed);
    if (Number.isInteger(num) && num > 65535 && num <= 0xffffffff) {
      return `${(num >>> 24) & 0xff}.${(num >>> 16) & 0xff}.${(num >>> 8) & 0xff}.${num & 0xff}`;
    }
  }
  return trimmed;
}

function decryptAndDeduplicateTables(records, localKeyBuf) {
  // Group by table, filter deleted statuses, and deduplicate by `(id ?? local_id)` keeping greatest `updated_at`.
  const grouped = new Map();
  for (const { table, row } of records) {
    if (!row || typeof row !== "object" || isDeletedStatus(row.status)) continue;
    let bucket = grouped.get(table);
    if (!bucket) {
      bucket = [];
      grouped.set(table, bucket);
    }
    bucket.push(row);
  }

  const tables = {};
  for (const [table, rows] of grouped.entries()) {
    const latest = new Map();
    const keyless = [];
    for (const rawRow of rows) {
      const id = intOrNull(rawRow.id);
      const localId = intOrNull(rawRow.local_id);
      const dedupKey = id !== null ? `id:${id}` : localId !== null ? `local:${localId}` : null;
      if (!dedupKey) {
        keyless.push(rawRow);
        continue;
      }
      const prev = latest.get(dedupKey);
      const curTs = String(rawRow.updated_at || "");
      const prevTs = prev ? String(prev.updated_at || "") : "";
      if (!prev || curTs >= prevTs) {
        latest.set(dedupKey, rawRow);
      }
    }

    const decryptedRows = [];
    for (const row of [...latest.values(), ...keyless]) {
      const clean = {};
      let legacyContentObj = null;
      for (const [k, v] of Object.entries(row)) {
        if (k === "content") {
          // v9 stored a JSON blob in `content` under `localKey`; v10 stores cloud-key ciphertext here.
          if (looksLikeTermiusEnvelope(v)) {
            const plain = decryptTermiusEnvelope(localKeyBuf, v);
            if (plain && plain.trim().startsWith("{")) {
              try {
                legacyContentObj = JSON.parse(plain);
              } catch {}
            }
          }
          continue;
        }
        if (looksLikeTermiusEnvelope(v)) {
          const plain = decryptTermiusEnvelope(localKeyBuf, v);
          if (plain !== null) {
            clean[k] = plain;
          }
        } else {
          clean[k] = v;
        }
      }
      if (legacyContentObj && typeof legacyContentObj === "object") {
        for (const [lk, lv] of Object.entries(legacyContentObj)) {
          if (clean[lk] === undefined || clean[lk] === null) clean[lk] = lv;
        }
      }
      clean._uid = entityUid(clean) || `anon:${decryptedRows.length}`;
      decryptedRows.push(clean);
    }
    tables[table] = decryptedRows;
  }
  return tables;
}

function buildLookupIndex(rows = []) {
  const byLocal = new Map();
  const byId = new Map();
  const byUid = new Map();
  for (const r of rows) {
    const lid = intOrNull(r.local_id);
    const id = intOrNull(r.id);
    if (lid !== null) byLocal.set(lid, r);
    if (id !== null) byId.set(id, r);
    if (r._uid) byUid.set(r._uid, r);
  }
  return {
    rows,
    byUid,
    resolve(ref) {
      if (ref == null) return null;
      if (typeof ref === "object") {
        const lid = intOrNull(ref.local_id);
        if (lid !== null && byLocal.has(lid)) return byLocal.get(lid);
        const id = intOrNull(ref.id);
        if (id !== null && byId.has(id)) return byId.get(id);
        return null;
      }
      if (typeof ref === "string" && ref.includes("/")) {
        const lid = intOrNull(ref.split("/").pop());
        if (lid !== null && byLocal.has(lid)) return byLocal.get(lid);
      }
      const num = intOrNull(ref);
      if (num !== null) return byId.get(num) || byLocal.get(num) || null;
      return null;
    },
  };
}

function refsMatch(ref, targetRow) {
  if (!ref || !targetRow) return false;
  if (typeof ref === "object") {
    const rLid = intOrNull(ref.local_id);
    const tLid = intOrNull(targetRow.local_id);
    if (rLid !== null && tLid !== null) return rLid === tLid;
    const rId = intOrNull(ref.id);
    const tId = intOrNull(targetRow.id);
    if (rId !== null && tId !== null) return rId === tId;
    return false;
  }
  const num = intOrNull(ref);
  if (num !== null) {
    return num === intOrNull(targetRow.id) || num === intOrNull(targetRow.local_id);
  }
  return false;
}

function isPresent(v) {
  return v !== null && v !== undefined && v !== "";
}

function isIdentityEmpty(idRow) {
  if (!idRow) return true;
  return (
    idRow.is_visible === false &&
    !idRow.has_password &&
    !isPresent(idRow.username) &&
    !isPresent(idRow.password) &&
    !isPresent(idRow.ssh_key) &&
    !isPresent(idRow.hardware_key) &&
    !isPresent(idRow.sshid_mode)
  );
}

function buildNormalizedKnownHostsText(knownHostRows = []) {
  const lines = [];
  for (const kh of knownHostRows) {
    const rawHosts = typeof kh.hostnames === "string" ? kh.hostnames.trim() : "";
    const rawKey = typeof kh.key === "string" ? kh.key.trim() : "";
    if (!rawHosts || !rawKey) continue;
    const tokens = rawHosts
      .split(",")
      .map((t) => {
        const s = t.trim();
        // Normalize unbracketed `host:2222` into `[host]:2222` for OpenSSH `known_hosts` parser.
        const m = /^([^:\[\]\s]+):(\d+)$/.exec(s);
        if (m) {
          return Number(m[2]) === 22 ? m[1] : `[${m[1]}]:${m[2]}`;
        }
        return s;
      })
      .filter(Boolean);
    if (tokens.length === 0) continue;

    let keyPart = rawKey;
    if (!rawKey.includes(" ") && typeof kh.key_type === "string" && kh.key_type.trim()) {
      keyPart = `${kh.key_type.trim()} ${rawKey}`;
    }
    if (keyPart.includes(" ")) {
      lines.push(`${tokens.join(",")} ${keyPart}`);
    }
  }
  return lines.join("\n");
}

function normalizePemText(rawPem) {
  if (typeof rawPem !== "string" || !rawPem.trim()) return "";
  return rawPem.replace(/\r\n/g, "\n").trim() + "\n";
}

function buildTermiusRelationalContext(tables, helpers) {
  const { inspectPrivateKeyText, isValidEndpointHost, isLoopbackHost } = helpers;
  const hostsIdx = buildLookupIndex(tables.hosts);
  const groupsIdx = buildLookupIndex(tables.groups);
  const configsIdx = buildLookupIndex(tables.ssh_configs);
  const identitiesIdx = buildLookupIndex(tables.ssh_identities);
  const keysIdx = buildLookupIndex(tables.keys);
  const proxiesIdx = buildLookupIndex(tables.proxies);
  const links = [
    ...(tables.ssh_config_identities || []),
    ...(tables.ssh_config_identities_shared || []),
  ];
  const hostChains = tables.host_chains || [];
  const passkeys = tables.sshid || [];

  const softwareSshIds = [];
  const hardwareSshIds = [];
  for (const pk of passkeys) {
    const pub = typeof pk.public_key === "string" ? pk.public_key.trim() : "";
    const algo = pub.split(/\s+/)[0] || "";
    const mode = SOFTWARE_KEY_ALGO_TO_MODE[algo] || null;
    if (pk.biometric_type != null && pk.biometric_type !== "") {
      hardwareSshIds.push({ ...pk, mode });
    } else if (typeof pk.private_key === "string" && pk.private_key.trim()) {
      softwareSshIds.push({ ...pk, public_key: pub, mode });
    }
  }

  function resolveConfigIdentity(cfgRow) {
    if (!cfgRow) return null;
    for (const link of links) {
      if (refsMatch(link.ssh_config, cfgRow)) {
        const resolved = identitiesIdx.resolve(link.identity);
        if (resolved) return resolved;
      }
    }
    if (cfgRow.identity) {
      return identitiesIdx.resolve(cfgRow.identity);
    }
    return null;
  }

  function groupAncestry(groupRef) {
    const chain = []; // leaf -> ... -> root
    const seen = new Set();
    let cur = groupsIdx.resolve(groupRef);
    while (cur && !seen.has(cur._uid) && chain.length < 8) {
      seen.add(cur._uid);
      chain.push(cur);
      cur = groupsIdx.resolve(cur.parent_group);
    }
    return chain;
  }

  function formatGroupPath(ancestryLeafToRoot) {
    if (!ancestryLeafToRoot.length) return undefined;
    const segments = ancestryLeafToRoot
      .slice()
      .reverse()
      .map((g) =>
        String(g.label || "")
          .replace(/\//g, "·")
          .trim()
          .slice(0, 64),
      )
      .filter(Boolean);
    return segments.length ? segments.join("/") : undefined;
  }

  // Matches Termius 10.x MergedIdentity inheritance across `[hostConfig, ...ancestorGroupConfigs]`.
  function resolveEffectiveAuth(configChain, storeMeta) {
    const idChain = configChain.map((c) => resolveConfigIdentity(c));

    // 1. Inherited username (visible identity with empty username intentionally stops inheritance).
    let username = "";
    for (let i = 0; i < idChain.length; i++) {
      const cur = idChain[i];
      if (!cur) continue;
      const u = typeof cur.username === "string" ? cur.username.trim() : "";
      if (u || cur.is_visible === true) {
        username = u;
        break;
      }
      if (!isIdentityEmpty(cur) && idChain[i + 1]?.is_visible === true) {
        break;
      }
    }
    const user = username || currentOsUser();

    // 2. Inherited authentication material (sshid_mode / hardware_key / ssh_key / password).
    for (let i = 0; i < idChain.length; i++) {
      const cur = idChain[i];
      if (!cur) continue;
      const sourceNamed = cur.is_visible === true && Boolean(cur.label && String(cur.label).trim());
      const credLabel =
        typeof cur.label === "string" && cur.label.trim() ? cur.label.trim() : undefined;

      if (isPresent(cur.hardware_key)) {
        return {
          user,
          authentication: "private_key",
          hardwareUnexportable: true,
          locator: null,
          secretDescriptor: null,
        };
      }

      if (isPresent(cur.sshid_mode)) {
        const wantedMode = String(cur.sshid_mode).trim().toUpperCase();
        const softMatches = softwareSshIds.filter((k) => !wantedMode || k.mode === wantedMode);
        const chosenSoft =
          softMatches[0] || (!wantedMode && softwareSshIds.length === 1 ? softwareSshIds[0] : null);
        if (chosenSoft) {
          const pem = normalizePemText(chosenSoft.private_key);
          const inspected = inspectPrivateKeyText(pem, chosenSoft.public_key);
          if (inspected) {
            return {
              user,
              authentication: "private_key",
              sourceNamed: true,
              credLabel: credLabel || `Termius SSH ID (${chosenSoft.mode || "Key"})`,
              locator: {
                type: "termius-credential",
                ...storeMeta,
                authKind: "sshid",
                sshIdPubKey: chosenSoft.public_key || null,
                sshIdMode: wantedMode,
              },
              secretDescriptor: {
                kind: "keypair",
                publicFingerprint: inspected.publicFingerprint,
                normalizedPem: inspected.normalizedPem,
                needsPassphrase: inspected.encrypted,
              },
            };
          }
        }
        // Hardware / Secure Enclave / Windows Hello biometric SSH ID key: private key stays in hardware.
        return {
          user,
          authentication: "private_key",
          hardwareUnexportable: true,
          locator: null,
          secretDescriptor: null,
        };
      }

      if (isPresent(cur.ssh_key)) {
        const keyRow = keysIdx.resolve(cur.ssh_key);
        const pem = normalizePemText(keyRow?.private_key);
        const pub = typeof keyRow?.public_key === "string" ? keyRow.public_key.trim() : undefined;
        const pw = typeof keyRow?.passphrase === "string" ? keyRow.passphrase : "";
        const inspected = pem ? inspectPrivateKeyText(pem, pub) : null;
        if (keyRow && inspected) {
          const keyLabel =
            (typeof keyRow.label === "string" && keyRow.label.trim()) || credLabel || "Termius Key";
          return {
            user,
            authentication: "private_key",
            sourceNamed: true,
            credLabel: keyLabel,
            locator: {
              type: "termius-credential",
              ...storeMeta,
              authKind: "keypair",
              keyUid: keyRow._uid,
              identityUid: cur._uid,
            },
            secretDescriptor: {
              kind: "keypair",
              publicFingerprint: inspected.publicFingerprint,
              normalizedPem: inspected.normalizedPem,
              needsPassphrase: Boolean(inspected.encrypted && !pw),
            },
          };
        }
      }

      if (typeof cur.password === "string" && cur.password.length > 0) {
        return {
          user,
          authentication: "password",
          sourceNamed,
          credLabel,
          locator: {
            type: "termius-credential",
            ...storeMeta,
            authKind: "password",
            identityUid: cur._uid,
          },
          secretDescriptor: {
            kind: "password",
            password: cur.password,
          },
        };
      }

      if (
        cur.is_visible === true ||
        (!isIdentityEmpty(cur) && idChain[i + 1]?.is_visible === true)
      ) {
        break;
      }
    }

    return {
      user,
      authentication: "password",
      locator: null,
      secretDescriptor: null,
    };
  }

  function resolveConfigChainForHost(hostRow) {
    const chain = [];
    const hostCfg = configsIdx.resolve(hostRow.ssh_config);
    if (hostCfg) chain.push(hostCfg);
    const groups = groupAncestry(hostRow.group);
    for (const g of groups) {
      const gCfg = configsIdx.resolve(g.ssh_config);
      if (gCfg) chain.push(gCfg);
    }
    return { configChain: chain, groups };
  }

  function findJumpHostRefsForConfigs(configChain) {
    for (const cfg of configChain) {
      const hc = hostChains.find((r) => refsMatch(r.ssh_config, cfg));
      const rawArr =
        hc?.hosts_chain || hc?.hosts || hc?.chain || cfg?.hosts_chain || cfg?.host_chain;
      if (Array.isArray(rawArr) && rawArr.length > 0) {
        return rawArr;
      }
    }
    return [];
  }

  function buildHostRoute(hostRow, configChain, storeMeta, visitedHostUids = new Set()) {
    const warnings = [];
    if (visitedHostUids.size >= 4) {
      return { jumpHosts: [], proxy: null, warnings };
    }
    visitedHostUids.add(hostRow._uid);

    // 1. Check `host_chains` (SSH jump hosts, up to 4 hops).
    const jumpRefs = findJumpHostRefsForConfigs(configChain);
    if (jumpRefs.length > 0) {
      const hops = [];
      for (const jRef of jumpRefs) {
        if (hops.length >= 4) break;
        const jHostRow = hostsIdx.resolve(jRef);
        if (!jHostRow || visitedHostUids.has(jHostRow._uid)) continue;
        const jAddr = normalizePackedIpv4(jHostRow.address);
        if (!isValidEndpointHost(jAddr)) continue;
        const { configChain: jConfigs } = resolveConfigChainForHost(jHostRow);
        const jPortRaw = jConfigs.find((c) => intOrNull(c.port) !== null)?.port;
        const jPort = intOrNull(jPortRaw) || 22;
        const jAuth = resolveEffectiveAuth(jConfigs, storeMeta);
        // Recursively expand nested jump chains if hop itself has a parent chain.
        const parentRoute = buildHostRoute(
          jHostRow,
          jConfigs,
          storeMeta,
          new Set(visitedHostUids),
        );
        for (const w of parentRoute.warnings) {
          if (!warnings.includes(w)) warnings.push(w);
        }
        if (jAuth.hardwareUnexportable && !warnings.includes("hardware_key_unexportable")) {
          warnings.push("hardware_key_unexportable");
        }
        for (const ph of parentRoute.jumpHosts) {
          if (hops.length < 4) hops.push(ph);
        }
        if (hops.length < 4) {
          hops.push({
            host: jAddr,
            port: jPort > 0 && jPort <= 65535 ? jPort : 22,
            user: jAuth.user,
            authentication: jAuth.authentication,
            locator: jAuth.locator,
            secretDescriptor: jAuth.secretDescriptor,
            sourceNamed: Boolean(jAuth.sourceNamed),
            credLabel: jAuth.credLabel,
          });
        }
      }
      if (hops.length > 0) {
        return { jumpHosts: hops, proxy: null, warnings };
      }
    }

    // 2. Check outbound HTTP/SOCKS5 proxy & ProxyCommand.
    let proxy = null;
    const proxyCfg = configChain.find((c) => isPresent(c.proxy));
    if (proxyCfg) {
      const proxyRow = proxiesIdx.resolve(proxyCfg.proxy);
      const pHost = normalizePackedIpv4(proxyRow?.hostname || proxyRow?.host || "");
      if (proxyRow && isValidEndpointHost(pHost)) {
        const rawType = String(proxyRow.type || proxyRow.proxy_type || "SOCKS5").toUpperCase();
        const scheme = rawType.startsWith("HTTP") ? "http" : "socks5";
        const pPort = intOrNull(proxyRow.port) || (scheme === "http" ? 8080 : 1080);
        if (isLoopbackHost(pHost)) warnings.push("loopback_proxy");

        const proxyId = identitiesIdx.resolve(proxyRow.identity);
        const pUser = String(proxyId?.username || proxyRow.username || "").trim();
        const pPass = String(proxyId?.password || proxyRow.password || "");
        const hasCred = Boolean(pPass);
        proxy = {
          url: `${scheme}://${pHost}:${pPort > 0 && pPort <= 65535 ? pPort : 1080}`,
          locator: hasCred
            ? {
                type: "termius-proxy",
                ...storeMeta,
                proxyUid: proxyRow._uid,
                identityUid: proxyId?._uid || null,
              }
            : null,
          secretDescriptor: hasCred ? { kind: "password", password: `${pUser}:${pPass}` } : null,
        };
      }
    }

    const proxyCmdCfg = configChain.find(
      (c) => typeof c.proxycommand === "string" && c.proxycommand.trim(),
    );
    let proxyCommandHint;
    if (proxyCmdCfg) {
      warnings.push("unsupported_proxy_command");
      const firstToken = proxyCmdCfg.proxycommand.trim().split(/\s+/)[0] || "ProxyCommand";
      proxyCommandHint = `Uses unsupported ProxyCommand (${basename(firstToken)})`;
    }

    return { jumpHosts: [], proxy, warnings, proxyCommandHint };
  }

  return {
    hostsIdx,
    identitiesIdx,
    keysIdx,
    proxiesIdx,
    softwareSshIds,
    resolveConfigChainForHost,
    formatGroupPath,
    resolveEffectiveAuth,
    buildHostRoute,
  };
}

// ---------------------------------------------------------------------------
// 7. Public `scanTermius` & Stage-Time `extractTermiusLocatorSecret`
// ---------------------------------------------------------------------------

async function loadDecryptedTermiusStore(store, options, helpers) {
  const records =
    store.kind === "sqlite"
      ? await readTermiusSqliteRecords(store.dir)
      : readTermiusLevelDbRecords(store.dir);
  if (!records || records.length === 0) return null;

  if (options.noUnlock && !options.localKey) {
    return null;
  }

  const candidateKeys = await fetchCandidateLocalKeys({
    localKey: options.localKey,
    keychainServices: options.keychainServices,
    userDataDir: store.userDataDir,
  });
  const chosenKey = selectVerifiedLocalKey(candidateKeys, records);
  if (!chosenKey) return null;

  try {
    const tables = decryptAndDeduplicateTables(records, chosenKey.keyBuf);
    return {
      tables,
      service: chosenKey.service,
      ctx: buildTermiusRelationalContext(tables, helpers),
    };
  } finally {
    for (const k of candidateKeys) {
      if (k.keyBuf !== options.localKey) k.keyBuf.fill(0);
    }
  }
}

export async function scanTermius(options = {}, helpers = {}) {
  const { parseKnownHostsText, isValidEndpointHost } = helpers;
  const stores = discoverTermiusStores(options);
  const items = [];
  const knownHostsEntries = [];
  const seenEndpoints = new Set();

  for (const store of stores) {
    const loaded = await loadDecryptedTermiusStore(store, options, helpers);
    if (!loaded) continue;
    const { tables, service, ctx } = loaded;

    if (parseKnownHostsText && Array.isArray(tables.known_hosts)) {
      const khText = buildNormalizedKnownHostsText(tables.known_hosts);
      if (khText) {
        knownHostsEntries.push(...parseKnownHostsText(khText));
      }
    }

    const storeMeta = {
      storeKind: store.kind,
      storeDir: store.dir,
      userDataDir: store.userDataDir,
      keychainService: service === "injected" ? null : service,
    };

    for (const hostRow of ctx.hostsIdx.rows) {
      // Skip pure Telnet/Serial hosts that have no `ssh_config` and explicit `telnet_config` / `serial_config`.
      if (!hostRow.ssh_config && (hostRow.telnet_config || hostRow.serial_config)) {
        continue;
      }
      const host = normalizePackedIpv4(hostRow.address);
      if (!isValidEndpointHost(host)) continue;

      const { configChain, groups } = ctx.resolveConfigChainForHost(hostRow);
      const rawPort = configChain.find((c) => intOrNull(c.port) !== null)?.port;
      const parsedPort = intOrNull(rawPort) || 22;
      const port = parsedPort > 0 && parsedPort <= 65535 ? parsedPort : 22;

      const auth = ctx.resolveEffectiveAuth(configChain, storeMeta);
      const route = ctx.buildHostRoute(hostRow, configChain, storeMeta);
      const routeWarnings = [...route.warnings];
      if (auth.hardwareUnexportable && !routeWarnings.includes("hardware_key_unexportable")) {
        routeWarnings.push("hardware_key_unexportable");
      }

      const dedupSig = `${store.userDataDir}|${hostRow._uid}`;
      if (seenEndpoints.has(dedupSig)) continue;
      seenEndpoints.add(dedupSig);

      const label = typeof hostRow.label === "string" && hostRow.label.trim() ? hostRow.label.trim() : host;
      const sourceGroup = ctx.formatGroupPath(groups);

      items.push({
        source: "termius",
        sourceName: label,
        sourceGroup,
        host,
        port,
        user: auth.user,
        authentication: auth.authentication,
        locator: auth.locator,
        secretDescriptor: auth.secretDescriptor,
        sourceNamed: Boolean(auth.sourceNamed),
        credLabel: auth.credLabel,
        jumpHosts: route.jumpHosts,
        proxy: route.proxy,
        routeWarnings,
        proxyCommandHint: route.proxyCommandHint,
      });
    }
  }

  return { items, knownHostsEntries };
}

/**
 * Re-extract a single staged Termius credential or proxy secret on demand during `veilway onboard stage`.
 * `stageCache` (a `Map`) caches the decoded in-memory store per `storeDir` for the duration of one `stage` run.
 */
export async function extractTermiusLocatorSecret(locator, helpers, options = {}, stageCache = new Map()) {
  if (!locator?.storeDir || !existsSync(locator.storeDir)) return null;
  const cacheKey = `${locator.storeKind}:${locator.storeDir}`;
  let loaded = stageCache.get(cacheKey);
  if (loaded === undefined) {
    loaded = await loadDecryptedTermiusStore(
      {
        kind: locator.storeKind || "leveldb",
        dir: locator.storeDir,
        userDataDir: locator.userDataDir || locator.storeDir,
      },
      {
        localKey: options.localKey,
        keychainServices: locator.keychainService ? [locator.keychainService] : undefined,
      },
      helpers,
    );
    stageCache.set(cacheKey, loaded || null);
  }
  if (!loaded) return null;

  const { ctx } = loaded;
  if (locator.type === "termius-proxy") {
    const proxyRow = ctx.proxiesIdx.byUid.get(locator.proxyUid);
    const idRow = locator.identityUid ? ctx.identitiesIdx.byUid.get(locator.identityUid) : null;
    const pUser = String(idRow?.username || proxyRow?.username || "").trim();
    const pPass = String(idRow?.password || proxyRow?.password || "");
    if (!pPass) return null;
    return {
      type: "password",
      ...(pUser ? { username: pUser } : {}),
      password: pPass,
    };
  }

  if (locator.type === "termius-credential") {
    if (locator.authKind === "password") {
      const idRow = ctx.identitiesIdx.byUid.get(locator.identityUid);
      const pw = typeof idRow?.password === "string" ? idRow.password : "";
      if (!pw) return null;
      const u = typeof idRow?.username === "string" ? idRow.username.trim() : "";
      return {
        type: "password",
        ...(u ? { username: u } : {}),
        password: pw,
      };
    }

    if (locator.authKind === "keypair") {
      const keyRow = ctx.keysIdx.byUid.get(locator.keyUid);
      const pem = normalizePemText(keyRow?.private_key);
      if (!pem) return null;
      const pub = typeof keyRow?.public_key === "string" && keyRow.public_key.trim() ? keyRow.public_key.trim() : undefined;
      const pw = typeof keyRow?.passphrase === "string" && keyRow.passphrase ? keyRow.passphrase : undefined;
      return {
        type: "keypair",
        private_key: pem,
        ...(pw ? { passphrase: pw } : {}),
        ...(pub ? { public_key: pub } : {}),
      };
    }

    if (locator.authKind === "sshid") {
      const hit =
        ctx.softwareSshIds.find((k) => locator.sshIdPubKey && k.public_key === locator.sshIdPubKey) ||
        ctx.softwareSshIds.find((k) => !locator.sshIdMode || k.mode === locator.sshIdMode);
      const pem = normalizePemText(hit?.private_key);
      if (!pem) return null;
      return {
        type: "keypair",
        private_key: pem,
        ...(hit.public_key ? { public_key: hit.public_key } : {}),
      };
    }
  }

  return null;
}
