// @part Q1 fixes | author: fixer-01
/**
 * @fix Q1-3 | author: fixer-01
 * Signed `apo_cid` client cookie. Edge-runtime safe: a small synchronous SHA-256 / HMAC (the middleware is
 * synchronous and WebCrypto's HMAC is not), Web Crypto only for randomness, no node:* imports.
 *
 * Cookie value: `<id>.<mac>` where `id` is 22 random base64url characters and `mac` is the first 16 bytes of
 * HMAC-SHA256(secret, "apo_cid:" + id), base64url. Only a cookie this process (or any process sharing
 * SESSION_SECRET) issued verifies, so a client cannot mint fresh rate-limit identities by rotating cookie values:
 * a missing, forged or stale cookie is simply "anonymous" and falls into the shared anonymous bucket.
 *
 * The secret is SESSION_SECRET (at least 16 characters) when set, otherwise 32 random bytes generated once per process
 * (cookies then stop verifying after a restart, which only costs a new session cookie).
 */

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr = (x: number, n: number): number => (x >>> n) | (x << (32 - n));

/** SHA-256 of `data` (32 bytes). */
export function sha256(data: Uint8Array): Uint8Array {
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const padded = new Uint8Array(Math.ceil((data.length + 9) / 64) * 64);
  padded.set(data);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, Math.floor((data.length * 8) / 2 ** 32));
  view.setUint32(padded.length - 4, (data.length * 8) >>> 0);
  const w = new Uint32Array(64);
  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(offset + i * 4);
    for (let i = 16; i < 64; i += 1) {
      const a = w[i - 15] as number;
      const b = w[i - 2] as number;
      const s0 = rotr(a, 7) ^ rotr(a, 18) ^ (a >>> 3);
      const s1 = rotr(b, 17) ^ rotr(b, 19) ^ (b >>> 10);
      w[i] = ((w[i - 16] as number) + s0 + (w[i - 7] as number) + s1) >>> 0;
    }
    let a = h[0] as number;
    let b = h[1] as number;
    let c = h[2] as number;
    let d = h[3] as number;
    let e = h[4] as number;
    let f = h[5] as number;
    let g = h[6] as number;
    let hh = h[7] as number;
    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + s1 + ch + (K[i] as number) + (w[i] as number)) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) >>> 0;
      hh = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    const next = [a, b, c, d, e, f, g, hh];
    for (let i = 0; i < 8; i += 1) h[i] = ((h[i] as number) + (next[i] as number)) >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) outView.setUint32(i * 4, h[i] as number);
  return out;
}

/** HMAC-SHA256 (RFC 2104). */
export function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  const block = key.length > 64 ? sha256(key) : key;
  const ipad = new Uint8Array(64 + message.length);
  const opad = new Uint8Array(96);
  for (let i = 0; i < 64; i += 1) {
    const k = block[i] ?? 0;
    ipad[i] = k ^ 0x36;
    opad[i] = k ^ 0x5c;
  }
  ipad.set(message, 64);
  opad.set(sha256(ipad), 64);
  return sha256(opad);
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const encoder = new TextEncoder();
const PART_PATTERN = /^[A-Za-z0-9_-]{22}$/;
const MIN_SECRET_LENGTH = 16;
const COOKIE_LENGTH = 45;

let processSecret: Uint8Array | undefined;

/**
 * @fix F1-5 | author: fixer-01
 * A human-readable problem with a configured SESSION_SECRET, or null. A value shorter than the minimum is IGNORED by
 * `cookieSecret` (a random per-process key is used instead), so it must be reported rather than looking like success.
 */
export function sessionSecretProblem(configured: string | undefined): string | null {
  const value = configured?.trim();
  if (!value || value.length >= MIN_SECRET_LENGTH) return null;
  return (
    `SESSION_SECRET is set but shorter than ${MIN_SECRET_LENGTH} characters, so it is IGNORED: the rate-limit cookie is signed ` +
    "with a random per-process key and every client gets a new cookie after a restart. Use a longer random value."
  );
}

/** The signing key: SESSION_SECRET when it is long enough, else a per-process random key. */
export function cookieSecret(configured?: string | undefined): Uint8Array {
  const value = configured?.trim();
  if (value && value.length >= MIN_SECRET_LENGTH) return encoder.encode(value);
  if (!processSecret) {
    processSecret = new Uint8Array(32);
    crypto.getRandomValues(processSecret);
  }
  return processSecret;
}

function mac(id: string, secret: Uint8Array): string {
  return base64Url(hmacSha256(secret, encoder.encode(`apo_cid:${id}`)).slice(0, 16));
}

/** `<id>.<mac>` for a freshly generated client id. */
export function signClientId(id: string, secret: Uint8Array): string {
  return `${id}.${mac(id, secret)}`;
}

/** The client id inside a validly signed cookie value, else undefined (missing, malformed, forged or stale). */
export function verifyClientCookie(value: string | undefined, secret: Uint8Array): string | undefined {
  if (typeof value !== "string" || value.length !== COOKIE_LENGTH || value.indexOf(".") !== 22) return undefined;
  const id = value.slice(0, 22);
  const given = value.slice(23);
  if (!PART_PATTERN.test(id) || !PART_PATTERN.test(given)) return undefined;
  const expected = mac(id, secret);
  let diff = 0;
  for (let i = 0; i < expected.length; i += 1) diff |= expected.charCodeAt(i) ^ given.charCodeAt(i);
  return diff === 0 ? id : undefined;
}

/** Tests only: forget the per-process secret. */
export function resetCookieSecretForTests(): void {
  processSecret = undefined;
}
