// @part A2 Net primitives and findings types | author: writer-A2
// Test-only: builds a short-lived self-signed ECDSA P-256 certificate in memory (hand-rolled DER), so TLS tests need
// neither a committed private key nor an external openssl binary.
import { generateKeyPairSync, sign } from "node:crypto";

const len = (n: number): Buffer => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 0xff]));
const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};
const seq = (...p: Buffer[]): Buffer => tlv(0x30, ...p);
const oid = (...bytes: number[]): Buffer => tlv(0x06, Buffer.from(bytes));
const utcTime = (d: Date): Buffer => tlv(0x17, Buffer.from(`${d.toISOString().slice(2, 19).replace(/[-:T]/g, "")}Z`));

const ECDSA_SHA256 = (): Buffer => seq(oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02));
const name = (cn: string): Buffer => seq(tlv(0x31, seq(oid(0x55, 0x04, 0x03), tlv(0x0c, Buffer.from(cn)))));

const pem = (label: string, der: Buffer): string => `-----BEGIN ${label}-----\n${(der.toString("base64").match(/.{1,64}/g) ?? []).join("\n")}\n-----END ${label}-----\n`;

export interface SelfSigned {
  key: string;
  cert: string;
}

/** Certificate valid for `dnsNames` (first one is also the CN) from yesterday until a year from now. */
export function makeSelfSignedCert(dnsNames: readonly string[]): SelfSigned {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const day = 86_400_000;
  const san = seq(oid(0x55, 0x1d, 0x11), tlv(0x04, seq(...dnsNames.map((n) => tlv(0x82, Buffer.from(n))))));
  const basic = seq(oid(0x55, 0x1d, 0x13), tlv(0x01, Buffer.from([0xff])), tlv(0x04, seq(tlv(0x01, Buffer.from([0xff])))));
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, Buffer.from([1])),
    ECDSA_SHA256(),
    name(dnsNames[0] ?? "localhost"),
    seq(utcTime(new Date(Date.now() - day)), utcTime(new Date(Date.now() + 365 * day))),
    name(dnsNames[0] ?? "localhost"),
    publicKey.export({ type: "spki", format: "der" }),
    tlv(0xa3, seq(san, basic)),
  );
  const signature = sign("sha256", tbs, privateKey);
  const cert = seq(tbs, ECDSA_SHA256(), tlv(0x03, Buffer.from([0]), signature));
  return { key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), cert: pem("CERTIFICATE", cert) };
}
