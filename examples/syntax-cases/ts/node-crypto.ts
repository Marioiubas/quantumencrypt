import { createCipheriv, createECDH, createHash, createSign, generateKeyPairSync, randomBytes } from "node:crypto";

const RSA_BITS = 1024;
const CURVE = "secp256k1" as const;
const CIPHER = "des-ede3-cbc";
const DIGEST = "md5";

export function legacyKeys() {
  return generateKeyPairSync("rsa", {
    modulusLength: RSA_BITS,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

export function curveKeys() {
  return generateKeyPairSync("ec", { namedCurve: "P-256" });
}

export function signer() {
  return createSign(
    "RSA-SHA1",
  );
}

export function legacyCipher(key: Buffer) {
  return createCipheriv(CIPHER, key, randomBytes(8));
}

export function wallet() {
  return createECDH(CURVE);
}

export function fingerprint(data: string): string {
  return createHash("sha1")
    .update(data)
    .digest("hex");
}

export function keyedFingerprint(id: string): string {
  return `${createHash("md5").update(id).digest("hex")}`;
}

// A name bound twice, reassigned, or used as a parameter is never resolved.
let mode = "aes-128-ecb";
mode = process.env.CIPHER_MODE ?? "aes-256-gcm";
export const cipherFor = (key: Buffer, iv: Buffer) => createCipheriv(mode, key, iv);
export function hashWith(DIGEST: string, data: string) {
  return createHash(DIGEST).update(data).digest("hex");
}

// createHash("md5") was replaced in 2024.
export const note = "createSign('RSA-SHA1') is gone"; // generateKeyPairSync("dsa", {})
