import { generateKeyPairSync, createECDH } from "node:crypto";

const LEGACY_MODULUS = 1024;

function rsaKeys(modulusLength: number) {
  return generateKeyPairSync("rsa", { modulusLength });
}

const signingKey = (bits: number) =>
  crypto.subtle.generateKey({ name: "RSA-PSS", modulusLength: bits, publicExponent: E, hash: "SHA-256" }, true, ["sign"]);

function agreement(curve: string) {
  return createECDH(curve);
}

function partnerKeys(bits: number) {
  // Two levels deep: not followed.
  return rsaKeys(bits);
}

rsaKeys(LEGACY_MODULUS);
signingKey(2048);
agreement("secp256k1");
partnerKeys(512);
const usage = `rsaKeys(512) is only for tests`; // rsaKeys(768)
