// WebCrypto algorithm objects, formatted the way real code formats them.
const LEGACY_MODULUS = 1024;
const SIGNING_CURVE = "P-384";

export async function legacySigningKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: LEGACY_MODULUS,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-1",
    },
    false,
    ["sign", "verify"],
  );
}

export async function agreementKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}

export async function verifier(jwk: JsonWebKey): Promise<CryptoKey> {
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: SIGNING_CURVE }, false, ["verify"]);
}

export const wrapping = {
  name: "RSA-OAEP",
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
};

export function checksum(data: BufferSource): Promise<ArrayBuffer> {
  return crypto.subtle.digest("SHA-1", data);
}

// Names in strings, template literals, regular expressions and comments are not findings.
export const help = "crypto.subtle.digest('SHA-1', x) is for legacy checksums only";
export const example = `{ name: "RSA-PSS", modulusLength: 1024 }`;
export const pattern = /name: "RSA-PSS"/;
export const sha = crypto.subtle.digest("SHA-384", new Uint8Array(0)); // was crypto.subtle.digest("SHA-1", ...)
