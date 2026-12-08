import * as jose from "jose";
import jwt from "jsonwebtoken";

const ALG = "RS256";

export async function issue(payload) {
  const { privateKey } = await jose.generateKeyPair("ES256");
  return new jose.SignJWT(payload)
    .setIssuedAt()
    .setProtectedHeader({ alg: ALG })
    .sign(privateKey);
}

export function legacyToken(payload, secret) {
  return jwt.sign(payload, secret, {
    algorithm: "HS256",
    expiresIn: "1h",
  });
}

export async function partnerKey(pem) {
  return jose.importSPKI(pem, "PS384");
}

export const docs = `jwt.sign(p, k, { algorithm: "none" }) and { alg: "RS256" }`;
