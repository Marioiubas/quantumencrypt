const forge = require("node-forge");
const crypto = require("crypto");

const KEY_BITS = 1024;

function legacyKeyPair() {
  return forge.pki.rsa.generateKeyPair({
    bits: KEY_BITS,
    e: 0x10001,
  });
}

function md5Digest(text) {
  const md = forge.md.md5.create();
  md.update(text);
  return md.digest().toHex();
}

const modulusLength = 1536;
function nodeKeyPair() {
  return crypto.generateKeyPairSync("rsa", { modulusLength });
}

const legacy = null; /* forge.md.sha1.create() was used before 2023 */
const usage = "forge.pki.rsa.generateKeyPair({ bits: 512 })";

module.exports = { legacy, legacyKeyPair, md5Digest, nodeKeyPair, usage };
