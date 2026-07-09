// crypto-helpers.js
//
// Per-election RSA-OAEP keypair used for vote encryption.
// The voter's browser encrypts the ballot with the PUBLIC key using the
// Web Crypto API (client-side, before the vote ever leaves the device).
// The server holds the PRIVATE key and only uses it at tally time.
//
// Simplification acknowledged in the write-up: a real deployment would use
// threshold decryption across a quorum of key-holders so no single party
// (including the server operator) can decrypt individual votes alone. A
// single server-held key is a stated, deliberate simplification for this
// prototype's scope, not an oversight.

const crypto = require("crypto");

function generateElectionKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }),
    publicKeyDerBase64: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
  };
}

function decryptVote(privateKeyPem, ciphertextBase64) {
  const buffer = Buffer.from(ciphertextBase64, "base64");
  const decrypted = crypto.privateDecrypt(
    {
      key: privateKeyPem,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    buffer
  );
  return decrypted.toString("utf-8");
}

function randomToken(bytes = 16) {
  return crypto.randomBytes(bytes).toString("hex");
}

function randomOtp() {
  return String(crypto.randomInt(100000, 999999));
}

module.exports = { generateElectionKeyPair, decryptVote, randomToken, randomOtp };
