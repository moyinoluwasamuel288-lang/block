// ledger.js
//
// This is the core research artifact of the project: a hash-linked,
// digitally-signed block structure that gives tamper-evidence and
// independent verifiability WITHOUT requiring real multi-node consensus.
//
// Each block commits to a Merkle root of a batch of votes. Verifying the
// chain means: (1) recomputing each block's own hash from its stored fields
// and checking it matches, (2) checking each block's previousHash matches
// the prior block's hash, (3) checking the signature over each block was
// produced by the ledger's signing key, and (4) recomputing the Merkle root
// from the CURRENT vote data on disk and checking it still matches what the
// block committed to at seal-time. Step (4) is what catches someone editing
// a vote after the fact — the chain's own internal hashes can look perfectly
// self-consistent while still disagreeing with the underlying data.

const crypto = require("crypto");

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
}

// Build a Merkle root from an array of hex leaf hashes.
function merkleRoot(leafHashes) {
  if (leafHashes.length === 0) return sha256Hex("EMPTY_BATCH");
  let level = [...leafHashes];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i]; // duplicate last if odd
      next.push(sha256Hex(left + right));
    }
    level = next;
  }
  return level[0];
}

// One global ledger signing keypair per server process (Ed25519).
// In a real multi-institution deployment this would be one keypair PER NODE
// (creator / observer / auditor), each independently signing. Here, a single
// keypair simulates that signing step so the concept is demonstrable locally.
let signingKeyPair = null;
function getSigningKeyPair() {
  if (!signingKeyPair) {
    signingKeyPair = crypto.generateKeyPairSync("ed25519");
  }
  return signingKeyPair;
}

function ledgerPublicKeyPem() {
  return getSigningKeyPair().publicKey.export({ type: "spki", format: "pem" });
}

function signBlockHash(hashHex) {
  const { privateKey } = getSigningKeyPair();
  const sig = crypto.sign(null, Buffer.from(hashHex, "hex"), privateKey);
  return sig.toString("base64");
}

function verifyBlockSignature(hashHex, signatureB64, publicKeyPem) {
  const publicKey = crypto.createPublicKey(publicKeyPem);
  return crypto.verify(
    null,
    Buffer.from(hashHex, "hex"),
    publicKey,
    Buffer.from(signatureB64, "base64")
  );
}

// Create the next block for an election, given the current chain and the
// batch of votes being sealed into it.
function createBlock(chain, voteBatch) {
  const previousHash = chain.length > 0 ? chain[chain.length - 1].hash : sha256Hex("GENESIS");
  const index = chain.length;
  const timestamp = new Date().toISOString();
  const leafHashes = voteBatch.map((v) => sha256Hex(v.ciphertext));
  const root = merkleRoot(leafHashes);
  const voteCount = voteBatch.length;

  const hash = sha256Hex(`${index}|${timestamp}|${previousHash}|${root}|${voteCount}`);
  const signature = signBlockHash(hash);

  return {
    index,
    timestamp,
    previousHash,
    merkleRoot: root,
    voteCount,
    voteIds: voteBatch.map((v) => v.id),
    hash,
    signature,
  };
}

// Full chain verification against the CURRENT vote data (votesForElection),
// so tampering with stored ciphertext after sealing is detectable.
function verifyChain(chain, votesForElection) {
  const publicKeyPem = ledgerPublicKeyPem();
  const report = { valid: true, blocks: [] };

  let previousHash = sha256Hex("GENESIS");

  for (const block of chain) {
    const blockReport = { index: block.index, checks: {} };

    // 1. Recompute this block's own hash from its stored fields.
    const recomputedHash = sha256Hex(
      `${block.index}|${block.timestamp}|${block.previousHash}|${block.merkleRoot}|${block.voteCount}`
    );
    blockReport.checks.selfHashIntact = recomputedHash === block.hash;

    // 2. Check the link to the previous block.
    blockReport.checks.previousHashLinked = block.previousHash === previousHash;

    // 3. Verify the signature.
    blockReport.checks.signatureValid = verifyBlockSignature(block.hash, block.signature, publicKeyPem);

    // 4. Recompute the Merkle root from CURRENT vote data and compare.
    const currentBatchVotes = votesForElection.filter((v) => block.voteIds.includes(v.id));
    const currentLeafHashes = block.voteIds.map((id) => {
      const v = currentBatchVotes.find((x) => x.id === id);
      return v ? sha256Hex(v.ciphertext) : sha256Hex("MISSING_VOTE:" + id);
    });
    const currentRoot = merkleRoot(currentLeafHashes);
    blockReport.checks.dataMatchesCommittedRoot = currentRoot === block.merkleRoot;

    blockReport.ok = Object.values(blockReport.checks).every(Boolean);
    if (!blockReport.ok) report.valid = false;

    report.blocks.push(blockReport);
    previousHash = block.hash;
  }

  return report;
}

module.exports = {
  sha256Hex,
  merkleRoot,
  createBlock,
  verifyChain,
  ledgerPublicKeyPem,
};
