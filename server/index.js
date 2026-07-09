const express = require("express");
const path = require("path");
const crypto = require("crypto");

const { db, keys, persist, persistKeys } = require("./store");
const ledger = require("./ledger");
const cryptoHelpers = require("./crypto-helpers");

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, "..", "public")));

const PORT = process.env.PORT || 4000;

// ---------------------------------------------------------------------------
// Elections
// ---------------------------------------------------------------------------

app.post("/api/elections", (req, res) => {
  const { title, description, candidates } = req.body;
  if (!title || !Array.isArray(candidates) || candidates.length < 2) {
    return res.status(400).json({ error: "Title and at least 2 candidates are required." });
  }

  const id = crypto.randomUUID();
  const keyPair = cryptoHelpers.generateElectionKeyPair();
  keys[id] = { publicKeyPem: keyPair.publicKeyPem, privateKeyPem: keyPair.privateKeyPem };
  persistKeys();

  db.elections[id] = {
    id,
    title,
    description: description || "",
    status: "open", // open -> closed
    createdAt: new Date().toISOString(),
    candidates: candidates.map((c) => ({ id: crypto.randomUUID(), name: c.name, bio: c.bio || "" })),
    publicKeyDerBase64: keyPair.publicKeyDerBase64,
  };
  db.votes[id] = [];
  db.chain[id] = [];
  persist();

  res.json({ election: db.elections[id] });
});

app.get("/api/elections", (req, res) => {
  const list = Object.values(db.elections).map((e) => ({
    id: e.id,
    title: e.title,
    status: e.status,
    createdAt: e.createdAt,
    candidateCount: e.candidates.length,
    voteCount: (db.votes[e.id] || []).length,
  }));
  res.json({ elections: list });
});

app.get("/api/elections/:id", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  res.json({ election });
});

// ---------------------------------------------------------------------------
// Voter registration
// ---------------------------------------------------------------------------

app.post("/api/elections/:id/voters", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  const { labels } = req.body; // array of names/emails/matric numbers
  if (!Array.isArray(labels) || labels.length === 0) {
    return res.status(400).json({ error: "Provide at least one voter label." });
  }

  const created = labels.map((label) => {
    const voterToken = cryptoHelpers.randomToken();
    db.voters[voterToken] = {
      voterToken,
      electionId: election.id,
      label,
      hasVoted: false,
      otp: null,
      otpExpiresAt: null,
    };
    return { label, voterToken, votingLink: `/vote.html?token=${voterToken}` };
  });
  persist();

  res.json({ voters: created });
});

// ---------------------------------------------------------------------------
// Authentication (simulated OTP — see README for what this stands in for)
// ---------------------------------------------------------------------------

app.post("/api/auth/request-otp", (req, res) => {
  const { voterToken } = req.body;
  const voter = db.voters[voterToken];
  if (!voter) return res.status(404).json({ error: "Invalid voting link." });
  if (voter.hasVoted) return res.status(403).json({ error: "This voter has already voted." });

  const otp = cryptoHelpers.randomOtp();
  voter.otp = otp;
  voter.otpExpiresAt = Date.now() + 5 * 60 * 1000;
  persist();

  // DEMO_MODE: in a real deployment this would be sent via SMS/email, never
  // returned in the API response. It's returned here only so the prototype
  // is demonstrable without SMS/email infrastructure.
  res.json({ demoOtp: otp, note: "DEMO_MODE: OTP returned directly, would be sent via SMS/email in production." });
});

app.post("/api/auth/verify-otp", (req, res) => {
  const { voterToken, otp } = req.body;
  const voter = db.voters[voterToken];
  if (!voter) return res.status(404).json({ error: "Invalid voting link." });
  if (voter.hasVoted) return res.status(403).json({ error: "This voter has already voted." });
  if (!voter.otp || voter.otp !== otp || Date.now() > voter.otpExpiresAt) {
    return res.status(401).json({ error: "Invalid or expired code." });
  }

  // Issue a single-use voting session token, deliberately NOT linked back to
  // the voter's identity in the votes table — this is the identity/vote
  // separation ("blind token") the write-up describes.
  const sessionToken = cryptoHelpers.randomToken();
  db.sessions[sessionToken] = {
    sessionToken,
    electionId: voter.electionId,
    voterToken,
    used: false,
    createdAt: Date.now(),
  };
  voter.otp = null; // burn the OTP
  persist();

  res.json({ sessionToken, electionId: voter.electionId });
});

// ---------------------------------------------------------------------------
// Voting
// ---------------------------------------------------------------------------

app.post("/api/elections/:id/vote", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  if (election.status !== "open") return res.status(403).json({ error: "This election is closed." });

  const { sessionToken, ciphertext } = req.body;
  const session = db.sessions[sessionToken];
  if (!session || session.electionId !== election.id) {
    return res.status(401).json({ error: "Invalid voting session." });
  }
  if (session.used) return res.status(403).json({ error: "This voting session has already been used." });

  session.used = true;
  const voter = db.voters[session.voterToken];
  if (voter) voter.hasVoted = true;

  const vote = {
    id: crypto.randomUUID(),
    ciphertext, // base64 RSA-OAEP ciphertext — server never sees plaintext here
    sealed: false,
    submittedAt: new Date().toISOString(),
  };
  db.votes[election.id].push(vote);
  persist();

  res.json({ receipt: vote.id });
});

// ---------------------------------------------------------------------------
// Ledger: seal a batch of unsealed votes into a new block
// ---------------------------------------------------------------------------

app.post("/api/elections/:id/seal-batch", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });

  const unsealed = db.votes[election.id].filter((v) => !v.sealed);
  if (unsealed.length === 0) {
    return res.status(400).json({ error: "No unsealed votes to seal into a block." });
  }

  const chain = db.chain[election.id];
  const block = ledger.createBlock(chain, unsealed);
  unsealed.forEach((v) => (v.sealed = true));
  chain.push(block);
  persist();

  res.json({ block });
});

// ---------------------------------------------------------------------------
// Chain retrieval + verification
// ---------------------------------------------------------------------------

app.get("/api/elections/:id/chain", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  res.json({ chain: db.chain[election.id], ledgerPublicKeyPem: ledger.ledgerPublicKeyPem() });
});

app.get("/api/elections/:id/verify", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  const report = ledger.verifyChain(db.chain[election.id], db.votes[election.id]);
  res.json({ report });
});

// Look up a single vote by its receipt (vote id) and report its status:
// not found / pending (cast but not yet sealed into a block) / sealed (with
// the block it's in, and that block's individual verification result).
// This is deliberately scoped to ONE vote's ciphertext hash membership in a
// block's Merkle batch — it never reveals which candidate the vote was for.
app.get("/api/elections/:id/receipt/:voteId", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  const { voteId } = req.params;

  const vote = (db.votes[election.id] || []).find((v) => v.id === voteId);
  if (!vote) {
    return res.json({ status: "not_found" });
  }
  if (!vote.sealed) {
    return res.json({ status: "pending", submittedAt: vote.submittedAt });
  }

  const chain = db.chain[election.id];
  const block = chain.find((b) => b.voteIds.includes(voteId));
  if (!block) {
    // Sealed flag set but no block references it — shouldn't happen, but
    // surface it plainly rather than silently treating it as fine.
    return res.json({ status: "inconsistent" });
  }

  const report = ledger.verifyChain(chain, db.votes[election.id]);
  const blockReport = report.blocks.find((b) => b.index === block.index);

  res.json({
    status: "sealed",
    blockIndex: block.index,
    blockTimestamp: block.timestamp,
    blockVerified: blockReport.ok,
    checks: blockReport.checks,
  });
});

// ---------------------------------------------------------------------------
// Close election + tally
// ---------------------------------------------------------------------------

app.post("/api/elections/:id/close", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  if (election.status === "closed") return res.status(400).json({ error: "Already closed." });

  // Seal any remaining unsealed votes first.
  const unsealed = db.votes[election.id].filter((v) => !v.sealed);
  if (unsealed.length > 0) {
    const block = ledger.createBlock(db.chain[election.id], unsealed);
    unsealed.forEach((v) => (v.sealed = true));
    db.chain[election.id].push(block);
  }

  const { privateKeyPem } = keys[election.id];
  const tally = {};
  election.candidates.forEach((c) => (tally[c.id] = 0));

  const failures = [];
  for (const vote of db.votes[election.id]) {
    try {
      const candidateId = cryptoHelpers.decryptVote(privateKeyPem, vote.ciphertext);
      if (tally[candidateId] !== undefined) tally[candidateId] += 1;
    } catch (e) {
      failures.push(vote.id);
    }
  }

  election.status = "closed";
  db.results[election.id] = {
    tally,
    failures,
    publishedAt: new Date().toISOString(),
    totalVotes: db.votes[election.id].length,
  };
  persist();

  res.json({ results: db.results[election.id] });
});

app.get("/api/elections/:id/results", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  const result = db.results[election.id];
  if (!result) return res.status(404).json({ error: "Results not published yet." });
  res.json({ election, result });
});

// ---------------------------------------------------------------------------
// DEMO ONLY: tamper simulation, to demonstrate detection at defense/demo time
// ---------------------------------------------------------------------------

app.post("/api/elections/:id/simulate-tamper", (req, res) => {
  const election = db.elections[req.params.id];
  if (!election) return res.status(404).json({ error: "Election not found." });
  const votes = db.votes[election.id];
  if (votes.length === 0) return res.status(400).json({ error: "No votes to tamper with." });

  // Flip a single character in a random sealed vote's ciphertext.
  const target = votes[Math.floor(Math.random() * votes.length)];
  const chars = target.ciphertext.split("");
  const i = Math.floor(Math.random() * chars.length);
  chars[i] = chars[i] === "A" ? "B" : "A";
  target.ciphertext = chars.join("");
  persist();

  res.json({ tamperedVoteId: target.id, note: "A sealed vote's stored ciphertext was altered directly in the datastore, bypassing the normal voting flow." });
});

app.listen(PORT, () => {
  console.log(`Block server running at http://localhost:${PORT}`);
});
