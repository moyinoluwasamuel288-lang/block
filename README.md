# Block

A research prototype for the final-year project *"Investigating a Hybrid
Ledger-Based Approach to Verifiable Electronic Voting for Small- and
Medium-Scale Elections."*

This is **not** a full distributed-ledger deployment (see Chapter 4 of the
project write-up for why that isn't a feasible method at this scope). It is a
normal small Node.js web app with **one deliberately-designed extra layer**:
a hash-linked, digitally-signed block structure that gives tamper-evidence
and independent verifiability without requiring real multi-node consensus or
voter-held cryptographic keys.

## What's actually implemented

- **Election creation** — title, description, candidates.
- **Voter registration** — bulk labels in, single-use voting links out.
- **Authentication** — OTP-based (simulated: the code is returned directly
  in the API response and shown on screen, labeled `DEMO_MODE`, since there's
  no SMS/email provider wired up. In a real deployment this would go out via
  SMS/email and never appear in the response.)
- **Identity/vote separation** — OTP verification issues a single-use
  session token that is *not* linked back to the voter's identity in the
  votes table. This is the "blind token" pattern described in the write-up.
- **Client-side vote encryption** — the browser encrypts the candidate
  choice with the election's RSA-OAEP public key (Web Crypto API) *before*
  it's sent. The server only ever receives ciphertext, and only decrypts at
  tally time using the private key it holds server-side.
- **The ledger** (`server/ledger.js`) — an admin manually "seals" the
  current batch of unsealed votes into a block: a Merkle root of the batch's
  vote-ciphertext hashes, linked to the previous block's hash, timestamped,
  and signed with an Ed25519 key. Verifying the chain recomputes all of this
  from the *current* data on disk and checks it still matches what each
  block committed to at seal time.
- **Receipt lookup** — a voter can paste their receipt code (returned right
  after voting) into the verify page and get a status: not found / pending
  (cast, not yet sealed) / sealed-and-verified / sealed-but-failing. This
  checks the specific block their vote's ciphertext hash belongs to, without
  ever revealing which candidate they chose.
- **Tamper simulation** — an admin-only demo control that directly edits a
  sealed vote's stored ciphertext (bypassing the normal voting flow
  entirely), so you can show, live, that the verify page catches it.

## What's explicitly simplified (and should be stated as such in your defense)

- **Single server-held decryption key**, not threshold decryption across a
  quorum of key-holders. A real deployment would split trust here; this
  prototype uses one key so the tally step is demonstrable without building
  a multi-party decryption ceremony.
- **One ledger signing key per process**, standing in for what would be
  separate signing keys per independent node (creator / observer / auditor)
  in a real permissioned deployment.
- **JSON-file datastore**, not a production database — fine for a
  single-demo prototype, not for concurrent real-world use.
- **OTP delivery is simulated** — no real SMS/email integration.
- **Coercion/vote-selling is out of scope** — as discussed in the
  write-up, no electronic voting architecture solves this when the voting
  device is outside institutional control.

## Running it

```
cd block
npm install
npm start
```

Then open `http://localhost:4000`.

### Suggested demo flow

1. On the homepage, create an election with 2–4 candidates.
2. On the **Manage** page, paste a few voter labels and generate voting
   links.
3. Open a voting link, request the code (shown directly — demo mode), enter
   it, cast a vote. Click through to check the receipt — it'll show
   **pending** since nothing's sealed yet.
4. Back on **Manage**, click **Seal current batch into a block**.
5. Recheck that same receipt — it now shows **sealed and verified**, with
   the specific block it's committed in.
6. Repeat voting + sealing a couple more times to build up a short chain.
7. Open **Verify chain** — click **Run full verification** to show every
   block passing.
8. Go back to **Manage**, click **⚠ Simulate tamper**, then return to
   **Verify chain** and re-run verification — the affected block will show
   `tamper detected` with the specific failed check listed.
9. Close the election and check the **Results** page.

## File structure

```
block/
  server/
    index.js           API routes
    ledger.js           the hash-chain / Merkle / signing logic
    crypto-helpers.js   per-election RSA keypair + decryption
    store.js            JSON-file datastore
  public/
    index.html           create/list elections
    admin.html            register voters, seal blocks, close, tamper demo
    vote.html             voter journey (OTP + encrypted ballot)
    verify.html            the chain visualization + verification
    results.html           published tally
    app.js / styles.css
  data/                    generated at runtime (db.json, keys.json)
```
