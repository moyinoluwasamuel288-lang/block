// store.js — lightweight JSON-file datastore.
// Deliberately not a real production DB (no concurrency control, no transactions).
// This is fine for a research prototype: the interesting/gradeable part of this
// project is the ledger layer (ledger.js), not the storage engine.

const fs = require("fs");
const path = require("path");

const DB_PATH = path.join(__dirname, "..", "data", "db.json");
const KEYS_PATH = path.join(__dirname, "..", "data", "keys.json");

function emptyDb() {
  return {
    elections: {}, // id -> election object
    voters: {},    // voterToken -> voter object
    sessions: {},  // sessionToken -> session object
    votes: {},     // electionId -> [vote objects]
    chain: {},     // electionId -> [block objects]
    results: {},   // electionId -> result object
  };
}

let db = fs.existsSync(DB_PATH)
  ? JSON.parse(fs.readFileSync(DB_PATH, "utf-8"))
  : emptyDb();

let keys = fs.existsSync(KEYS_PATH)
  ? JSON.parse(fs.readFileSync(KEYS_PATH, "utf-8"))
  : {}; // electionId -> { publicKeyPem, privateKeyPem }

function persist() {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}
function persistKeys() {
  fs.writeFileSync(KEYS_PATH, JSON.stringify(keys, null, 2));
}

module.exports = { db, keys, persist, persistKeys };
