// app.js — shared helpers used across pages.

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function qs(name) {
  return new URLSearchParams(location.search).get(name);
}

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function shortHash(h, n = 10) {
  if (!h) return "—";
  return h.length > n * 2 ? `${h.slice(0, n)}…${h.slice(-n)}` : h;
}

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "html") node.innerHTML = v;
    else node.setAttribute(k, v);
  }
  (Array.isArray(children) ? children : [children]).forEach((c) => {
    if (c === null || c === undefined) return;
    node.append(c.nodeType ? c : document.createTextNode(c));
  });
  return node;
}

// ---- Client-side vote encryption (Web Crypto, RSA-OAEP) -------------------
// The election's public key arrives from the server as base64 DER (SPKI).
// The candidate ID is encrypted IN THE BROWSER before it is ever sent —
// the server only ever receives ciphertext.
async function importElectionPublicKey(derBase64) {
  const der = Uint8Array.from(atob(derBase64), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey(
    "spki",
    der.buffer,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"]
  );
}

async function encryptVote(publicKey, candidateId) {
  const data = new TextEncoder().encode(candidateId);
  const encrypted = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, data);
  const bytes = new Uint8Array(encrypted);
  let binary = "";
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  return btoa(binary);
}
