// Zero-knowledge proof of key possession for the test scripts (Node). Same protocol as
// backend/src/zk.cpp and frontend/src/zk.ts — keep the three in sync:
//   R = k*G,  c = SHA-256("ai-ledger/zkpok/v1|" + hex(Q) + "|" + hex(R) + "|" + context) mod n,  s = k + c*d mod n
// Uses the audited @noble/curves package installed by `npm install` in frontend/.
import { p256 } from '../frontend/node_modules/@noble/curves/nist.js';

const { subtle } = globalThis.crypto;
const Point = p256.Point;
const N = Point.Fn.ORDER;
export const ZK_DOMAIN = 'ai-ledger/zkpok/v1';

export const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const b64url = (s) => Buffer.from(s, 'base64url').toString('hex');
export const sha256hex = async (text) => hex(await subtle.digest('SHA-256', new TextEncoder().encode(text)));

function randomScalar() {
  for (;;) {
    const k = BigInt('0x' + hex(globalThis.crypto.getRandomValues(new Uint8Array(64)))) % N;
    if (k !== 0n) return k;
  }
}

/** Extractable P-256 key pair (the scripts need `d` for the proof; the browser wraps it with a password). */
export async function newKeyPair() {
  const keys = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await subtle.exportKey('jwk', keys.privateKey);
  const spki = Buffer.from(await subtle.exportKey('spki', keys.publicKey)).toString('base64');
  return { ...keys, spki, dHex: b64url(jwk.d), qHex: '04' + b64url(jwk.x) + b64url(jwk.y) };
}

export async function prove(keys, context) {
  const d = BigInt('0x' + keys.dHex);
  const k = randomScalar();
  const R = Point.BASE.multiply(k).toHex(false);
  const c = BigInt('0x' + (await sha256hex(`${ZK_DOMAIN}|${keys.qHex}|${R}|${context}`))) % N;
  return { R, s: ((k + c * d) % N).toString(16).padStart(64, '0') };
}

/** Canonical transaction string; must match chain::canonical (C++) and buildCanonical (crypto.ts). */
export async function buildCanonical(item, decision, comment, fingerprint, timestampMs) {
  return ['v1', item.id, item.work_hash, item.artifact_type, item.score, item.rules_hash, decision,
    await sha256hex(comment), fingerprint, timestampMs].join('|');
}

/** The node requires an explicit URL so a test (which wipes demo data) never hits a real node by accident. */
export function baseUrlFromArgs(script) {
  const base = process.argv[2];
  if (!base || !/^https?:\/\//.test(base)) {
    console.error(`usage: node scripts/${script} <node URL, e.g. http://127.0.0.1:8081>\n` +
      '  WARNING: it calls /api/demo/reset and wipes the demo data of that node.');
    process.exit(2);
  }
  return base.replace(/\/$/, '');
}

/** JSON client used by the scripts: every POST is application/json (the node refuses anything else). */
export function makeApi(base) {
  return async function api(method, path, body) {
    const payload = method === 'POST' ? JSON.stringify(body ?? {}) : undefined;
    const res = await fetch(base + path, {
      method,
      headers: payload !== undefined ? { 'Content-Type': 'application/json' } : undefined,
      body: payload,
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* non-JSON */ }
    return { status: res.status, json, raw: text };
  };
}

/** Prints the summary even when the script dies half-way (instead of a bare stack trace). */
export function installCrashSummary(getFailures) {
  const die = (e) => {
    console.error('\n[CRASH]', e?.stack ?? e);
    console.log(`\nFAILED (${getFailures() + 1} failures, script aborted)`);
    process.exit(1);
  };
  process.on('uncaughtException', die);
  process.on('unhandledRejection', die);
}

/** Full registration flow: fresh challenge -> proof bound to it -> POST /api/auditors. */
export async function registerAuditor(api, name, keys) {
  const { challenge } = (await api('POST', '/api/zk/challenge')).json;
  const proof = await prove(keys, `register|${name}|${challenge}`);
  return api('POST', '/api/auditors', { name, public_key_spki: keys.spki, zk_proof: { ...proof, challenge } });
}
