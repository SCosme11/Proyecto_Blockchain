// Zero-knowledge proof of knowledge of the reviewer's private key (Schnorr NIZK over P-256,
// Fiat-Shamir). Must match backend/src/zk.cpp and scripts/zk.mjs byte for byte:
//   R = k*G,  c = SHA-256("ai-ledger/zkpok/v1|" + hex(Q) + "|" + hex(R) + "|" + context) mod n,
//   s = k + c*d mod n          (points uncompressed, lowercase hex)
// The server checks s*G == R + c*Q. (R, s) reveal nothing about d: for any c the pair is
// distributed exactly like one a simulator could produce without d (honest-verifier ZK).
import { p256 } from '@noble/curves/nist.js';
import { sha256Hex } from './crypto';

export const ZK_DOMAIN = 'ai-ledger/zkpok/v1';
const Point = p256.Point;
const N = Point.Fn.ORDER;

export interface ZkProof {
  R: string; // 130 hex chars
  s: string; // 64 hex chars
  c: string; // 64 hex chars (for display; the server recomputes it)
}

const hex32 = (x: bigint) => x.toString(16).padStart(64, '0');

/** Uniform scalar in [1, n-1] (64 random bytes reduced mod n: negligible bias). */
function randomScalar(): bigint {
  for (;;) {
    const b = crypto.getRandomValues(new Uint8Array(64));
    const k = BigInt('0x' + [...b].map((x) => x.toString(16).padStart(2, '0')).join('')) % N;
    if (k !== 0n) return k;
  }
}

export async function challengeScalar(qHex: string, rHex: string, context: string): Promise<bigint> {
  return BigInt('0x' + (await sha256Hex(`${ZK_DOMAIN}|${qHex}|${rHex}|${context}`))) % N;
}

/** d: private scalar (hex), qHex: uncompressed public point (hex). */
export async function proveKnowledge(dHex: string, qHex: string, context: string): Promise<ZkProof> {
  const d = BigInt('0x' + dHex);
  if (d <= 0n || d >= N) throw new Error('invalid private scalar');
  // Not tautological: callers pass the identity's stored public point, so this catches a key/identity mix-up.
  if (Point.BASE.multiply(d).toHex(false) !== qHex) throw new Error('private key does not match public key');
  const k = randomScalar();
  const R = Point.BASE.multiply(k).toHex(false);
  const c = await challengeScalar(qHex, R, context);
  const s = (k + c * d) % N;
  return { R, s: hex32(s), c: hex32(c) };
}

/** Local verification (same equation the server runs), used to show the check in the UI. */
export async function verifyKnowledge(qHex: string, proof: { R: string; s: string }, context: string): Promise<boolean> {
  // Same input rules as the C++ verifier: uncompressed points, 32-byte s.
  if (!/^04[0-9a-f]{128}$/.test(qHex) || !/^04[0-9a-f]{128}$/.test(proof.R) || !/^[0-9a-f]{64}$/.test(proof.s)) return false;
  try {
    const Q = Point.fromHex(qHex);
    const R = Point.fromHex(proof.R);
    const s = BigInt('0x' + proof.s);
    if (s <= 0n || s >= N) return false;
    const c = await challengeScalar(Q.toHex(false), R.toHex(false), context);
    return Point.BASE.multiply(s).equals(R.add(c === 0n ? Point.ZERO : Q.multiply(c)));
  } catch {
    return false;
  }
}
