// Browser-side cryptography for human reviewers.
// Private-key safeguard: the reviewer's P-256 private key is NEVER stored in plaintext. It is
// wrapped with AES-256-GCM under a key derived from the reviewer's password (PBKDF2-SHA-256,
// 600 000 iterations, random salt) and only the ciphertext is kept in IndexedDB. To sign, the
// password unwraps it into a NON-extractable CryptoKey for that one operation. The server only
// ever receives the public key (plus a zero-knowledge proof that the reviewer holds the private one).

const subtle = globalThis.crypto.subtle;

export const toHex = (buf: ArrayBuffer | Uint8Array) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  return toHex(await subtle.digest('SHA-256', bytes as BufferSource));
}

export function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

export interface WrappedKey {
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  salt: string; // base64
  iv: string; // base64
  ciphertext: string; // base64, AES-256-GCM(JSON JWK of the private key), AAD = the identity's SPKI
}

export interface Identity {
  auditorId: number; // 0 until the server registration succeeds
  name: string;
  fingerprint: string; // sha256(SPKI DER), computed locally
  publicKeySpki: string;
  publicPointHex: string; // uncompressed Q, used by the zero-knowledge proof
  wrapped: WrappedKey;
  createdAt: number;
}

/** Unlocked for signing only: a non-extractable key; the private scalar is not exposed. */
export interface SigningKey {
  signingKey: CryptoKey;
}

/** Unlocked for a zero-knowledge proof, which needs the scalar d itself. Use only for proofs. */
export interface ProofKey extends SigningKey {
  dHex: string;
  qHex: string;
}

export const PBKDF2_ITERATIONS = 600_000;
export const MIN_PASSWORD_LEN = 8;

const b64urlToHex = (s: string) => toHex(b64ToBytes(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')));
const aad = (spkiB64: string) => new TextEncoder().encode('ai-ledger-key-v2|' + spkiB64);

async function passwordKey(password: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const base = await subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: salt as BufferSource, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function toProofKey(jwk: JsonWebKey): Promise<ProofKey> {
  if (!jwk.d || !jwk.x || !jwk.y) throw new Error('malformed key');
  const signingKey = await subtle.importKey('jwk', { ...jwk, key_ops: ['sign'] }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  return { signingKey, dHex: b64urlToHex(jwk.d), qHex: '04' + b64urlToHex(jwk.x) + b64urlToHex(jwk.y) };
}

/** Generates a key pair, already password-wrapped, plus its unlocked form for the registration proof. */
export async function generateProtectedKey(
  password: string,
): Promise<{ spkiB64: string; fingerprint: string; qHex: string; wrapped: WrappedKey; unlocked: ProofKey }> {
  if (password.length < MIN_PASSWORD_LEN) throw new Error(`password must be at least ${MIN_PASSWORD_LEN} characters`);
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await subtle.exportKey('jwk', kp.privateKey);
  const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey));
  const spkiB64 = bytesToB64(spki);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aes = await passwordKey(password, salt, PBKDF2_ITERATIONS);
  const ct = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(spkiB64) as BufferSource }, aes, new TextEncoder().encode(JSON.stringify(jwk))),
  );
  const wrapped: WrappedKey = {
    kdf: 'PBKDF2-SHA256',
    iterations: PBKDF2_ITERATIONS,
    salt: bytesToB64(salt),
    iv: bytesToB64(iv),
    ciphertext: bytesToB64(ct),
  };
  const unlocked = await toProofKey(jwk);
  return { spkiB64, fingerprint: await sha256Hex(spki), qHex: unlocked.qHex, wrapped, unlocked };
}

// Decrypts the stored key with the password. A wrong password (or a blob copied from another
// identity: the SPKI is bound as AAD) fails the AES-GCM tag check; the public point is checked too.
async function decrypt(id: Identity, password: string): Promise<ProofKey> {
  const w = id.wrapped;
  const aes = await passwordKey(password, b64ToBytes(w.salt), w.iterations);
  let plain: ArrayBuffer;
  try {
    plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(w.iv) as BufferSource, additionalData: aad(id.publicKeySpki) as BufferSource },
      aes,
      b64ToBytes(w.ciphertext) as BufferSource,
    );
  } catch {
    throw new Error('wrong password for this reviewer key');
  }
  const key = await toProofKey(JSON.parse(new TextDecoder().decode(plain)) as JsonWebKey);
  if (key.qHex !== id.publicPointHex) throw new Error('the stored private key does not belong to this identity');
  return key;
}

/** Password -> non-extractable signing key. The private scalar is not returned. */
export async function unlockKey(id: Identity, password: string): Promise<SigningKey> {
  const { signingKey } = await decrypt(id, password);
  return { signingKey };
}

/** Password -> key material for a zero-knowledge proof (needs d). Only the ZK prover calls this. */
export const unlockForProof = decrypt;

/** ECDSA P-256 / SHA-256 over the UTF-8 canonical string. Returns raw r||s as hex (128 chars). */
export async function signCanonical(key: CryptoKey, canonical: string): Promise<string> {
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(canonical));
  return toHex(sig);
}

/** Must match chain::canonical() in backend/src/chain.cpp field-for-field. */
export function buildCanonical(f: {
  workItemId: number;
  workHash: string;
  artifactType: string;
  score: string;
  rulesHash: string;
  decision: string;
  commentHash: string;
  auditorFingerprint: string;
  timestampMs: number;
}): string {
  return [
    'v1',
    f.workItemId,
    f.workHash,
    f.artifactType,
    f.score,
    f.rulesHash,
    f.decision,
    f.commentHash,
    f.auditorFingerprint,
    f.timestampMs,
  ].join('|');
}

// ---------- IndexedDB key store ----------
const DB_NAME = 'ai-ledger-keys';
const STORE = 'identities';
const LEGACY_FLAG = 'ledger.legacyKeysDiscarded';

let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise<IDBDatabase>((resolve, reject) => {
    // v2: keys are password-wrapped. Version-1 identities held an unprotected key and were never
    // proven with a ZK proof, so they are discarded on upgrade (the UI tells the reviewer).
    const req = indexedDB.open(DB_NAME, 2);
    req.onupgradeneeded = (ev) => {
      const db = req.result;
      if (ev.oldVersion >= 1 && db.objectStoreNames.contains(STORE)) {
        db.deleteObjectStore(STORE);
        try {
          localStorage.setItem(LEGACY_FLAG, '1');
        } catch {
          /* storage unavailable */
        }
      }
      db.createObjectStore(STORE, { keyPath: 'fingerprint' });
    };
    req.onblocked = () => reject(new Error('the key store is open in an older tab of this app: close the other tabs and reload'));
    req.onsuccess = () => {
      const db = req.result;
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      resolve(db);
    };
    req.onerror = () => reject(req.error);
  });
  dbPromise.catch(() => {
    dbPromise = null;
  });
  return dbPromise;
}

// Resolves only once the transaction has COMMITTED (a later abort, e.g. quota, is an error).
async function tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => resolve(req.result);
    t.onabort = () => reject(t.error ?? new Error('key store transaction aborted'));
    t.onerror = () => reject(t.error ?? req.error);
  });
}

export const keyStore = {
  list: () => tx<Identity[]>('readonly', (s) => s.getAll() as IDBRequest<Identity[]>),
  save: (id: Identity) => tx('readwrite', (s) => s.put(id)),
  remove: (fingerprint: string) => tx('readwrite', (s) => s.delete(fingerprint)),
  /** True once, after old unprotected (v1) keys were discarded by the upgrade. */
  takeLegacyNotice: () => {
    try {
      const v = localStorage.getItem(LEGACY_FLAG) === '1';
      localStorage.removeItem(LEGACY_FLAG);
      return v;
    } catch {
      return false;
    }
  },
};
