import { useEffect, useMemo, useState } from 'react';
import { api, ApiError, type Decision, type Tx, type WorkItem, type ZkVerdict } from '../api';
import {
  b64ToBytes,
  buildCanonical,
  generateProtectedKey,
  keyStore,
  MIN_PASSWORD_LEN,
  PBKDF2_ITERATIONS,
  sha256Hex,
  signCanonical,
  unlockForProof,
  unlockKey,
  type Identity,
  type ProofKey,
} from '../crypto';
import { proveKnowledge, verifyKnowledge } from '../zk';
import { Badge, CANONICAL_FIELDS, Canonical, CategoryBadge, ErrorBox, Hash, usePoll } from '../components/ui';

// The integrity check is tied to the item (and hash) it was computed for, so a late result for a
// previously selected item can never unlock signing of another one.
type Integrity =
  | { status: 'idle' }
  | { status: 'ok' | 'mismatch'; itemId: number; workHash: string; computed: string; preview: string | null };

/** Registers `spki` with a fresh zero-knowledge proof of possession of its private key. */
async function registerWithProof(name: string, spki: string, qHex: string, key: ProofKey) {
  const { challenge } = await api.zkChallenge();
  const proof = await proveKnowledge(key.dHex, qHex, `register|${name}|${challenge}`);
  return api.registerAuditor(name, spki, { R: proof.R, s: proof.s, challenge });
}

/**
 * Current auditor id of `me` on THIS node. Ids are not stable (a reset database may give the same
 * number to someone else), so the lookup is by fingerprint; if the node doesn't know the key (or has
 * it without a ZK proof) it is registered again, which needs the password to build the proof.
 */
async function resolveAuditorId(me: Identity, password: string): Promise<number> {
  try {
    const a = await api.auditorByFingerprint(me.fingerprint);
    if (a.zk_proof) return a.id;
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 404)) throw e;
  }
  const key = await unlockForProof(me, password);
  return (await registerWithProof(me.name, me.publicKeySpki, me.publicPointHex, key)).id;
}

export default function Auditor({ onChange, onGoMempool }: { onChange: () => void; onGoMempool: () => void }) {
  const [identities, setIdentities] = useState<Identity[]>([]);
  const [active, setActive] = useState<string | null>(null);
  const [newName, setNewName] = useState('');
  const [newPw, setNewPw] = useState('');
  const [newPw2, setNewPw2] = useState('');
  const [creating, setCreating] = useState(false);
  const [idErr, setIdErr] = useState<unknown>(null);

  // Zero-knowledge identity check
  const [zkPw, setZkPw] = useState('');
  const [zkBusy, setZkBusy] = useState(false);
  const [zkResult, setZkResult] = useState<(ZkVerdict & { tampered: boolean; localCheck: boolean }) | null>(null);
  const [zkErr, setZkErr] = useState<unknown>(null);
  const [signPw, setSignPw] = useState('');

  const [queue, , reloadQueue] = usePoll(api.reviewQueue, 3000);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [integrity, setIntegrity] = useState<Integrity>({ status: 'idle' });
  const [decision, setDecision] = useState<Decision>('APPROVED');
  const [comment, setComment] = useState('');
  const [commentHash, setCommentHash] = useState('');
  const [legacyNotice] = useState(() => keyStore.takeLegacyNotice());
  const [signing, setSigning] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [signed, setSigned] = useState<Tx | null>(null);

  const me = identities.find((i) => i.fingerprint === active) ?? null;
  const item = useMemo(() => queue?.find((q) => q.id === selectedId) ?? null, [queue, selectedId]);

  useEffect(() => {
    keyStore.list().then((ids) => {
      setIdentities(ids);
      if (ids.length) setActive(ids[0].fingerprint);
    }, setIdErr);
  }, []);

  useEffect(() => {
    // Switching reviewer: don't show (or reuse) the previous reviewer's password or proof.
    setZkResult(null);
    setZkErr(null);
    setZkPw('');
    setSignPw('');
  }, [active]);

  useEffect(() => {
    let stale = false;
    sha256Hex(comment).then(
      (h) => {
        if (!stale) setCommentHash(h);
      },
      () => {
        /* no WebCrypto: the App shows a banner */
      },
    );
    return () => {
      stale = true;
    };
  }, [comment]);

  useEffect(() => {
    setIntegrity({ status: 'idle' });
    setErr(null);
  }, [selectedId]);

  const remember = async (updated: Identity) => {
    await keyStore.save(updated);
    setIdentities((xs) => [...xs.filter((x) => x.fingerprint !== updated.fingerprint), updated]);
  };

  // Keeps the stored id in sync with what the node says (see resolveAuditorId).
  const currentId = async (who: Identity, password: string) => {
    const id = await resolveAuditorId(who, password);
    if (id !== who.auditorId) await remember({ ...who, auditorId: id });
    return id;
  };

  const createIdentity = async () => {
    setIdErr(null);
    setCreating(true);
    try {
      if (newPw !== newPw2) throw new Error('passwords do not match');
      const { spkiB64, fingerprint, qHex, wrapped, unlocked } = await generateProtectedKey(newPw);
      // Persist locally FIRST: if the browser can't store the key, nothing is registered on the node.
      const id: Identity = {
        auditorId: 0,
        name: newName.trim(),
        fingerprint,
        publicKeySpki: spkiB64,
        publicPointHex: qHex,
        wrapped,
        createdAt: Date.now(),
      };
      await remember(id);
      setActive(fingerprint);
      const reg = await registerWithProof(id.name, spkiB64, qHex, unlocked);
      if (reg.fingerprint !== fingerprint) throw new Error('the node computed a different fingerprint for this key');
      await remember({ ...id, auditorId: reg.id, name: reg.name });
      setNewName('');
      setNewPw('');
      setNewPw2('');
      onChange();
    } catch (e) {
      setIdErr(e);
    } finally {
      setCreating(false);
    }
  };

  // Proves to the server, with a fresh single-use challenge, that this browser holds the private key
  // of the selected reviewer, without revealing it. `tamper` sends a proof with a forged s, which
  // the server must reject (soundness).
  const proveIdentity = async (tamper: boolean) => {
    if (!me) return;
    setZkBusy(true);
    setZkErr(null);
    setZkResult(null);
    try {
      const key = await unlockForProof(me, zkPw);
      const auditorId = await currentId(me, zkPw);
      const { challenge } = await api.zkChallenge();
      const context = `login|${auditorId}|${challenge}`;
      const proof = await proveKnowledge(key.dHex, me.publicPointHex, context);
      const s = tamper ? (BigInt('0x' + proof.s) ^ 1n).toString(16).padStart(64, '0') : proof.s;
      const localCheck = await verifyKnowledge(me.publicPointHex, { R: proof.R, s }, context);
      const verdict = await api.proveIdentity(auditorId, { R: proof.R, s, challenge });
      setZkResult({ ...verdict, tampered: tamper, localCheck });
    } catch (e) {
      setZkErr(e);
    } finally {
      setZkBusy(false);
    }
  };

  const verifyArtifact = async (w: WorkItem) => {
    const c = await api.workContent(w.id);
    const bytes = b64ToBytes(c.content_b64);
    const computed = await sha256Hex(bytes);
    let preview: string | null = null;
    try {
      preview = new TextDecoder('utf-8', { fatal: true }).decode(bytes.slice(0, 4000));
    } catch {
      preview = null; // binary artifact
    }
    setIntegrity({ status: computed === w.work_hash ? 'ok' : 'mismatch', itemId: w.id, workHash: w.work_hash, computed, preview });
  };

  const verified = !!item && integrity.status === 'ok' && integrity.itemId === item.id && integrity.workHash === item.work_hash;
  const shownIntegrity = integrity.status !== 'idle' && item && integrity.itemId === item.id ? integrity : null;

  const canonicalFor = (w: WorkItem, cHash: string, ts: number) =>
    buildCanonical({
      workItemId: w.id,
      workHash: w.work_hash,
      artifactType: w.artifact_type,
      score: w.score,
      rulesHash: w.rules_hash,
      decision,
      commentHash: cHash,
      auditorFingerprint: me?.fingerprint ?? '<your fingerprint>',
      timestampMs: ts,
    });
  // Preview only: same fields, with a placeholder where the signing time will go.
  const previewCanonical = (w: WorkItem) => canonicalFor(w, commentHash, 0).replace(/\|0$/, '|<now>');

  const sign = async () => {
    if (!item || !me || !verified) return;
    setSigning(true);
    setErr(null);
    try {
      const key = await unlockKey(me, signPw); // password -> non-extractable signing key, for this one signature
      const auditorId = await currentId(me, signPw);
      const ts = Date.now();
      // Hash the comment that is actually submitted (the preview hash may lag a keystroke behind).
      const canonical = canonicalFor(item, await sha256Hex(comment), ts);
      const signature = await signCanonical(key.signingKey, canonical);
      const tx = await api.submitTx({ work_item_id: item.id, auditor_id: auditorId, decision, comment, timestamp_ms: ts, signature, canonical });
      setSigned(tx);
      setSelectedId(null);
      setComment('');
      setSignPw('');
      reloadQueue();
      onChange();
    } catch (e) {
      setErr(e);
    } finally {
      setSigning(false);
    }
  };

  return (
    <div className="grid-side">
      <div className="stack">
        <section className="card">
          <h2>Reviewer identity</h2>
          {legacyNotice && (
            <div className="alert warn">
              Reviewer keys created by an older version (stored without password protection) were removed from this browser.
              Create a new key below.
            </div>
          )}
          <p className="hint">
            A P-256 key pair is generated <b>in this browser</b>. The private key is stored only <b>encrypted</b> in IndexedDB
            (AES-256-GCM, key derived from your password with PBKDF2-SHA-256 × {PBKDF2_ITERATIONS.toLocaleString()}). The server
            receives the public key plus a <b>zero-knowledge proof</b> that you hold the private key, never the key itself.
          </p>
          {identities.map((i) => (
            <div
              key={i.fingerprint}
              className={`list-item${active === i.fingerprint ? ' selected' : ''}`}
              onClick={() => setActive(i.fingerprint)}
            >
              <div className="row between">
                <b>{i.name}</b>
                <span className="row" style={{ gap: 4 }}>
                  <Badge kind="ok">🔒 encrypted</Badge>
                  <span className="badge neutral">{i.auditorId ? `#${i.auditorId}` : 'not registered'}</span>
                </span>
              </div>
              <div style={{ fontSize: 12, color: 'var(--muted)' }}>
                fpr <Hash value={i.fingerprint} len={16} />
              </div>
            </div>
          ))}
          <div className="stack" style={{ marginTop: 8, gap: 6 }}>
            <input type="text" placeholder="Your name, e.g. Ana López" value={newName} onChange={(e) => setNewName(e.target.value)} />
            <input type="password" placeholder={`Key password (min. ${MIN_PASSWORD_LEN} chars)`} value={newPw} onChange={(e) => setNewPw(e.target.value)} autoComplete="new-password" />
            <input type="password" placeholder="Repeat password" value={newPw2} onChange={(e) => setNewPw2(e.target.value)} autoComplete="new-password" />
            <button className="btn" disabled={!newName.trim() || newPw.length < MIN_PASSWORD_LEN || creating} onClick={createIdentity}>
              {creating ? 'Generating key + ZK proof…' : 'Create key & register (ZK proof)'}
            </button>
          </div>
          <ErrorBox error={idErr} />
        </section>

        {me && (
          <section className="card">
            <h2>Zero-knowledge identity check</h2>
            <p className="hint">
              Prove to the node that you hold <b>{me.name}</b>'s private key <i>without revealing it</i> (Schnorr proof, Fiat–Shamir,
              bound to a single-use server challenge). The node checks <span className="mono">s·G = R + c·Q</span>.
            </p>
            <input type="password" placeholder="Key password" value={zkPw} onChange={(e) => setZkPw(e.target.value)} autoComplete="current-password" />
            <div className="row" style={{ marginTop: 6 }}>
              <button className="btn" disabled={!zkPw || zkBusy} onClick={() => proveIdentity(false)}>
                Prove identity
              </button>
              <button className="btn danger" disabled={!zkPw || zkBusy} onClick={() => proveIdentity(true)}>
                Send forged proof
              </button>
            </div>
            {zkResult && (
              <>
                <div className={`alert ${zkResult.valid ? 'ok' : 'err'}`}>
                  {zkResult.valid ? '✓ Proof accepted' : '✗ Proof rejected'} by the node{zkResult.tampered ? ' (s was forged)' : ''}:{' '}
                  {zkResult.reason}. Local check: {zkResult.localCheck ? 'valid' : 'invalid'}.
                </div>
                <dl className="kv">
                  <dt>context</dt>
                  <dd className="mono" style={{ wordBreak: 'break-all' }}>{zkResult.transcript.context}</dd>
                  <dt>R = k·G</dt>
                  <dd><Hash value={zkResult.transcript.R} len={24} /></dd>
                  <dt>c = H(Q,R,ctx)</dt>
                  <dd><Hash value={zkResult.transcript.c} len={24} /></dd>
                  <dt>s = k + c·d</dt>
                  <dd><Hash value={zkResult.transcript.s} len={24} /></dd>
                </dl>
              </>
            )}
            <ErrorBox error={zkErr} />
          </section>
        )}

        <section className="card">
          <h2>Review queue</h2>
          <p className="hint">MEDIUM-confidence work waiting for a responsible human.</p>
          {!queue?.length && <div className="empty">Queue is empty. Submit MEDIUM work in step 1.</div>}
          {queue?.map((w) => (
            <div key={w.id} className={`list-item${selectedId === w.id ? ' selected' : ''}`} onClick={() => setSelectedId(w.id)}>
              <div className="row between">
                <b>{w.filename}</b>
                <CategoryBadge c={w.category} />
              </div>
              <div style={{ fontSize: 12, color: 'var(--muted)' }}>
                #{w.id} · {w.agent_name} · {w.artifact_type} · score {w.score}
              </div>
            </div>
          ))}
        </section>
      </div>

      <div className="stack">
        {signed && (
          <div className="alert ok">
            Signed transaction <Hash value={signed.tx_id} len={16} /> accepted — signature verified by the C++ node and added to the
            mempool. <button className="btn small" onClick={onGoMempool}>View mempool →</button>
          </div>
        )}
        {!item ? (
          <section className="card">
            <div className="empty">Select a work item from the queue to review it.</div>
          </section>
        ) : (
          <section className="card">
            <div className="row between">
              <h2>
                Review #{item.id}: {item.filename}
              </h2>
              <CategoryBadge c={item.category} />
            </div>
            <dl className="kv">
              <dt>agent</dt>
              <dd>{item.agent_name}</dd>
              <dt>artifact type</dt>
              <dd>{item.artifact_type}</dd>
              <dt>score</dt>
              <dd className="mono">{item.score}</dd>
              <dt>why MEDIUM</dt>
              <dd>{item.reasons.join('; ')}</dd>
              <dt>signals</dt>
              <dd className="mono">
                self={item.metrics.self_confidence} tests={item.metrics.tests_passed_ratio} lines={item.metrics.lines_changed}
                {item.metrics.has_external_side_effects && ' side-effects'}
              </dd>
              <dt>work_hash</dt>
              <dd>
                <Hash value={item.work_hash} len={24} />
              </dd>
              <dt>rules</dt>
              <dd>
                {item.rules_version} · <Hash value={item.rules_hash} len={12} />
              </dd>
            </dl>

            <h3>1 · Inspect the artifact</h3>
            <p className="hint">Download the output and re-hash it locally, so you know you're signing exactly what the agent produced.</p>
            <button className="btn" onClick={() => verifyArtifact(item).catch(setErr)}>
              Download & verify SHA-256 in browser
            </button>
            {shownIntegrity && (
              <>
                <div className={`alert ${shownIntegrity.status === 'ok' ? 'ok' : 'err'}`}>
                  {shownIntegrity.status === 'ok' ? '✓ Local hash matches work_hash' : '✗ Hash mismatch — do not sign'}:{' '}
                  <span className="mono">{shownIntegrity.computed.slice(0, 24)}…</span>
                </div>
                {shownIntegrity.preview !== null ? <pre className="pre">{shownIntegrity.preview}</pre> : <div className="hint">(binary artifact — no preview)</div>}
              </>
            )}

            <h3>2 · Decide</h3>
            <div className="row" style={{ marginBottom: 10 }}>
              <div className="seg">
                {(['APPROVED', 'REJECTED'] as Decision[]).map((d) => (
                  <button key={d} className={decision === d ? 'on' : ''} onClick={() => setDecision(d)}>
                    {d}
                  </button>
                ))}
              </div>
            </div>
            <textarea rows={3} placeholder="Review notes (hashed into the signed payload)" value={comment} onChange={(e) => setComment(e.target.value)} />

            <h3>3 · Sign</h3>
            <p className="hint">This is the exact string your private key will sign (the timestamp is set at the moment you click):</p>
            <Canonical value={previewCanonical(item)} />
            <div className="hint" style={{ fontSize: 12 }}>
              fields: {CANONICAL_FIELDS.join(' | ')}
            </div>
            <div className="row" style={{ marginTop: 10 }}>
              <input
                type="password"
                placeholder="Key password"
                value={signPw}
                onChange={(e) => setSignPw(e.target.value)}
                autoComplete="current-password"
                style={{ width: 180 }}
              />
              <button className="btn primary" disabled={!me || !verified || signing || !signPw} onClick={sign}>
                {signing ? 'Signing…' : `Sign as ${me?.name ?? '…'} & submit`}
              </button>
              {!me && <Badge kind="bad">create a reviewer identity first</Badge>}
              {me && !verified && <Badge kind="neutral">verify the artifact first</Badge>}
            </div>
            <ErrorBox error={err} />
          </section>
        )}
      </div>
    </div>
  );
}
