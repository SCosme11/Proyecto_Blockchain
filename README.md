# AI Agent Accountability Ledger

A private, per-company blockchain that records **which human took responsibility** for an AI agent's output.

```
Agent output ──hash──► Confidence rules ──► LOW    → sent back to the agent       (off-chain)
                                         ├► HIGH   → auto-accepted               (off-chain)
                                         └► MEDIUM → human review queue
                                                        │  reviewer re-hashes the artifact,
                                                        │  signs in the browser (ECDSA P-256)
                                                        ▼
                                                    Mempool ──► PoW or PoS (chosen per round) ──► Block ──► Chain
                                                                   │
                                                                   └─► broadcast to every node's own chain copy
```

* **Backend:** C++17 (OpenSSL 3, libpq, cpp-httplib, nlohmann/json). It does the hashing, signature checks, both consensus modes, validation and the REST/SSE API.
* **Frontend:** React + Vite + TypeScript. Reviewers sign with WebCrypto in the browser, so private keys never reach the server.
  The keys are stored password-encrypted, and a zero-knowledge proof shows the reviewer owns the key.
* **Storage:** PostgreSQL (the reference/durable chain); each simulated node additionally keeps its own in-memory chain mirror, updated by broadcast like the assignment guide asks for.

This project follows `guia_simulador_blockchain.pdf` (Universidad Anáhuac México, examen de MT): a simulator with **both** a Proof-of-Work and a Proof-of-Stake mode, 10–20 nodes, signed transactions, and a long list of edge cases it must survive without crashing. The guide suggests Python + Flask; this project implements the same specification on the existing C++/PostgreSQL/React stack instead. The academic report justifying the math behind every design choice is in [`report/reporte.tex`](report/reporte.tex).

## Two consensus modes, one block/transaction format

Both modes share `chain::BlockHeader`, the canonical transaction format, and the per-node broadcast/validation rule; only the "who gets to seal the next block" rule differs.

| | V1 · Proof of Work | V2 · Proof of Stake |
|---|---|---|
| Who may seal blocks | Any registered node, as a miner. | Only the node a stake-weighted lottery ("sorteo") selects. |
| Who wins | The first miner to find a nonce whose block hash has `d` leading **hex** zero digits. Miner `i` of `N` only tries nonces `i, i+N, i+2N, …` — disjoint by construction, so a tie is settled by **smallest winning nonce** (never a real collision). | A proposer drawn with probability proportional to its stake. The block seals once validators holding **≥ 2/3 of the active stake** sign it (the classic BFT bound, tolerating < 1/3 faulty/offline stake). |
| Bets | N/A | Every validator bets `0 < a_i ≤ its stake` (default: `bet_pct`% of it, or an explicit `bets: {node: amount}`); the bet is **locked** for the round and released when it ends. The lottery and the votes are weighted by the bet. `validators: k` restricts the round to a seeded random subset of k nodes. |
| Misbehavior | N/A (any registered key can mine). | A node flagged **dishonest** proposes a block with a corrupted signature; honest validators vote **no**, it is **slashed** following a configurable rule (`punishment_rule` on `POST /api/consensus/propose`): **A** `c = a_p` (loses its whole bet and is barred from future rounds), **B** `c = min(a_p, ceil(alpha · tx_count · TX_VALUE))` (0 < alpha ≤ 1; keeps the node eligible) — and the sorteo repeats with an incremented "intento" over the remaining pool either way. |
| Reward | Pending until the chain reaches `height + 6` ("6 confirmations"); only then `BLOCK_REWARD` is credited to the miner's **balance** (available). `POST /api/rewards/:h/claim` before that answers 409 with the missing confirmations. | `POS_REWARD` is credited to the proposer's balance as soon as the block is accepted. |
| State machine | `MINANDO → GANADOR` | `APUESTAS → SORTEO → CANDIDATO → VOTACION → ACEPTADO / RECHAZADO` (shown live in the UI and returned as `phase` / `phase_log`). |

The assignment's "transactions between accounts" are replaced by this system's real transactions (signed reviewer approvals), so there is no transferable money and no double spend in the guide's sense (see `report/reporte.tex` §7, "Decisiones de diseño"). The guide's balance-related cases map to the node's **stake** (apuesta mayor al saldo, cero o negativa → rejected) and to the **one-signature-per-work-item** rule (double submission → 409). *Balance* (rewards) and *stake* (what can be bet) are separate counters.

**Reproducible randomness:** the lottery itself is deterministic from chain data (`prev_hash|height|attempt`). Everything else that is random (which nodes form the validator subset, vote delays) derives from a `seed` (`SEED` in `.env` or `{"seed": N}` per round) — same seed, same behaviour.

**External votes:** `POST /api/consensus/vote {validator, vote}` during `VOTACION` (use `vote_window_ms` to keep it open). Only validators simulated as non-responsive (`abstain`) can still vote; a vote from a non-validator is **403**, a second vote from the same validator (or from one that already votes by itself) is **409**, and both are written to the log.

## Node range and chain copies

* `10 ≤ N ≤ 20` nodes, enforced server-side (`POST /api/nodes`, `POST /api/consensus/propose`) regardless of what the UI already restricts to.
* Every node keeps its **own full copy** of the chain in memory (`backend/src/network.*`: blocks, transactions, votes, stake snapshots). After a block is sealed it is broadcast to every node; each one re-runs the **full** block check (`Ledger::check_block`) against its own tip and refuses the block if its own copy is invalid.
* **Longest valid chain rule (guide §2.4):** a chain received from a peer (`POST /api/nodes/:id/receive-chain {kind: valid|shorter|tampered}`, or `/resync`) is adopted only if **every** block validates from genesis **and** it is longer than the node's own chain (a node whose own copy is invalid accepts any valid chain at least as long). Otherwise it is rejected with the reason and the node keeps its chain.
* The tamper demo corrupts a block **in the middle** of a node's own copy (`node_copy`) or of the reference chain (`intermediate_block`, `block_hash`); the whole chain is then rejected from that block on.
* `GET /api/events` merges sealed/rejected rounds, slashing events and matured rewards into one chronological "bitácora", shown in the Consensus arena.

## Zero-knowledge proof of key possession (técnica adicional)

A reviewer's on-chain identity is the fingerprint of their P-256 public key `Q = d·G`. To stop anyone from registering a
public key copied from someone else, registration requires a **Schnorr zero-knowledge proof of knowledge of `d`**, made
non-interactive with Fiat–Shamir:

```
prover:   k ←$ [1,n-1],  R = k·G,  c = SHA-256("ai-ledger/zkpok/v1|" hex(Q) "|" hex(R) "|" context) mod n,  s = k + c·d mod n
verifier: R on the curve, R ≠ O, 1 ≤ s < n,  s·G == R + c·Q
```

* `context` = `register|<name>|<challenge>` or `login|<auditor id>|<challenge>`. The challenge is 256 random bits from
  `POST /api/zk/challenge`: **single use, valid 5 minutes**, so a captured proof can't be replayed or moved to another name.
* The proof reveals nothing about `d`: a simulator can produce identically distributed `(R, c, s)` without it. It is sound:
  two accepted answers to the same `R` give away `d`. See `report/reporte.tex` §5 for the proofs.
* The proof is stored with the auditor and **re-verified for every transaction by `Ledger::check_block`**. It is therefore
  part of `GET /api/chain/verify` and of every node's validation of its chain copy. The `zk_proof` tamper button corrupts
  a stored proof, and verification then fails.
* UI (**Review & sign** tab): creating a key registers it with a proof. The **Zero-knowledge identity check** card proves
  identity again with a fresh challenge and shows the transcript `R, c, s`. **Send forged proof** shows the node rejecting it.
* `POST /api/auditors/:id/prove` is the ZK "login". Implementations: `backend/src/zk.cpp` (OpenSSL), `frontend/src/zk.ts`
  and `scripts/zk.mjs` (`@noble/curves`). The three must hash exactly the same string.

## Private-key safeguard

* **Nodes:** each node's ECDSA key is stored in Postgres **only encrypted** (`nodes.private_key_enc` = `enc:v1:salt:iv:ct:tag`).
  The key is derived as `scrypt(NODE_KEY_PASSPHRASE, salt, N=2^15, r=8, p=1)` and encrypted with AES-256-GCM. The passphrase
  comes from the environment/`.env` or is typed without echo at startup. It is never in the code, the DB or the logs, and is
  removed from the process environment after use. Decrypted keys live only in memory (`Ledger` key vault). A wrong
  passphrase, or a tampered key blob, stops the server with a clear message.
* **Reviewers:** the browser stores the private key only wrapped with AES-256-GCM, under a key derived from the reviewer's
  password (PBKDF2-SHA-256 × 600 000). Signing, or producing a ZK proof, needs the password. It decrypts into a
  non-extractable `CryptoKey` for that one operation.

## What the reviewer signs

The reviewer signs this pipe-delimited string (`chain::canonical` in C++, `buildCanonical` in `frontend/src/crypto.ts`):

```
v1|work_item_id|work_hash|artifact_type|score|rules_hash|decision|sha256(comment)|auditor_fingerprint|timestamp_ms
```

* `tx_id = sha256(canonical | signature)`.
* Blocks commit to their transactions through a Bitcoin-style merkle root (an enhancement over the guide's plain field list), and must contain **at least one transaction** — an empty mempool is rejected before a round even starts, with a clear message.
* A block's hash is the double SHA-256 of its header: `v1|height|prev_hash|merkle_root|timestamp_ms|proposer|nonce|difficulty_hex_zeros` (`nonce`/`difficulty_hex_zeros` are 0 for PoS blocks).

`GET /api/chain/verify` checks the whole chain from genesis:

* every block hash, and that each block links to the previous one
* PoW blocks: the hash meets the stored hex-zero-digit difficulty
* PoS blocks: that the proposer was the legitimate stake-weighted selection for that height (replaying the sorteo over the stake snapshot frozen at round time), that the recorded votes reach the ≥ 2/3 stake quorum, and that each vote's signature is valid
* PoS vote set: every voter belongs to that round's stake snapshot, votes at most once, with exactly the snapshot's stake, and `total_stake` equals the snapshot's sum
* PoW difficulty is at least 1 hex zero
* the proposer's own signature over the block hash
* the merkle roots and the tx_ids
* each auditor's signature and fingerprint
* the comment hashes
* that each off-chain artifact still hashes to the `work_hash` that was signed

## Installation and running

Requirements: a C++17 compiler, CMake ≥ 3.20, Ninja, **OpenSSL ≥ 3**, libpq (PostgreSQL client), a running PostgreSQL server
and Node.js ≥ 20.

### Linux / macOS

```bash
# 1. Dependencies (examples)
sudo apt install build-essential cmake ninja-build libssl-dev libpq-dev postgresql nodejs npm   # Debian/Ubuntu
sudo pacman -S --needed base-devel cmake ninja openssl postgresql-libs postgresql nodejs npm      # Arch
brew install cmake ninja openssl@3 libpq postgresql node                                         # macOS
#    No local PostgreSQL? After step 2, `docker compose up -d` starts one on 127.0.0.1:5432 with the credentials in .env.

# 2. Configuration
cp .env.example .env            # edit PGUSER / PGPASSWORD / PGDATABASE ...
#    Private-key passphrase (>= 12 chars). Either add NODE_KEY_PASSPHRASE=... to .env, or leave it
#    out and type it (no echo) every time the server starts. Keep it: the node keys can't be decrypted without it.

# 3. Frontend (installs @noble/curves too, which the test scripts also use)
cd frontend && npm install && npm run build && cd ..

# 4. Backend
cd backend
cmake -G Ninja -B build && cmake --build build
./build/ledger_selftest         # crypto, ZK proof, key encryption, merkle, PoW/PoS math, rules engine (no DB needed)
./build/ledger_server           # asks for NODE_KEY_PASSPHRASE if not set; creates the DB, applies the schema, serves :8080
```

Open **http://127.0.0.1:8080** (the C++ node serves the built frontend). For frontend development run `npm run dev` in
`frontend/` instead and open http://localhost:5173 (it proxies `/api` to :8080).

### Windows (MSYS2 UCRT64)

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,openssl,postgresql}
```

Then follow steps 2–4 above (the executables are `ledger_selftest.exe` / `ledger_server.exe`). `C:\msys64\ucrt64\bin` must be on
your `PATH` when you run the server, because it needs the OpenSSL and libpq DLLs.

### Upgrading an existing database

* New columns and tables are added idempotently on startup (`ALTER TABLE … ADD COLUMN IF NOT EXISTS`).
* **Plaintext node keys from an older version are encrypted on the first start, the plaintext column is dropped and
  `VACUUM FULL nodes` rewrites the table so the old values do not survive as dead tuples.** (Copies that already
  reached WAL archives or backups taken before the upgrade are outside the server's control: rotate those.)
* Reviewers registered before zero-knowledge proofs existed have no proof, so `Verify chain` reports their old
  transactions as invalid. Click **Reset demo data** and create the reviewer again. Their browser keys are discarded too,
  because they were not password-protected.
* Only a database from before PoS (old `miners`/`mining_rounds` tables) still needs `DROP DATABASE ai_ledger;`.

### Tests

Start a second node on a throw-away database (from `backend/`) so your demo data is untouched, then point the scripts at it.
The URL is required on purpose: the scripts never default to your main node.

```bash
PGDATABASE=ai_ledger_test SERVER_PORT=8081 PHASE_DELAY_MS=30 NODE_KEY_PASSPHRASE=test-passphrase-123 ./build/ledger_server

ctest --test-dir build                        # = ledger_selftest (no database needed)
node scripts/e2e.mjs http://127.0.0.1:8081    # happy-path smoke test
node scripts/casos.mjs http://127.0.0.1:8081  # section-5 robustness cases + ZK + API hardening
```

Both scripts **reset the demo data**. `e2e.mjs`: submits LOW/MEDIUM/HIGH work, signs the MEDIUM item with WebCrypto, checks
forged/LOW-confidence transactions are rejected, seals a PoS block with 10 nodes, runs a second round with a dishonest
proposer (checks it still seals and the proposer gets slashed), corrupts and restores one node's local chain copy, then
verifies the chain and runs each tamper attack. `casos.mjs` drives the edge cases in section 5 of the guide:
malformed/mistyped requests (never a 500), N and difficulty out of range, empty mempool, forged/foreign/duplicated signatures and
concurrent double submission, intermediate-block tampering, shorter/invalid chains received by a node, bets above/zero/negative,
locked stake, vote of a non-validator and double votes, quorum exactly at and one vote below 2/3, dishonest proposers under both
punishment rules, all validators slashed, PoW cancellation, 10 PoW blocks in a row, reward claimed before 6 confirmations, a seeded
reproducible validator subset, two tabs starting a round at once and resetting mid-round, plus the zero-knowledge cases and the API hardening from the AI audit
(no CORS, JSON-only POSTs, DNS-rebinding Host check, NUL bytes, out-of-range integers, duplicate key registration).
`ledger_selftest` covers the pure parts (crypto test vectors, key sealing, ZK proof, strict SPKI, merkle, the quorum-threshold lemma,
vote-set validation, domain-separated proposal/vote messages, rules engine) without needing Postgres at all.

## Try it out in the UI

1. **Agent work.** Click the preset "Excel forecast emailed to CFO". Because it has external side effects, the rules cap it at MEDIUM.
2. **Review & sign:**
   * Create a reviewer key: name + password. It is registered with a zero-knowledge proof.
   * Optional: in **Zero-knowledge identity check**, click **Prove identity**, then **Send forged proof**.
   * Select the item and click **Download & verify SHA-256**.
   * Approve it, type your key password, then sign.
3. **Mempool.** The transaction shows up here, with its signature re-verified by C++.
4. **Consensus arena.** Pick **V1 · Proof of Work** or **V2 · Proof of Stake**, choose the node count (10–20) and the
   mode-specific parameter (hex-zero difficulty, or how many validators to simulate as non-responsive), then start a round.
   * PoW: watch each miner's nonce/attempts/last hash live; the winner seals the block.
   * PoS: watch the sorteo pick a proposer and validators vote; mark a node **dishonest** in the "Nodes & stake" table first to
     see it get rejected, slashed, and the sorteo redraw with the rest.
   * The "Nodes (copias de la cadena)" panel shows every node's height/hash and sync status; the "Recompensas PoW" panel
     shows pending vs. confirmed rewards.
5. **Chain:**
   * Click **Verify chain**.
   * Use a tamper button, then click **Verify chain** again to see which block breaks and why.
   * Click **Undo all tampering** to restore everything.

## Original addition (agregado particular)

What this system adds beyond a generic PoW/PoS chain is **accountability for AI-agent output**:

* A **confidence rules engine** (`backend/rules/confidence_rules.json`, `confidence.cpp`) triages every agent output into
  LOW (back to the agent), HIGH (auto-accepted) or MEDIUM (needs a human). Only MEDIUM work reaches the chain.
* The SHA-256 of the rule file is signed into every transaction, so you can prove which policy sent the work to a human.
* The reviewer re-hashes the artifact in the browser before signing. `verify` also checks that each **off-chain artifact
  still hashes to the signed `work_hash`**, so editing an approved file after the fact is detected.

## Rubric map

| Criterion | Where to see it |
|---|---|
| Additional technique: **zero-knowledge proof** | `backend/src/zk.*`, `frontend/src/zk.ts`; UI *Review & sign* → *Zero-knowledge identity check*; `ledger_selftest`, `casos.mjs` ("ZK:" cases) |
| Verification methods | `Ledger::check_block` / `GET /api/chain/verify`; UI *Chain* → *Verify chain* + tamper buttons (9 kinds) |
| Private-key safeguard | `crypto::seal_secret` / `Ledger::unlock_node_keys`, `NODE_KEY_PASSPHRASE`; browser `generateProtectedKey` / `unlockKey` |
| Functional consensus + chain conflicts | PoW and PoS in `consensus.cpp`; longest-valid-chain rule in `NodeNetwork::receive_chain`; UI *Consensus arena* |
| Chain distribution | Per-node chain copies in `network.cpp`, broadcast + resync; UI *Nodes (copias de la cadena)* panel |
| Original addition | Confidence rules engine and artifact re-hashing (section above) |
| End-to-end solution | *Try it out in the UI* below; `scripts/e2e.mjs` |
| Delivery | This README, `report/reporte.tex`, `docs/auditoria_ia/` (AI code audit) |
| Bonus: AI code audit | `docs/auditoria_ia/`: exact prompt (`PROMPT.md`), the 3 raw audit reports (`respuestas/`), and a table resolving all 63 findings, each with its fix or a justification (`README.md`) |

## Confidence rules

`backend/rules/confidence_rules.json` is example policy: weights, thresholds and overrides. Edit it to match your company's real criteria.

* The rules are loaded when the server starts. Restart the server after editing the file.
* The SHA-256 of the rule file is stored with every classification and signed into every transaction. This lets you always prove which policy sent a piece of work to a human.

## Project layout

```
backend/src/crypto.*      SHA-256, ECDSA P-256 (raw r||s <-> DER), base64, scrypt + AES-256-GCM key sealing
backend/src/zk.*          Schnorr zero-knowledge proof of knowledge (verifier + test prover)
backend/src/chain.*       canonical tx format, merkle root, block header hashing, genesis, sorteo, quorum math
backend/src/confidence.*  rules engine (LOW / MEDIUM / HIGH)
backend/src/ledger.*      Postgres-backed chain: tip, mempool, node/stake state, block validation, commit, reward maturity, full verify
backend/src/consensus.*   PoW mining coordinator + PoS sorteo/vote/slash/redraw coordinator (one round at a time, either mode)
backend/src/network.*     per-node in-memory chain mirrors: broadcast, independent validation, tamper/resync
backend/src/api.*         REST + Server-Sent Events
db/schema.sql             PostgreSQL schema (applied automatically)
frontend/src/tabs/        Agent simulator, Auditor, Mempool, Consensus arena (PoW+PoS), Chain explorer
scripts/zk.mjs            ZK prover shared by the test scripts
scripts/e2e.mjs           happy-path end-to-end test
scripts/casos.mjs         section-5 robustness/edge-case coverage
report/reporte.tex        academic report: math behind every design decision (incl. ZK proof and key protection)
docs/auditoria_ia/        AI code audit: prompt, raw findings, fix or justification for each
```

## Known limitations (demo scope)

* Node private keys are stored (encrypted) in one Postgres database, and one passphrase protects them all, so the demo can create
  N nodes on demand. In production each node keeps its own key, ideally in an HSM.
* All nodes are threads inside a single process; PoW hashing and PoS votes are real, and each node holds its own full chain copy, but there is no real network — "broadcast" is an in-process function call and nodes never fork (one reference ledger decides the next block).
* No transfers or double-spend: stake, balance and rewards are internal counters by design (see `report/reporte.tex`), not a currency.
* The HTTP API has no authentication (demo scope): anyone who can reach it can register auditors or call the `/api/demo/*` helpers.
* Timestamps come from the reviewer's clock, checked to within ±5 minutes of the node's clock. For legally strong timestamps, add RFC 3161 or anchor the chain periodically to a public chain.
* HIGH-confidence work is auto-accepted and never appears on the chain. If the business needs accountability for it too, commit a periodic merkle root of those decisions to the chain.
