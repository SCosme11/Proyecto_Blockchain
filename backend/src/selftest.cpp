// Offline checks for the cryptographic core. Run: build/ledger_selftest
#include <cctype>
#include <cstdio>
#include <string>
#include <vector>

#include "chain.h"
#include "confidence.h"
#include "crypto.h"
#include "zk.h"

static int failures = 0;
static void check(bool ok, const char* what) {
    std::printf("[%s] %s\n", ok ? " OK " : "FAIL", what);
    if (!ok) ++failures;
}

int main() {
    // SHA-256 test vectors (FIPS 180-2)
    check(crypto::sha256_hex(std::string("")) ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "sha256(\"\")");
    check(crypto::sha256_hex(std::string("abc")) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "sha256(\"abc\")");

    // base64 round trip
    crypto::Bytes in = {0, 1, 2, 250, 251, 252, 253}, out;
    check(crypto::base64_decode(crypto::base64_encode(in), out) && out == in, "base64 round trip");

    // SPKI parsing is strict: trailing bytes or non-canonical base64 do not make a "new" key.
    {
        auto k = crypto::generate_p256();
        crypto::Bytes der;
        crypto::base64_decode(k.public_spki_b64, der);
        crypto::Bytes padded = der;
        padded.push_back(0);
        check(!crypto::is_p256_spki(crypto::base64_encode(padded)), "SPKI with trailing bytes rejected");
        check(crypto::canonical_spki(k.public_spki_b64) == k.public_spki_b64, "canonical_spki is idempotent");
        check(crypto::public_point(k.public_spki_b64).size() == 65, "public_point returns the uncompressed point");
    }

    // ECDSA P-256 sign / verify
    auto kp = crypto::generate_p256();
    std::string msg = "v1|1|abc|code|0.6000|def|APPROVED|x|fpr|1";
    std::string sig = crypto::sign_p256(kp.private_pem, msg);
    check(sig.size() == 128, "signature is raw r||s (64 bytes)");
    check(crypto::verify_p256(kp.public_spki_b64, msg, sig), "ECDSA verify valid signature");
    check(!crypto::verify_p256(kp.public_spki_b64, msg + "x", sig), "ECDSA reject modified message");
    check(crypto::is_p256_spki(kp.public_spki_b64), "SPKI detected as P-256");

    // Secrets at rest: scrypt + AES-256-GCM
    {
        std::string sealed = crypto::seal_secret(kp.private_pem, "correct horse battery");
        std::string back;
        check(crypto::is_sealed(sealed) && sealed.find("PRIVATE KEY") == std::string::npos,
              "seal_secret: output is tagged and contains no plaintext");
        check(crypto::open_secret(sealed, "correct horse battery", back) && back == kp.private_pem,
              "open_secret: right passphrase recovers the key");
        check(!crypto::open_secret(sealed, "wrong passphrase!!", back), "open_secret: wrong passphrase rejected");
        std::string tampered = sealed;
        char& ch = tampered[tampered.size() - 30];
        ch = (ch == 'A') ? 'B' : 'A';
        check(!crypto::open_secret(tampered, "correct horse battery", back), "open_secret: tampered blob rejected (GCM tag)");
        check(crypto::seal_secret("x", "p") != crypto::seal_secret("x", "p"), "seal_secret: random salt/iv per call");
    }

    // Zero-knowledge proof of knowledge (Schnorr NIZK over P-256)
    {
        zk::Proof pf;
        const std::string ctx = "register|Ana|0123abcd";
        check(zk::prove_from_pem(kp.private_pem, ctx, pf) && pf.R_hex.size() == 130 && pf.s_hex.size() == 64,
              "zk: prover produces (R, s)");
        check(zk::verify(kp.public_spki_b64, pf, ctx), "zk: completeness (honest proof verifies)");
        check(!zk::verify(kp.public_spki_b64, pf, ctx + "x"), "zk: proof bound to its context (replay elsewhere fails)");
        auto other = crypto::generate_p256();
        check(!zk::verify(other.public_spki_b64, pf, ctx), "zk: proof does not verify for another public key");
        zk::Proof bad = pf;
        bad.s_hex[63] = bad.s_hex[63] == '0' ? '1' : '0';
        check(!zk::verify(kp.public_spki_b64, bad, ctx), "zk: modified s rejected");
        bad = pf;
        bad.s_hex = std::string(64, '0');
        check(!zk::verify(kp.public_spki_b64, bad, ctx), "zk: s = 0 rejected");
        bad = pf;
        bad.R_hex[129] = bad.R_hex[129] == '0' ? '1' : '0';  // y no longer matches x -> off the curve
        check(!zk::verify(kp.public_spki_b64, bad, ctx), "zk: R off the curve rejected");
        zk::Proof pf2;
        zk::prove_from_pem(kp.private_pem, ctx, pf2);
        check(pf2.R_hex != pf.R_hex && zk::verify(kp.public_spki_b64, pf2, ctx), "zk: fresh randomness per proof");
        check(zk::challenge_hex(kp.public_spki_b64, pf.R_hex, ctx).size() == 64, "zk: transcript challenge c exposed");
        // Non-canonical encodings of the same proof are refused (one proof, one byte string).
        bad = pf;
        for (auto& ch : bad.s_hex) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
        check(bad.s_hex == pf.s_hex || !zk::verify(kp.public_spki_b64, bad, ctx), "zk: upper-case s rejected (canonical hex only)");
        bad = pf;
        bad.R_hex = "02" + pf.R_hex.substr(2, 64);  // compressed form of (maybe) another point
        check(!zk::verify(kp.public_spki_b64, bad, ctx), "zk: compressed R rejected (uncompressed only)");
    }

    // Canonical tx round trip
    chain::TxFields f{42, std::string(64, 'a'), "code", "0.6123", std::string(64, 'b'), "APPROVED",
                      std::string(64, 'c'), std::string(64, 'd'), 1758700000000};
    chain::TxFields g;
    check(chain::parse_canonical(chain::canonical(f), g) && chain::canonical(g) == chain::canonical(f),
          "canonical tx round trip");

    // Merkle: single leaf is the leaf; order matters
    std::string a = crypto::sha256_hex(std::string("a")), b = crypto::sha256_hex(std::string("b"));
    check(chain::merkle_root({a}) == a, "merkle single leaf");
    check(chain::merkle_root({a, b}) != chain::merkle_root({b, a}), "merkle order sensitive");
    // Bitcoin-style odd duplication makes [a,b,a] and [a,b,a,a] share a root (CVE-2012-2459 shape).
    // That is harmless here ONLY because check_block rejects a block that repeats a tx_id; this
    // test documents the property that rule relies on.
    check(chain::merkle_root({a, b, a}) == chain::merkle_root({a, b, a, a}),
          "merkle odd duplication (duplicates are rejected by check_block)");
    check(chain::merkle_root({a, "not-hex"}).empty(), "merkle rejects a malformed leaf");

    // Genesis header hashes deterministically (sanity check for canonical_header/block_hash).
    chain::BlockHeader h = chain::genesis_header();
    check(chain::block_hash(h) == chain::block_hash(chain::genesis_header()), "block_hash is deterministic");

    // meets_difficulty: hex-digit leading zeros, as the guide specifies (not bits).
    check(chain::meets_difficulty("000abc...", 3), "meets_difficulty: 3 leading hex zeros");
    check(!chain::meets_difficulty("00abc...", 3), "meets_difficulty: rejects only 2 leading hex zeros");
    check(chain::meets_difficulty("anything", 0), "meets_difficulty: d=0 always satisfied");

    // PoW disjoint nonces: miner i in [0,N) tries i, i+N, i+2N, ... Two miners can never
    // report the same nonce, because that would require i1 + k1*N == i2 + k2*N with
    // 0<=i1,i2<N, which forces i1 == i2 (mod N) and hence i1 == i2. This is what makes the
    // "smallest winning nonce wins" tie-break well-defined (no real ties are possible).
    {
        const int N = 7;
        bool collision = false;
        for (int i1 = 0; i1 < N && !collision; ++i1)
            for (int i2 = 0; i2 < N && !collision; ++i2) {
                if (i1 == i2) continue;
                for (uint64_t k1 = 0; k1 < 50 && !collision; ++k1)
                    for (uint64_t k2 = 0; k2 < 50 && !collision; ++k2)
                        if (static_cast<uint64_t>(i1) + k1 * N == static_cast<uint64_t>(i2) + k2 * N) collision = true;
            }
        check(!collision, "PoW nonce residue classes never collide across miners");
    }

    // Stake-weighted proposer selection is deterministic: same stake table + same
    // (prev_hash, height, attempt) always picks the same proposer.
    std::vector<chain::StakeEntry> stakes = {{"v1", 10}, {"v2", 20}, {"v3", 70}};
    std::string p1 = chain::select_proposer(stakes, "deadbeef", 42, 0);
    std::string p2 = chain::select_proposer(stakes, "deadbeef", 42, 0);
    check(!p1.empty() && p1 == p2, "select_proposer is deterministic");
    check(chain::select_proposer(stakes, "deadbeef", 43, 0) != "",
          "select_proposer picks someone for a different height");
    check(chain::select_proposer(stakes, "deadbeef", 42, 1) != p1 ||
              chain::select_proposer(stakes, "deadbeef", 42, 2) != p1,
          "select_proposer's attempt counter can change the draw (redraw after a rejection)");
    check(chain::select_proposer({}, "deadbeef", 1, 0).empty(), "select_proposer with no validators returns empty");

    // Selection frequency over many trials should roughly track stake weight (loose bound,
    // just to catch a gross bias rather than verify exact statistics).
    int counts[3] = {0, 0, 0};
    const int trials = 20000;
    for (int i = 0; i < trials; ++i) {
        std::string w = chain::select_proposer(stakes, "seed", i, 0);
        if (w == "v1") ++counts[0];
        else if (w == "v2") ++counts[1];
        else if (w == "v3") ++counts[2];
    }
    double f1 = double(counts[0]) / trials, f2 = double(counts[1]) / trials, f3 = double(counts[2]) / trials;
    check(f1 > 0.05 && f1 < 0.15, "proposer frequency tracks stake (v1 ~10%)");
    check(f2 > 0.15 && f2 < 0.25, "proposer frequency tracks stake (v2 ~20%)");
    check(f3 > 0.60 && f3 < 0.80, "proposer frequency tracks stake (v3 ~70%)");

    // BFT quorum threshold: smallest integer V that is >= 2/3 of the total -- i.e. the
    // smallest V with 3V >= 2*total. Check the lemma directly at and around the exact
    // boundary (total=3k has an exact integer 2/3).
    check(chain::quorum_threshold(100) == 67, "quorum_threshold(100) == 67");
    check(chain::quorum_threshold(10) == 7, "quorum_threshold(10) == 7");
    check(chain::quorum_threshold(3) == 2, "quorum_threshold(3) == 2");
    for (int64_t total = 1; total <= 300; ++total) {
        int64_t V = chain::quorum_threshold(total);
        check(3 * V >= 2 * total, "quorum_threshold satisfies 3V>=2A");
        check(V == 0 || 3 * (V - 1) < 2 * total, "quorum_threshold is the smallest such V");
    }

    // Every lottery ticket must be a positive bet: a table containing a zero or negative stake is
    // refused as a whole (callers pass only the bets > 0 they locked), never silently drawn from.
    check(chain::select_proposer({{"z", 0}, {"y", 5}}, "ab", 1, 0).empty(), "select_proposer: zero-stake ticket refused");
    check(chain::select_proposer({{"n", -5}}, "ab", 1, 0).empty(), "select_proposer: negative stake refused");

    // Domain-separated signing messages (audit BE-1): a proposal signature is never a valid vote,
    // and every PoS field is committed.
    {
        std::vector<chain::StakeEntry> s1 = {{"b", 20}, {"a", 10}}, s2 = {{"a", 10}, {"b", 20}}, s3 = {{"a", 11}, {"b", 20}};
        check(chain::snapshot_root(s1) == chain::snapshot_root(s2), "snapshot_root ignores entry order");
        check(chain::snapshot_root(s1) != chain::snapshot_root(s3), "snapshot_root commits to every stake");
        std::string h(64, 'e');
        std::string root = chain::snapshot_root(s1);
        std::string prop = chain::proposal_message(h, "pos", root, 0, 30);
        std::string vote = chain::vote_message(h, "a", 10, root, 0, 30);
        check(prop != vote && prop.rfind("propose|", 0) == 0 && vote.rfind("vote|", 0) == 0,
              "proposal and vote messages are domain-separated");
        check(chain::proposal_message(h, "pos", root, 1, 30) != prop, "proposal message commits to the attempt");
        check(chain::vote_message(h, "a", 11, root, 0, 30) != vote, "vote message commits to the voter's stake");
        auto kp2 = crypto::generate_p256();
        std::string psig = crypto::sign_p256(kp2.private_pem, prop);
        check(!crypto::verify_p256(kp2.public_spki_b64, vote, psig), "a proposal signature does not verify as a vote");
    }

    // PoS vote-set validation (the casos "voto de un nodo que no es validador o que vota dos
    // veces", "votación exactamente en 2/3", stake inflado).
    {
        std::vector<chain::StakeEntry> snap = {{"a", 10}, {"b", 10}, {"c", 10}};  // total 30, threshold 20
        auto ok = chain::check_vote_set(snap, {{"a", 10}, {"b", 10}}, 30, 20);
        check(ok.empty(), "vote set: exactly 2/3 of stake is accepted");
        auto below = chain::check_vote_set(snap, {{"a", 10}}, 30, 10);
        check(!below.empty(), "vote set: below 2/3 is rejected");
        auto just_below = chain::check_vote_set({{"a", 1}, {"b", 1}, {"c", 1}, {"d", 1}}, {{"a", 1}, {"b", 1}}, 4, 2);
        check(!just_below.empty(), "vote set: 2 of 4 (50%) is rejected");
        auto stranger = chain::check_vote_set(snap, {{"a", 10}, {"b", 10}, {"zz", 10}}, 30, 30);
        check(!stranger.empty(), "vote set: vote from a non-validator is rejected");
        auto twice = chain::check_vote_set(snap, {{"a", 10}, {"a", 10}, {"b", 10}}, 30, 30);
        check(!twice.empty(), "vote set: a validator voting twice is rejected");
        auto inflated = chain::check_vote_set(snap, {{"a", 50}, {"b", 10}}, 30, 60);
        check(!inflated.empty(), "vote set: inflated stake_at_vote is rejected");
        auto bad_total = chain::check_vote_set(snap, {{"a", 10}, {"b", 10}}, 15, 20);
        check(!bad_total.empty(), "vote set: total_stake not matching the snapshot is rejected");
        auto bad_sum = chain::check_vote_set(snap, {{"a", 10}, {"b", 10}}, 30, 30);
        check(!bad_sum.empty(), "vote set: quorum_stake not matching the votes is rejected");
        check(!chain::check_vote_set({}, {}, 0, 0).empty(), "vote set: empty snapshot is rejected");
        check(!chain::check_vote_set({{"a", 10}, {"a", 10}}, {{"a", 10}}, 20, 10).empty(),
              "vote set: duplicate validator in the snapshot is rejected");
        check(!chain::check_vote_set({{"a", 0}, {"b", 0}}, {}, 0, 0).empty(), "vote set: zero total stake is rejected");
        check(chain::kMinDifficultyHexZeros >= 1, "PoW difficulty floor is at least 1 hex zero");
    }

    // Rules engine
    RulesEngine re;
    std::string err;
    if (re.load("rules/confidence_rules.json", err)) {
        Metrics m{"code", 0.95, 1.0, 20, false};
        check(re.classify(m).category == "HIGH", "rules: strong work -> HIGH");
        m.has_external_side_effects = true;
        check(re.classify(m).category == "MEDIUM", "rules: side effects cap -> MEDIUM");
        Metrics low{"data_pipeline", 0.9, 0.1, 50, false};
        check(re.classify(low).category == "LOW", "rules: failing tests -> LOW");
    } else {
        // Not silently skipped: a green run must mean the rules engine was actually tested.
        std::printf("[FAIL] rules (%s) - run ledger_selftest from backend/\n", err.c_str());
        ++failures;
    }

    std::printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "ALL PASSED", failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
