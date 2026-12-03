#pragma once
#include <string>

// Zero-knowledge proof of knowledge of a discrete logarithm (Schnorr, made non-interactive with
// Fiat-Shamir), over NIST P-256 -- the same curve as the reviewers' ECDSA keys.
//
// A reviewer with public key Q = d*G proves they know d WITHOUT revealing anything about d:
//   prover:   k <-$ [1, n-1],  R = k*G,  c = H(Q, R, context) mod n,  s = k + c*d mod n
//   verifier: R on the curve, R != O, 1 <= s < n, and  s*G == R + c*Q
// where H = SHA-256 over the UTF-8 string
//   "ai-ledger/zkpok/v1|" + hex(Q uncompressed) + "|" + hex(R uncompressed) + "|" + context
// (lowercase hex, 130 chars each). Must match frontend/src/zk.ts and scripts/zk.mjs byte for byte.
//
// `context` binds the proof to its purpose and to a single-use server challenge
// ("register|<name>|<challenge>" or "login|<auditor id>|<challenge>"), so a captured proof cannot be
// replayed elsewhere.
namespace zk {

extern const char* kDomain;  // "ai-ledger/zkpok/v1"

struct Proof {
    std::string R_hex;  // 65-byte uncompressed point, hex (130 chars, starts with "04")
    std::string s_hex;  // 32-byte scalar, hex (64 chars)
};

// The Fiat-Shamir challenge c as 64 hex chars (already reduced mod n), or "" if the inputs are
// malformed. Exposed so the API/UI can show the full transcript (R, c, s).
std::string challenge_hex(const std::string& spki_b64, const std::string& R_hex, const std::string& context);

// Full verification as described above. Never throws.
bool verify(const std::string& spki_b64, const Proof& proof, const std::string& context);

// Prover from a PEM private key. Used by the self-test (the browser has its own prover).
// Returns false on malformed input.
bool prove_from_pem(const std::string& private_pem, const std::string& context, Proof& out);

}  // namespace zk
