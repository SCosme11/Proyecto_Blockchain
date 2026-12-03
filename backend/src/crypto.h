#pragma once
#include <cstdint>
#include <string>
#include <vector>

// Thin wrappers over OpenSSL 3 (EVP API). All signatures are ECDSA P-256 / SHA-256,
// encoded as raw r||s (64 bytes, hex) — the same format WebCrypto produces in the browser.
namespace crypto {

using Bytes = std::vector<unsigned char>;

Bytes sha256(const void* data, size_t len);
std::string sha256_hex(const std::string& s);
std::string sha256_hex(const Bytes& b);
// Double SHA-256 (as used for Bitcoin headers and merkle nodes).
Bytes sha256d(const void* data, size_t len);

std::string to_hex(const unsigned char* d, size_t n);
inline std::string to_hex(const Bytes& b) { return to_hex(b.data(), b.size()); }
bool from_hex(const std::string& hex, Bytes& out);

std::string base64_encode(const Bytes& b);
bool base64_decode(const std::string& s, Bytes& out);

struct KeyPair {
    std::string private_pem;
    std::string public_spki_b64;
};
KeyPair generate_p256();
// Returns raw r||s signature as 128 hex chars, or "" on failure.
std::string sign_p256(const std::string& private_pem, const std::string& msg);
bool verify_p256(const std::string& spki_b64, const std::string& msg, const std::string& sig_hex);
// SHA-256 of the DER SubjectPublicKeyInfo, hex. Used as the auditor's on-chain identity.
std::string fingerprint(const std::string& spki_b64);
bool is_p256_spki(const std::string& spki_b64);
// The one accepted text form of a public key: strict DER (no trailing bytes) re-encoded as base64
// without whitespace, or "" if invalid. Store and compare keys in this form.
std::string canonical_spki(const std::string& spki_b64);
// Encoded EC point of a P-256 SPKI (as stored in the key), or empty. Used by the ZK verifier.
Bytes public_point(const std::string& spki_b64);

// Cryptographically secure random bytes (OpenSSL RAND_bytes). Throws on failure.
Bytes random_bytes(size_t n);

// ---------- Secrets at rest ----------
// Encrypts `plaintext` (e.g. a node's private key PEM) with a key derived from `passphrase`:
//   key = scrypt(passphrase, salt[16], N=2^15, r=8, p=1) -> 32 bytes
//   AES-256-GCM, iv[12], tag[16]; the format tag is authenticated as AAD.
// Output: "enc:v1:<salt b64>:<iv b64>:<ciphertext b64>:<tag b64>". Throws on failure.
std::string seal_secret(const std::string& plaintext, const std::string& passphrase);
// Inverse of seal_secret. Returns false (out untouched) for a wrong passphrase or any
// tampering (the GCM tag does not verify) or a malformed blob.
bool open_secret(const std::string& sealed, const std::string& passphrase, std::string& out);
bool is_sealed(const std::string& s);

}  // namespace crypto
