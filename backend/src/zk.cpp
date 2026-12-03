// OpenSSL 3+ marks the low-level EC_POINT API deprecated but still ships it (also in 4.x); it is
// the only public API for raw point arithmetic, which a Schnorr proof needs.
#define OPENSSL_SUPPRESS_DEPRECATED
#include "zk.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <memory>

#include "crypto.h"

namespace zk {

const char* kDomain = "ai-ledger/zkpok/v1";

namespace {

struct GroupDel { void operator()(EC_GROUP* p) const { EC_GROUP_free(p); } };
struct PointDel { void operator()(EC_POINT* p) const { EC_POINT_free(p); } };
struct BnDel { void operator()(BIGNUM* p) const { BN_clear_free(p); } };
struct CtxDel { void operator()(BN_CTX* p) const { BN_CTX_free(p); } };
struct PkeyDel { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct BioDel { void operator()(BIO* p) const { BIO_free(p); } };  // used by prove_from_pem
using GroupPtr = std::unique_ptr<EC_GROUP, GroupDel>;
using PointPtr = std::unique_ptr<EC_POINT, PointDel>;
using BnPtr = std::unique_ptr<BIGNUM, BnDel>;
using CtxPtr = std::unique_ptr<BN_CTX, CtxDel>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDel>;

GroupPtr p256() { return GroupPtr(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)); }

crypto::Bytes spki_point(const std::string& spki_b64) { return crypto::public_point(spki_b64); }

// Parses an encoded point and re-encodes it uncompressed; rejects off-curve points and infinity.
PointPtr decode_point(const EC_GROUP* g, const crypto::Bytes& enc, BN_CTX* bn) {
    PointPtr pt(EC_POINT_new(g));
    if (!pt || enc.empty() || EC_POINT_oct2point(g, pt.get(), enc.data(), enc.size(), bn) != 1) return nullptr;
    if (EC_POINT_is_at_infinity(g, pt.get()) || EC_POINT_is_on_curve(g, pt.get(), bn) != 1) return nullptr;
    return pt;
}

std::string encode_point(const EC_GROUP* g, const EC_POINT* pt, BN_CTX* bn) {
    unsigned char buf[65];
    size_t n = EC_POINT_point2oct(g, pt, POINT_CONVERSION_UNCOMPRESSED, buf, sizeof(buf), bn);
    return n == 65 ? crypto::to_hex(buf, 65) : "";
}

// c = SHA-256(domain|Q|R|context) mod n
BnPtr hash_challenge(const EC_GROUP* g, const std::string& Q_hex, const std::string& R_hex,
                     const std::string& context, BN_CTX* bn) {
    std::string msg = std::string(kDomain) + "|" + Q_hex + "|" + R_hex + "|" + context;
    crypto::Bytes h = crypto::sha256(msg.data(), msg.size());
    BnPtr c(BN_bin2bn(h.data(), static_cast<int>(h.size()), nullptr));
    if (!c || BN_nnmod(c.get(), c.get(), EC_GROUP_get0_order(g), bn) != 1) return nullptr;
    return c;
}

std::string bn_hex32(const BIGNUM* b) {
    unsigned char buf[32];
    if (BN_bn2binpad(b, buf, 32) != 32) return "";
    return crypto::to_hex(buf, 32);
}

}  // namespace

std::string challenge_hex(const std::string& spki_b64, const std::string& R_hex, const std::string& context) {
    GroupPtr g = p256();
    CtxPtr bn(BN_CTX_new());
    crypto::Bytes q = spki_point(spki_b64), r;
    if (!g || !bn || q.empty() || !crypto::from_hex(R_hex, r)) return "";
    PointPtr Q = decode_point(g.get(), q, bn.get()), R = decode_point(g.get(), r, bn.get());
    if (!Q || !R) return "";
    BnPtr c = hash_challenge(g.get(), encode_point(g.get(), Q.get(), bn.get()), encode_point(g.get(), R.get(), bn.get()),
                             context, bn.get());
    return c ? bn_hex32(c.get()) : "";
}

bool verify(const std::string& spki_b64, const Proof& proof, const std::string& context) {
    GroupPtr g = p256();
    CtxPtr bn(BN_CTX_new());
    if (!g || !bn) return false;
    crypto::Bytes q = spki_point(spki_b64), r, s_bytes;
    if (q.empty() || proof.R_hex.size() != 130 || proof.s_hex.size() != 64 || !crypto::from_hex(proof.R_hex, r) ||
        !crypto::from_hex(proof.s_hex, s_bytes))
        return false;
    PointPtr Q = decode_point(g.get(), q, bn.get()), R = decode_point(g.get(), r, bn.get());
    if (!Q || !R) return false;
    // One accepted encoding per proof: R must be exactly its canonical uncompressed lowercase hex
    // (a hybrid 06/07 prefix or uppercase hex would otherwise still verify -- malleability).
    if (encode_point(g.get(), R.get(), bn.get()) != proof.R_hex) return false;
    // Likewise s must be lowercase hex.
    for (char ch : proof.s_hex)
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;

    const BIGNUM* n = EC_GROUP_get0_order(g.get());
    BnPtr s(BN_bin2bn(s_bytes.data(), 32, nullptr));
    if (!s || BN_is_zero(s.get()) || BN_cmp(s.get(), n) >= 0) return false;

    // Hash the canonical (re-encoded) points, exactly what the prover hashed.
    BnPtr c = hash_challenge(g.get(), encode_point(g.get(), Q.get(), bn.get()), encode_point(g.get(), R.get(), bn.get()),
                             context, bn.get());
    if (!c) return false;

    // lhs = s*G ; rhs = R + c*Q
    PointPtr lhs(EC_POINT_new(g.get())), cQ(EC_POINT_new(g.get())), rhs(EC_POINT_new(g.get()));
    if (!lhs || !cQ || !rhs) return false;
    if (EC_POINT_mul(g.get(), lhs.get(), s.get(), nullptr, nullptr, bn.get()) != 1) return false;
    if (EC_POINT_mul(g.get(), cQ.get(), nullptr, Q.get(), c.get(), bn.get()) != 1) return false;
    if (EC_POINT_add(g.get(), rhs.get(), R.get(), cQ.get(), bn.get()) != 1) return false;
    return EC_POINT_cmp(g.get(), lhs.get(), rhs.get(), bn.get()) == 0;
}

bool prove_from_pem(const std::string& private_pem, const std::string& context, Proof& out) {
    std::unique_ptr<BIO, BioDel> bio(BIO_new_mem_buf(private_pem.data(), static_cast<int>(private_pem.size())));
    PkeyPtr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    if (!pkey) return false;
    BIGNUM* d_raw = nullptr;
    if (EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_PRIV_KEY, &d_raw) != 1) return false;
    BnPtr d(d_raw);

    GroupPtr g = p256();
    CtxPtr bn(BN_CTX_new());
    if (!g || !bn) return false;
    const BIGNUM* n = EC_GROUP_get0_order(g.get());

    PointPtr Q(EC_POINT_new(g.get())), R(EC_POINT_new(g.get()));
    BnPtr k(BN_new()), s(BN_new());
    if (!Q || !R || !k || !s) return false;
    if (EC_POINT_mul(g.get(), Q.get(), d.get(), nullptr, nullptr, bn.get()) != 1) return false;
    do {  // k uniform in [1, n-1]
        if (BN_priv_rand_range(k.get(), n) != 1) return false;
    } while (BN_is_zero(k.get()));
    if (EC_POINT_mul(g.get(), R.get(), k.get(), nullptr, nullptr, bn.get()) != 1) return false;

    std::string R_hex = encode_point(g.get(), R.get(), bn.get());
    BnPtr c = hash_challenge(g.get(), encode_point(g.get(), Q.get(), bn.get()), R_hex, context, bn.get());
    if (!c) return false;
    // s = k + c*d mod n
    if (BN_mod_mul(s.get(), c.get(), d.get(), n, bn.get()) != 1) return false;
    if (BN_mod_add(s.get(), s.get(), k.get(), n, bn.get()) != 1) return false;
    out.R_hex = R_hex;
    out.s_hex = bn_hex32(s.get());
    return !out.s_hex.empty();
}

}  // namespace zk
