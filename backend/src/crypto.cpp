#include "crypto.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <cstring>
#include <memory>
#include <stdexcept>

namespace crypto {

namespace {

struct PkeyDel { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct MdCtxDel { void operator()(EVP_MD_CTX* p) const { EVP_MD_CTX_free(p); } };
struct BioDel { void operator()(BIO* p) const { BIO_free(p); } };
struct SigDel { void operator()(ECDSA_SIG* p) const { ECDSA_SIG_free(p); } };
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDel>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, MdCtxDel>;
using BioPtr = std::unique_ptr<BIO, BioDel>;
using SigPtr = std::unique_ptr<ECDSA_SIG, SigDel>;

// Strict: the whole DER must be consumed (no trailing bytes) and re-encode to the same bytes, so
// one key has exactly one accepted encoding and therefore exactly one fingerprint.
PkeyPtr load_spki(const std::string& spki_b64) {
    Bytes der;
    if (!base64_decode(spki_b64, der) || der.empty()) return nullptr;
    const unsigned char* p = der.data();
    PkeyPtr key(d2i_PUBKEY(nullptr, &p, static_cast<long>(der.size())));
    if (!key || p != der.data() + der.size()) return nullptr;
    int n = i2d_PUBKEY(key.get(), nullptr);
    if (n != static_cast<int>(der.size())) return nullptr;
    Bytes again(static_cast<size_t>(n));
    unsigned char* q = again.data();
    if (i2d_PUBKEY(key.get(), &q) != n || again != der) return nullptr;
    return key;
}

}  // namespace

Bytes sha256(const void* data, size_t len) {
    Bytes out(32);
    unsigned int n = 0;
    if (EVP_Digest(data, len, out.data(), &n, EVP_sha256(), nullptr) != 1 || n != 32)
        throw std::runtime_error("SHA-256 failed");  // never return a silent all-zero digest
    return out;
}

Bytes sha256d(const void* data, size_t len) {
    Bytes first = sha256(data, len);
    return sha256(first.data(), first.size());
}

std::string sha256_hex(const std::string& s) { return to_hex(sha256(s.data(), s.size())); }
std::string sha256_hex(const Bytes& b) { return to_hex(sha256(b.data(), b.size())); }

std::string to_hex(const unsigned char* d, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string out(n * 2, '0');
    for (size_t i = 0; i < n; ++i) {
        out[2 * i] = digits[d[i] >> 4];
        out[2 * i + 1] = digits[d[i] & 0xF];
    }
    return out;
}

bool from_hex(const std::string& hex, Bytes& out) {
    if (hex.size() % 2) return false;
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.resize(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = val(hex[2 * i]), lo = val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<unsigned char>((hi << 4) | lo);
    }
    return true;
}

std::string base64_encode(const Bytes& b) {
    if (b.empty()) return "";
    std::string out(4 * ((b.size() + 2) / 3), '\0');
    int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&out[0]), b.data(), static_cast<int>(b.size()));
    out.resize(n);
    return out;
}

bool base64_decode(const std::string& in, Bytes& out) {
    std::string s;
    s.reserve(in.size());
    for (char c : in)
        if (c != '\n' && c != '\r' && c != ' ') s.push_back(c);
    if (s.empty()) {
        out.clear();
        return true;
    }
    if (s.size() % 4) return false;
    out.resize(3 * s.size() / 4);
    int n = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(s.data()), static_cast<int>(s.size()));
    if (n < 0) return false;
    size_t pad = 0;
    if (s.back() == '=') ++pad;
    if (s.size() > 1 && s[s.size() - 2] == '=') ++pad;
    out.resize(static_cast<size_t>(n) - pad);
    return true;
}

KeyPair generate_p256() {
    PkeyPtr pkey(EVP_EC_gen("P-256"));
    if (!pkey) throw std::runtime_error("EC key generation failed");

    BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_PrivateKey(bio.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
        throw std::runtime_error("cannot serialise the private key");
    char* data = nullptr;
    long len = BIO_get_mem_data(bio.get(), &data);
    if (len <= 0 || !data) throw std::runtime_error("cannot serialise the private key");

    KeyPair kp;
    kp.private_pem.assign(data, static_cast<size_t>(len));
    OPENSSL_cleanse(data, static_cast<size_t>(len));
    int dlen = i2d_PUBKEY(pkey.get(), nullptr);
    if (dlen <= 0) throw std::runtime_error("cannot serialise the public key");
    Bytes der(static_cast<size_t>(dlen));
    unsigned char* p = der.data();
    if (i2d_PUBKEY(pkey.get(), &p) != dlen) throw std::runtime_error("cannot serialise the public key");
    kp.public_spki_b64 = base64_encode(der);
    return kp;
}

std::string sign_p256(const std::string& private_pem, const std::string& msg) {
    BioPtr bio(BIO_new_mem_buf(private_pem.data(), static_cast<int>(private_pem.size())));
    PkeyPtr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    if (!pkey) return "";
    MdCtxPtr ctx(EVP_MD_CTX_new());
    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) return "";
    size_t len = 0;
    auto m = reinterpret_cast<const unsigned char*>(msg.data());
    if (EVP_DigestSign(ctx.get(), nullptr, &len, m, msg.size()) != 1) return "";
    Bytes der(len);
    if (EVP_DigestSign(ctx.get(), der.data(), &len, m, msg.size()) != 1) return "";

    const unsigned char* p = der.data();
    SigPtr sig(d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(len)));
    if (!sig) return "";
    const BIGNUM *r = nullptr, *s = nullptr;
    ECDSA_SIG_get0(sig.get(), &r, &s);
    unsigned char raw[64];
    BN_bn2binpad(r, raw, 32);
    BN_bn2binpad(s, raw + 32, 32);
    return to_hex(raw, 64);
}

bool verify_p256(const std::string& spki_b64, const std::string& msg, const std::string& sig_hex) {
    PkeyPtr pkey = load_spki(spki_b64);
    if (!pkey) return false;
    Bytes raw;
    if (!from_hex(sig_hex, raw) || raw.size() != 64) return false;

    // WebCrypto emits raw r||s; OpenSSL verifies DER, so re-encode.
    SigPtr sig(ECDSA_SIG_new());
    BIGNUM* r = BN_bin2bn(raw.data(), 32, nullptr);
    BIGNUM* s = BN_bin2bn(raw.data() + 32, 32, nullptr);
    if (!r || !s || ECDSA_SIG_set0(sig.get(), r, s) != 1) {
        BN_free(r);
        BN_free(s);
        return false;
    }
    int dlen = i2d_ECDSA_SIG(sig.get(), nullptr);
    if (dlen <= 0) return false;
    Bytes der(static_cast<size_t>(dlen));
    unsigned char* q = der.data();
    if (i2d_ECDSA_SIG(sig.get(), &q) != dlen) return false;

    MdCtxPtr ctx(EVP_MD_CTX_new());
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) return false;
    return EVP_DigestVerify(ctx.get(), der.data(), der.size(),
                            reinterpret_cast<const unsigned char*>(msg.data()), msg.size()) == 1;
}

std::string fingerprint(const std::string& spki_b64) {
    Bytes der;
    if (!base64_decode(spki_b64, der)) return "";
    return sha256_hex(der);
}

std::string canonical_spki(const std::string& spki_b64) {
    PkeyPtr key = load_spki(spki_b64);
    if (!key) return "";
    Bytes der;
    base64_decode(spki_b64, der);  // load_spki proved it decodes and is already canonical DER
    return base64_encode(der);     // canonical base64 text (no whitespace)
}

Bytes public_point(const std::string& spki_b64) {
    if (!is_p256_spki(spki_b64)) return {};
    PkeyPtr key = load_spki(spki_b64);
    size_t len = 0;
    if (!key || EVP_PKEY_get_octet_string_param(key.get(), "pub", nullptr, 0, &len) != 1) return {};
    Bytes out(len);
    if (EVP_PKEY_get_octet_string_param(key.get(), "pub", out.data(), out.size(), &len) != 1) return {};
    out.resize(len);
    return out;
}

bool is_p256_spki(const std::string& spki_b64) {
    PkeyPtr pkey = load_spki(spki_b64);
    if (!pkey || !EVP_PKEY_is_a(pkey.get(), "EC")) return false;
    char group[64] = {0};
    size_t glen = 0;
    if (EVP_PKEY_get_utf8_string_param(pkey.get(), "group", group, sizeof(group), &glen) != 1) return false;
    std::string g(group, glen);
    return g == "prime256v1" || g == "P-256";
}

Bytes random_bytes(size_t n) {
    Bytes out(n);
    if (n && RAND_bytes(out.data(), static_cast<int>(n)) != 1) throw std::runtime_error("RAND_bytes failed");
    return out;
}

namespace {

constexpr const char* kSealTag = "enc:v1";
struct CipherDel { void operator()(EVP_CIPHER_CTX* p) const { EVP_CIPHER_CTX_free(p); } };
using CipherPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherDel>;

// scrypt(passphrase, salt) -> 32-byte AES key. N=2^15, r=8, p=1 (~32 MiB, ~0.1 s): slow enough to
// make offline guessing of the passphrase expensive, fast enough to unlock 20 node keys at startup.
bool derive_key(const std::string& passphrase, const Bytes& salt, unsigned char key[32]) {
    return EVP_PBE_scrypt(passphrase.data(), passphrase.size(), salt.data(), salt.size(), 1ULL << 15, 8, 1,
                          64ULL * 1024 * 1024, key, 32) == 1;
}

std::vector<std::string> split(const std::string& s, char sep) {
    std::vector<std::string> out;
    size_t start = 0;
    for (;;) {
        size_t p = s.find(sep, start);
        out.push_back(s.substr(start, p == std::string::npos ? std::string::npos : p - start));
        if (p == std::string::npos) return out;
        start = p + 1;
    }
}

}  // namespace

bool is_sealed(const std::string& s) { return s.rfind(std::string(kSealTag) + ":", 0) == 0; }

std::string seal_secret(const std::string& plaintext, const std::string& passphrase) {
    Bytes salt = random_bytes(16), iv = random_bytes(12);
    unsigned char key[32];
    if (!derive_key(passphrase, salt, key)) throw std::runtime_error("scrypt failed");

    CipherPtr ctx(EVP_CIPHER_CTX_new());
    Bytes ct(plaintext.size() + 16), tag(16);
    int len = 0, total = 0;
    bool ok = ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, iv.data()) == 1 &&
              EVP_EncryptUpdate(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char*>(kSealTag),
                                static_cast<int>(std::strlen(kSealTag))) == 1 &&
              EVP_EncryptUpdate(ctx.get(), ct.data(), &len, reinterpret_cast<const unsigned char*>(plaintext.data()),
                                static_cast<int>(plaintext.size())) == 1;
    total = len;
    ok = ok && EVP_EncryptFinal_ex(ctx.get(), ct.data() + total, &len) == 1;
    total += len;
    ok = ok && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag.data()) == 1;
    OPENSSL_cleanse(key, sizeof(key));
    if (!ok) throw std::runtime_error("AES-256-GCM encryption failed");
    ct.resize(static_cast<size_t>(total));
    return std::string(kSealTag) + ":" + base64_encode(salt) + ":" + base64_encode(iv) + ":" + base64_encode(ct) +
           ":" + base64_encode(tag);
}

bool open_secret(const std::string& sealed, const std::string& passphrase, std::string& out) {
    if (!is_sealed(sealed)) return false;
    auto parts = split(sealed.substr(std::strlen(kSealTag) + 1), ':');
    if (parts.size() != 4) return false;
    Bytes salt, iv, ct, tag;
    if (!base64_decode(parts[0], salt) || !base64_decode(parts[1], iv) || !base64_decode(parts[2], ct) ||
        !base64_decode(parts[3], tag) || salt.size() != 16 || iv.size() != 12 || tag.size() != 16)
        return false;
    unsigned char key[32];
    if (!derive_key(passphrase, salt, key)) return false;

    CipherPtr ctx(EVP_CIPHER_CTX_new());
    Bytes pt(ct.size() + 16);
    int len = 0, total = 0;
    bool ok = ctx && EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, iv.data()) == 1 &&
              EVP_DecryptUpdate(ctx.get(), nullptr, &len, reinterpret_cast<const unsigned char*>(kSealTag),
                                static_cast<int>(std::strlen(kSealTag))) == 1 &&
              EVP_DecryptUpdate(ctx.get(), pt.data(), &len, ct.data(), static_cast<int>(ct.size())) == 1;
    total = len;
    ok = ok && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data()) == 1 &&
         EVP_DecryptFinal_ex(ctx.get(), pt.data() + total, &len) == 1;  // fails if the tag doesn't match
    OPENSSL_cleanse(key, sizeof(key));
    if (!ok) {
        OPENSSL_cleanse(pt.data(), pt.size());
        return false;
    }
    total += len;
    out.assign(reinterpret_cast<const char*>(pt.data()), static_cast<size_t>(total));
    OPENSSL_cleanse(pt.data(), pt.size());
    return true;
}

}  // namespace crypto
