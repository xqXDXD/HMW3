#pragma once
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <algorithm>
#include <vector>

using Bytes = std::vector<unsigned char>;
constexpr size_t limit = 256ULL * 1024 * 1024;

EVP_PKEY* generateKey() {
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY* key = nullptr;
    if (!c) return nullptr;
    if (EVP_PKEY_keygen_init(c) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(c, 2048) <= 0 ||
        EVP_PKEY_keygen(c, &key) <= 0) {
        EVP_PKEY_free(key);
        key = nullptr;
    }
    EVP_PKEY_CTX_free(c);
    return key;
}

EVP_PKEY* publicKey(EVP_PKEY* key) {
    if (!key) return nullptr;
    unsigned char* buf = nullptr;
    int n = i2d_PUBKEY(key, &buf);
    const unsigned char* pos = buf;
    EVP_PKEY* pub = n > 0 ? d2i_PUBKEY(nullptr, &pos, n) : nullptr;
    OPENSSL_free(buf);
    return pub;
}

bool setup(EVP_MD_CTX* ctx, EVP_PKEY* key, bool signing, bool pss) {
    EVP_PKEY_CTX* c = nullptr;
    const EVP_MD* md = EVP_sha256();
    if (!ctx || !md || !key) return false;
    int ok = signing ? EVP_DigestSignInit(ctx, &c, md, nullptr, key)
                     : EVP_DigestVerifyInit(ctx, &c, md, nullptr, key);
    if (ok != 1 || !c) return false;
    int mode = pss ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING;
    if (EVP_PKEY_CTX_set_rsa_padding(c, mode) <= 0) return false;
    if (!pss) return true;
    return EVP_PKEY_CTX_set_rsa_mgf1_md(c, md) > 0 &&
           EVP_PKEY_CTX_set_rsa_pss_saltlen(c, 32) > 0;
}

bool update(EVP_MD_CTX* ctx, const Bytes& data, size_t step, bool signing) {
    if (data.size() > limit || step == 0) return false;
    for (size_t i = 0; i < data.size();) {
        size_t n = std::min(step, data.size() - i);
        const auto* p = data.data() + i;
        int ok = signing ? EVP_DigestSignUpdate(ctx, p, n)
                         : EVP_DigestVerifyUpdate(ctx, p, n);
        if (ok != 1) return false;
        i += n;
    }
    return true;
}

bool signData(EVP_PKEY* key, const Bytes& data, Bytes& sig,
              bool pss = true, size_t step = limit) {
    sig.clear();
    Bytes tmp(256);
    size_t n = tmp.size();
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    bool ok = setup(ctx, key, true, pss) && update(ctx, data, step, true)
           && EVP_DigestSignFinal(ctx, tmp.data(), &n) == 1 && n == 256;
    EVP_MD_CTX_free(ctx);
    if (ok) sig.swap(tmp);
    return ok;
}

int verify(EVP_PKEY* pub, const Bytes& data, const Bytes& sig,
           bool pss = true, size_t step = limit) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    int result = -1;
    if (setup(ctx, pub, false, pss) && update(ctx, data, step, false))
        result = EVP_DigestVerifyFinal(ctx, sig.data(), sig.size());
    EVP_MD_CTX_free(ctx);
    return result;
}
