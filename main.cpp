#include "rsa.h"
#include <iostream>
using namespace std;

int errors = 0, tests = 0;

void check(bool ok, const char* name) {
    cout << (ok ? "OK    " : "FAIL  ") << name << '\n';
    tests++;
    if (!ok) errors++;
    ERR_clear_error();
}

void runTests(EVP_PKEY* a, EVP_PKEY* b, EVP_PKEY* pub, EVP_PKEY* other) {
    Bytes msg = {'I','U','5'}, sig, second;
    if (!signData(a, msg, sig)) {
        check(false, "PSS signing");
        return;
    }
    check(verify(pub, msg, sig) == 1, "Valid RSA-PSS signature");
    check(sig.size() == 256, "Signature size: 256 bytes");
    check(signData(a, msg, second) && sig != second, "PSS signatures differ");
    check(verify(other, msg, sig) == 0, "Wrong public key rejected");
    check(signData(b, msg, second) && verify(pub, msg, second) == 0,
          "Foreign signature rejected");
    second = sig;
    second[0] ^= 1;
    check(verify(pub, msg, second) == 0, "Damaged signature rejected");
    msg[0] ^= 1;
    check(verify(pub, msg, sig) == 0, "Changed message rejected");
    msg[0] ^= 1;
    check(verify(pub, msg, sig, false) == 0, "Wrong padding rejected");
    check(verify(pub, msg, sig, true, 1) == 1, "Chunked verification");
    check(!signData(nullptr, msg, second), "Missing key rejected");
    check(!signData(a, msg, second, true, 0), "Zero chunk rejected");
    check(signData(a, msg, sig, false) && signData(a, msg, second, false)
          && sig == second && verify(pub, msg, sig, false) == 1,
          "PKCS1 v1.5 signatures match and verify");

    Bytes data;
    data.reserve(limit + 1);
    for (size_t n : {size_t(0), size_t(1), limit}) {
        data.resize(n, 42);
        cout << n << " bytes: ";
        check(signData(a, data, sig, true, 65536)
              && verify(pub, data, sig) == 1, "Boundary case");
    }
    data.push_back(1);
    check(!signData(a, data, second) && verify(pub, data, sig) == -1,
          "Above 256 MiB rejected");
}

int main() {
    EVP_PKEY* a = generateKey();
    EVP_PKEY* b = generateKey();
    EVP_PKEY* pub = publicKey(a);
    EVP_PKEY* other = publicKey(b);
    if (a && b && pub && other) runTests(a, b, pub, other);
    else check(false, "Key generation");
    EVP_PKEY_free(other);
    EVP_PKEY_free(pub);
    EVP_PKEY_free(b);
    EVP_PKEY_free(a);
    cout << tests << " tests, " << errors << " errors\n";
    return errors != 0;
}
