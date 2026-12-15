#include "rsa.h"
#include <chrono>
#include <future>
#include <iostream>
#include <iomanip>
#include <sys/resource.h>
using namespace std;
using Clock = chrono::steady_clock;

struct Keys {
    EVP_PKEY* key = nullptr;
    EVP_PKEY* pub = nullptr;
    Bytes sig;
};

template<class F>
double measure(int threads, int repeats, F operation) {
    vector<double> times;
    for (int r = 0; r <= repeats; r++) {
        auto start = Clock::now();
        vector<future<bool>> jobs;
        bool ok = true;
        if (threads == 1) ok = operation(0);
        else {
            for (int i = 0; i < threads; i++)
                jobs.push_back(async(launch::async, operation, i));
            for (auto& job : jobs) if (!job.get()) ok = false;
        }
        auto end = Clock::now();
        if (!ok) return -1;
        if (r) times.push_back(chrono::duration<double, milli>(end-start).count());
    }
    sort(times.begin(), times.end());
    return times[repeats / 2];
}

bool bench(int threads, int kib, int chunk, bool pss, Keys* keys) {
    double gen = measure(threads, 5, [&](int i) {
        EVP_PKEY_free(keys[i].key);
        keys[i].key = generateKey();
        return keys[i].key != nullptr;
    });
    if (gen < 0) return false;
    for (int i = 0; i < threads; i++) {
        keys[i].pub = publicKey(keys[i].key);
        if (!keys[i].pub) return false;
    }
    Bytes data(size_t(kib) * 1024, 42);
    size_t step = chunk ? 65536 : limit;
    int repeats = kib > 1024 ? 3 : 21;
    double sign = measure(threads, repeats, [&](int i) {
        return signData(keys[i].key, data, keys[i].sig, pss, step);
    });
    if (sign < 0) return false;
    double verifyTime = measure(threads, repeats, [&](int i) {
        return verify(keys[i].pub, data, keys[i].sig, pss, step) == 1;
    });
    rusage usage{};
    if (verifyTime < 0 || getrusage(RUSAGE_SELF, &usage)) return false;
    cout << fixed << setprecision(4) << (pss ? "PSS" : "v1.5") << ","
         << kib << "," << threads << "," << (chunk ? 64 : 0) << ","
         << gen << "," << sign << "," << verifyTime << ","
         << usage.ru_maxrss / 1024.0 << '\n';
    return true;
}

int main(int argc, char** argv) {
    if (argc != 5) return 1;
    int t, n, c, mode;
    try {
        t = stoi(argv[1]);
        n = stoi(argv[2]);
        c = stoi(argv[3]);
        mode = stoi(argv[4]);
    } catch (...) { return 1; }
    if ((t != 1 && t != 4) || n < 1 || n > 262144 ||
        (c != 0 && c != 1) || (mode != 0 && mode != 1)) return 1;
    Keys keys[4];
    bool ok = false;
    try { ok = bench(t, n, c, mode == 1, keys); }
    catch (...) { cerr << "Benchmark failed\n"; }
    for (auto& k : keys) {
        EVP_PKEY_free(k.key);
        EVP_PKEY_free(k.pub);
    }
    return !ok;
}
