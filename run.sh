#!/bin/bash
set -eu
flags="-std=c++17 -Wall -Wextra -pedantic -pthread"
g++ $flags -O2 main.cpp -lcrypto -o tests
g++ $flags -O2 bench.cpp -lcrypto -o bench
g++ $flags -g -O1 -fsanitize=address -fno-omit-frame-pointer -no-pie main.cpp -lcrypto -o asan
./tests
ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0} ./asan
echo "scheme,KiB,threads,chunkKiB,key_ms,sign_ms,verify_ms,peak_MiB" > results.csv
for n in 1 1024 262144; do
    for t in 1 4; do
        for c in 0 1; do
            ./bench "$t" "$n" "$c" 1 >> results.csv
        done
    done
done
./bench 1 1024 0 0 >> results.csv
cat results.csv
awk -F, 'NR==2 {if ($6>=100 || $7>=10) exit 1; print "1 KiB: timing checks passed"}' results.csv
