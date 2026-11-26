# C-demo-of-post-quantum-key-exchange-simplified-ML-KEM-Kyber-
C++ demo of post-quantum key exchange using a simplified version of ML-KEM (Kyber)C++ demo of post-quantum key exchange using a simplified version of ML-KEM (Kyber)
# Post-Quantum Key Exchange Demo (Simplified ML-KEM / Kyber)

A C++ program that shows how lattice-based post-quantum cryptography works,
made for my CSC 316 (Computer Security) project at NDU on quantum computing
threats to cryptography.

## Why this matters
Today's encryption (RSA, elliptic curves) can be broken by a large quantum
computer using Shor's algorithm. NIST has standardized new algorithms that
quantum computers can't break efficiently. The main one is **ML-KEM (Kyber)**,
published as FIPS 203 in 2024. This demo is a simplified version of it.

## What the program does
1. **Alice** creates a key pair. Her secret key is small numbers, and her
   public key is `t = A·s + e`, which looks random because of the noise `e`.
2. **Bob** uses Alice's public key to send her a random 256-bit secret.
3. **Alice** uses her secret key to recover Bob's secret, and both now share the same key.
4. **Eve**, an eavesdropper, tries with a wrong key and gets about half the bits wrong (random guessing).
5. It prints the key sizes, showing that post-quantum keys are much larger
   than classical ones (about 1,152 bytes vs 32 bytes for X25519).

## How to run
You need a C++17 compiler (g++, clang, or Visual Studio).

    g++ -std=c++17 -O2 pqc_kyber_demo.cpp -o pqc_demo
    ./pqc_demo

You can also paste the code into an online compiler like onlinegdb.com.

## Example output
    [3] Alice decapsulates with her secret key s
      Largest leftover noise: 125  (must stay below q/4 = 832 to decode correctly)
      RESULT: SUCCESS - both sides share the same key!



## Author
[Joseph Yammine] – Computer Science student, Notre Dame University – Louaize (NDU), Lebanon
