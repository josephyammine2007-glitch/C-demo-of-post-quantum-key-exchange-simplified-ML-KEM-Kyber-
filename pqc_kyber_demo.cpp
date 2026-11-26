// =====================================================================
//  pqc_kyber_demo.cpp
//  CSC 316 - Educational demo of Post-Quantum Cryptography in C++
//
//  This program shows HOW a lattice-based post-quantum key exchange
//  works, using a simplified version of ML-KEM (CRYSTALS-Kyber), the
//  algorithm NIST standardized in FIPS 203 (August 2024).
//
//  Scenario:
//    Alice and Bob want to agree on a secret key over the Internet.
//    Today they would use RSA or elliptic-curve Diffie-Hellman, which
//    Shor's algorithm on a quantum computer can break. Here they use a
//    lattice scheme based on "Module Learning With Errors" (MLWE),
//    which no known quantum algorithm can solve efficiently.
//
//  !!! EDUCATIONAL ONLY - NOT SECURE FOR REAL USE !!!
//  It leaves out parts of the real standard (NTT speed-ups, ciphertext
//  compression, SHA-3 hashing, the Fujisaki-Okamoto transform against
//  chosen-ciphertext attacks) and uses std::mt19937, which is not a
//  cryptographic random number generator. Real software should use a
//  vetted library such as liboqs or OpenSSL 3.5+ (which has ML-KEM).
//
//  Compile:  g++ -std=c++17 -O2 pqc_kyber_demo.cpp -o pqc_demo
//  Run:      ./pqc_demo        (Windows: pqc_demo.exe)
// =====================================================================

#include <array>
#include <bitset>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <vector>

// ---------------------------------------------------------------------
// Parameters (same as ML-KEM-768, NIST security level 3)
// ---------------------------------------------------------------------
constexpr int N   = 256;   // each polynomial has 256 coefficients
constexpr int Q   = 3329;  // all arithmetic is done modulo this prime
constexpr int K   = 3;     // vectors hold 3 polynomials, matrices are 3x3
constexpr int ETA = 2;     // "small" noise values lie in [-2, 2]

// A polynomial a0 + a1*X + ... + a255*X^255, coefficients modulo Q.
using Poly    = std::array<int32_t, N>;
using PolyVec = std::array<Poly, K>;
using PolyMat = std::array<PolyVec, K>;

// Random number generator (NOT cryptographically secure - demo only).
std::mt19937 rng(std::random_device{}());

// ---------------------------------------------------------------------
// Basic arithmetic in the ring R_q = Z_q[X] / (X^256 + 1)
// ---------------------------------------------------------------------
int32_t modq(int64_t x) {                // bring any integer into [0, Q)
    int64_t r = x % Q;
    return static_cast<int32_t>(r < 0 ? r + Q : r);
}

Poly add(const Poly& a, const Poly& b) {
    Poly r{};
    for (int i = 0; i < N; ++i) r[i] = modq(a[i] + b[i]);
    return r;
}

Poly sub(const Poly& a, const Poly& b) {
    Poly r{};
    for (int i = 0; i < N; ++i) r[i] = modq(a[i] - b[i]);
    return r;
}

// Multiply two polynomials modulo (X^256 + 1).
// Because X^256 = -1, any term that "wraps around" changes sign.
// (Real Kyber does this much faster with the Number Theoretic Transform.)
Poly mul(const Poly& a, const Poly& b) {
    std::array<int64_t, N> acc{};
    for (int i = 0; i < N; ++i) {
        if (a[i] == 0) continue;
        for (int j = 0; j < N; ++j) {
            int64_t prod = static_cast<int64_t>(a[i]) * b[j];
            int k = i + j;
            if (k < N) acc[k] += prod;
            else       acc[k - N] -= prod;      // wrap-around: X^256 = -1
        }
    }
    Poly r{};
    for (int i = 0; i < N; ++i) r[i] = modq(acc[i]);
    return r;
}

// Inner product of two vectors of polynomials: sum of a[i] * b[i]
Poly dot(const PolyVec& a, const PolyVec& b) {
    Poly r{};
    for (int i = 0; i < K; ++i) r = add(r, mul(a[i], b[i]));
    return r;
}

// Matrix (K x K) times vector (K). If transpose = true, uses A^T.
PolyVec matVec(const PolyMat& A, const PolyVec& v, bool transpose) {
    PolyVec r{};
    for (int i = 0; i < K; ++i) {
        Poly sum{};
        for (int j = 0; j < K; ++j)
            sum = add(sum, mul(transpose ? A[j][i] : A[i][j], v[j]));
        r[i] = sum;
    }
    return r;
}

PolyVec addVec(const PolyVec& a, const PolyVec& b) {
    PolyVec r{};
    for (int i = 0; i < K; ++i) r[i] = add(a[i], b[i]);
    return r;
}

// ---------------------------------------------------------------------
// Sampling random polynomials
// ---------------------------------------------------------------------
// Uniformly random polynomial: used for the public matrix A.
Poly sampleUniform() {
    std::uniform_int_distribution<int32_t> dist(0, Q - 1);
    Poly p{};
    for (auto& c : p) c = dist(rng);
    return p;
}

// "Small" polynomial from the centered binomial distribution:
// each coefficient is (sum of ETA random bits) - (sum of ETA random bits),
// so it lies in [-ETA, ETA] and is usually 0 or +/-1.
// These small values are the SECRET and the NOISE ("errors").
Poly sampleSmall() {
    std::uniform_int_distribution<int> bit(0, 1);
    Poly p{};
    for (auto& c : p) {
        int a = 0, b = 0;
        for (int i = 0; i < ETA; ++i) { a += bit(rng); b += bit(rng); }
        c = modq(a - b);
    }
    return p;
}

PolyVec sampleSmallVec() {
    PolyVec v{};
    for (auto& p : v) p = sampleSmall();
    return v;
}

// ---------------------------------------------------------------------
// Encoding a 256-bit message into a polynomial and back
// ---------------------------------------------------------------------
// Bit 0 -> coefficient 0,  bit 1 -> coefficient about Q/2 (1665).
// These are as far apart as possible, so small noise can't confuse them.
Poly encodeMessage(const std::array<uint8_t, 32>& msg) {
    Poly p{};
    for (int i = 0; i < N; ++i) {
        int bitv = (msg[i / 8] >> (i % 8)) & 1;
        p[i] = bitv * ((Q + 1) / 2);
    }
    return p;
}

// Decoding: if a coefficient is closer to Q/2 than to 0, it is a 1 bit.
std::array<uint8_t, 32> decodeMessage(const Poly& p) {
    std::array<uint8_t, 32> msg{};
    for (int i = 0; i < N; ++i) {
        int32_t c = p[i];
        bool isOne = (c > Q / 4) && (c < 3 * Q / 4);
        if (isOne) msg[i / 8] |= static_cast<uint8_t>(1u << (i % 8));
    }
    return msg;
}

// ---------------------------------------------------------------------
// The three algorithms of a KEM (Key Encapsulation Mechanism)
// ---------------------------------------------------------------------
struct PublicKey  { PolyMat A; PolyVec t; };   // t = A*s + e
struct SecretKey  { PolyVec s; };
struct Ciphertext { PolyVec u; Poly v; };

// 1) KeyGen (Alice): pick a small secret s and small noise e,
//    publish  t = A*s + e.
//    Recovering s from (A, t) is the MLWE problem. Without the noise e
//    it would be simple linear algebra; WITH the noise it is believed to
//    be hard for both classical AND quantum computers. Shor's algorithm
//    does not apply, because there is no hidden period to find.
void keyGen(PublicKey& pk, SecretKey& sk) {
    for (int i = 0; i < K; ++i)
        for (int j = 0; j < K; ++j)
            pk.A[i][j] = sampleUniform();
    sk.s = sampleSmallVec();
    PolyVec e = sampleSmallVec();
    pk.t = addVec(matVec(pk.A, sk.s, false), e);
}

// 2) Encapsulate (Bob): hide a random 256-bit message m using Alice's
//    public key:
//        u = A^T * r + e1
//        v = t^T * r + e2 + encode(m)
//    The value m then becomes the shared secret.
Ciphertext encapsulate(const PublicKey& pk, std::array<uint8_t, 32>& sharedSecret) {
    std::uniform_int_distribution<int> byte(0, 255);
    for (auto& b : sharedSecret) b = static_cast<uint8_t>(byte(rng));

    PolyVec r  = sampleSmallVec();
    PolyVec e1 = sampleSmallVec();
    Poly    e2 = sampleSmall();

    Ciphertext ct;
    ct.u = addVec(matVec(pk.A, r, true), e1);
    ct.v = add(add(dot(pk.t, r), e2), encodeMessage(sharedSecret));
    return ct;
}

// 3) Decapsulate (Alice): use the secret s to remove the big terms:
//        v - s^T*u = encode(m) + (e^T*r + e2 - s^T*e1)
//    The leftover is SMALL noise, so rounding recovers m exactly.
//    An attacker without s is left with huge random-looking terms.
std::array<uint8_t, 32> decapsulate(const SecretKey& sk, const Ciphertext& ct,
                                    int& maxNoiseOut) {
    Poly noisy = sub(ct.v, dot(sk.s, ct.u));
    auto m = decodeMessage(noisy);

    // For the demo: measure how big the leftover noise was.
    Poly clean = encodeMessage(m);
    maxNoiseOut = 0;
    for (int i = 0; i < N; ++i) {
        int32_t d = modq(noisy[i] - clean[i]);
        if (d > Q / 2) d = Q - d;               // distance around the circle
        if (d > maxNoiseOut) maxNoiseOut = d;
    }
    return m;
}

// ---------------------------------------------------------------------
// Helpers for printing
// ---------------------------------------------------------------------
std::string toHex(const std::array<uint8_t, 32>& data) {
    std::ostringstream os;
    for (auto b : data) os << std::hex << std::setw(2) << std::setfill('0') << int(b);
    return os.str();
}

void printPolyStart(const std::string& label, const Poly& p, bool centered) {
    std::cout << "  " << label << " = [";
    for (int i = 0; i < 8; ++i) {
        int v = p[i];
        if (centered && v > Q / 2) v -= Q;      // show small values as -2..2
        std::cout << v << (i < 7 ? ", " : ", ...]\n");
    }
}

// ---------------------------------------------------------------------
// Main demonstration
// ---------------------------------------------------------------------
int main() {
    using clock = std::chrono::steady_clock;
    std::cout << "=============================================================\n"
              << "  Post-Quantum Key Exchange Demo (simplified ML-KEM / Kyber)\n"
              << "  Parameters: n=" << N << ", q=" << Q << ", k=" << K
              << ", eta=" << ETA << "  (ML-KEM-768 level)\n"
              << "=============================================================\n\n";

    // ---- Step 1: Alice generates her key pair -------------------------
    auto t0 = clock::now();
    PublicKey pk; SecretKey sk;
    keyGen(pk, sk);
    auto t1 = clock::now();

    std::cout << "[1] Alice generates her key pair\n";
    printPolyStart("secret s[0] (small!)  ", sk.s[0], true);
    printPolyStart("public t[0] (looks random)", pk.t[0], false);
    std::cout << "  -> Alice sends her public key (A, t) to Bob.\n\n";

    // ---- Step 2: Bob encapsulates a shared secret ---------------------
    std::array<uint8_t, 32> bobSecret{};
    auto t2 = clock::now();
    Ciphertext ct = encapsulate(pk, bobSecret);
    auto t3 = clock::now();

    std::cout << "[2] Bob picks a random 256-bit secret and encapsulates it\n"
              << "  Bob's secret:   " << toHex(bobSecret) << "\n"
              << "  -> Bob sends the ciphertext (u, v) to Alice.\n\n";

    // ---- Step 3: Alice decapsulates -----------------------------------
    int maxNoise = 0;
    auto t4 = clock::now();
    auto aliceSecret = decapsulate(sk, ct, maxNoise);
    auto t5 = clock::now();

    std::cout << "[3] Alice decapsulates with her secret key s\n"
              << "  Alice's secret: " << toHex(aliceSecret) << "\n"
              << "  Largest leftover noise: " << maxNoise
              << "  (must stay below q/4 = " << Q / 4 << " to decode correctly)\n\n";

    bool match = (aliceSecret == bobSecret);
    std::cout << "  RESULT: " << (match ? "SUCCESS - both sides share the same key!"
                                        : "FAILURE - keys differ")
              << "\n\n";

    // ---- Step 4: An eavesdropper with a wrong key ---------------------
    SecretKey eve; eve.s = sampleSmallVec();    // Eve guesses a secret key
    int eveNoise = 0;
    auto eveSecret = decapsulate(eve, ct, eveNoise);
    int wrongBits = 0;
    for (int i = 0; i < 32; ++i)
        wrongBits += static_cast<int>(std::bitset<8>(eveSecret[i] ^ bobSecret[i]).count());
    std::cout << "[4] Eve (eavesdropper) intercepts everything but guesses the key\n"
              << "  Eve's result:   " << toHex(eveSecret) << "\n"
              << "  Wrong bits: " << wrongBits << " / 256  (about 128 = pure guessing)\n\n";

    // ---- Step 5: Sizes and timing -------------------------------------
    auto ms = [](auto a, auto b) {
        return std::chrono::duration<double, std::milli>(b - a).count();
    };
    // Size if each coefficient is packed into 12 bits (log2 of 3329).
    int polyBytes = N * 12 / 8;                 // 384 bytes per polynomial
    std::cout << "[5] Sizes and speed (this simplified version)\n"
              << "  Public key t : " << K * polyBytes << " bytes (+32-byte seed for A in real ML-KEM = 1184)\n"
              << "  Ciphertext   : " << (K + 1) * polyBytes
              << " bytes (real ML-KEM-768 compresses this to 1088)\n"
              << "  Compare: X25519 (classical) public key = 32 bytes\n"
              << std::fixed << std::setprecision(2)
              << "  KeyGen: " << ms(t0, t1) << " ms | Encaps: " << ms(t2, t3)
              << " ms | Decaps: " << ms(t4, t5) << " ms\n"
              << "  (Real ML-KEM uses the NTT and runs in microseconds.)\n\n";

    std::cout << "Why a quantum computer does not help the attacker:\n"
              << "  RSA/ECC hide the key in a PERIODIC structure, which Shor's\n"
              << "  algorithm finds. Here the key is hidden by random NOISE in a\n"
              << "  high-dimensional lattice. Finding s from t = A*s + e has no\n"
              << "  known efficient quantum algorithm (Grover gives only a small\n"
              << "  speed-up), which is why NIST chose this approach.\n";

    return match ? 0 : 1;
}
