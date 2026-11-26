# CYBERSHIELD – Cryptography & Security Guide

## 1. Cryptographic Primitives Overview

| Algorithm | Type | Standard / Key Size | Purpose in CyberShield |
|---|---|---|---|
| **AES-256-GCM** | Symmetric Authenticated Cipher | 256-bit Key, 96-bit Nonce, 128-bit Tag | Vault Credential Storage & Confidentiality |
| **RSA-OAEP** | Asymmetric Public-Key Cipher | 2048-bit Modulus | Key Exchange & Cryptography Lab Demos |
| **SHA-256** | Cryptographic Hash Function | 256-bit Digest | Message Integrity & Session Token Protection |
| **Argon2id / PBKDF2** | Password KDF | 100,000 Iterations, 16-byte Salt | Master Password & Account Hash Derivation |
| **SHA256withRSA** | Digital Signature | RSA-2048 + SHA-256 | Non-Repudiation & Proven Authorship |

---

## 2. AES-256-GCM Deep Dive

### Why GCM (Galois/Counter Mode)?
Traditional symmetric block cipher modes (such as CBC or ECB) provide **Confidentiality only**. They do not detect if an attacker intercepts and modifies the ciphertext in transit (bit-flipping attack).

AES-GCM is an **AEAD (Authenticated Encryption with Associated Data)** mode:
1. Counter mode (CTR) encrypts the plaintext.
2. The Galois field multiplier computes an authentication tag over the ciphertext and optional Additional Authenticated Data (AAD).
3. Upon decryption, the algorithm recomputes the tag. If a single bit in the ciphertext or nonce has been altered, decryption **fails immediately** with an authentication error.

### Mathematical Parameters:
- **Key ($K$)**: 32 bytes (256 bits).
- **Nonce / IV ($N$)**: 12 bytes (96 bits). Must NEVER be repeated with the same key.
- **Tag ($T$)**: 16 bytes (128 bits).

---

## 3. RSA-2048 and RSA-OAEP

### Why OAEP Padding?
Textbook RSA ($C = M^e \pmod n$) is deterministic and vulnerable to mathematical attacks (e.g., chosen-ciphertext attacks, Coppersmith's theorem). 

**RSA-OAEP (Optimal Asymmetric Encryption Padding)** introduces randomized asymmetric Feistel masking with hash functions (SHA-256). Encrypting the identical plaintext twice with the same public key yields completely different ciphertexts!

### Hybrid Encryption Paradigm:
Asymmetric encryption is computationally slow ($O(k^3)$) and restricted by plaintext length ($M < \text{modulus} - \text{padding}$). In real-world enterprise design, RSA is used only to encrypt a lightweight symmetric key (e.g. 32-byte AES key), and AES-256-GCM encrypts the large file or payload.

---

## 4. One-Way Hashing with SHA-256

A cryptographic hash function $H$ satisfies three mathematical criteria:
1. **Pre-image Resistance (One-Way)**: Given $y$, it is computationally infeasible to find $x$ such that $H(x) = y$.
2. **Second Pre-image Resistance (Weak Collision Resistance)**: Given $x$, it is infeasible to find $x' \neq x$ such that $H(x') = H(x)$.
3. **Collision Resistance (Strong Collision Resistance)**: It is infeasible to find any pair $(x_1, x_2)$ such that $H(x_1) = H(x_2)$.

---

## 5. Password Hashing (Argon2id vs PBKDF2)
Standard hashes (MD5, SHA-1, SHA-256) are designed for speed: modern GPUs can test over 10 billion SHA-256 calculations per second.

CyberShield employs key-stretching functions:
- **Argon2id**: Winner of the Password Hashing Competition. It provides hybrid memory-hardness and time-hardness, neutralizing GPU/ASIC attacks.
- **PBKDF2-HMAC-SHA256**: Uses 100,000 iterations to introduce intentional computational latency, neutralizing online and offline rainbow table attacks.
