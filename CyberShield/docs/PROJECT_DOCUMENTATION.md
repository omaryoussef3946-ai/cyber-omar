# CYBERSHIELD – Comprehensive Project Documentation

## 1. Executive Summary
**CYBERSHIELD** is an integrated, enterprise-grade Cybersecurity and Cryptography Management System designed for academic excellence and operational fidelity. It unites three mission-critical cybersecurity disciplines into a cohesive, high-performance platform:
1. **Defensive Phishing Threat Detection Engine** (Multi-vector heuristic evaluation of URLs, emails, and messages).
2. **Password Security & Entropy Analyzer** (Real-time Shannon entropy measurement, dictionary defense, and CSPRNG generation).
3. **Zero-Knowledge Secure Password Manager** (Authenticated AES-256-GCM encryption with Argon2id/PBKDF2 key derivation).
4. **Interactive Cryptography Laboratory** (Live educational demonstrations of AES-256-GCM, RSA-2048/OAEP, SHA-256 integrity, and Digital Signatures).

---

## 2. System Architecture & Tech Stack

```
+-------------------------------------------------------------------------+
|                        CYBERSHIELD ARCHITECTURE                         |
+-------------------------------------------------------------------------+
|  FRONTEND LAYER (Pure HTML5, CSS3, Vanilla ES6 JavaScript)              |
|  - Enterprise Dark Navy / Cyan / Glassmorphism UI                       |
|  - Zero Heavy Frameworks (High Performance, Low Footprint)              |
|  - Client-side CSPRNG & Real-time Entropy Meter                         |
+----------------------------------+--------------------------------------+
                                   | REST API (HTTP/JSON + CORS)
+----------------------------------v--------------------------------------+
|  BACKEND SERVICES LAYER (C++17 High Performance Engine)                 |
|  - cpp-httplib REST Routing & Static Asset Server                       |
|  - nlohmann/json Structured Serialization                               |
|  - OpenSSL 1.1/3.0 Cryptographic Engine (EVP_CIPHER, EVP_PKEY, RSA-OAEP)|
|  - Heuristic Threat Detection & Password Entropy Analyzers              |
|  - Session Token Security (SHA-256 Hashed Tokens)                       |
+----------------------------------+--------------------------------------+
                                   | libpqxx (Prepared Statements)
+----------------------------------v--------------------------------------+
|  PERSISTENCE LAYER (PostgreSQL 12+)                                     |
|  - Database: cybershield_db                                             |
|  - Zero Plaintext Passwords / Zero Plaintext Keys                       |
|  - AES-256-GCM Encrypted Payloads + Nonces + GCM Auth Tags              |
|  - Multi-tenant Audit Trails & Privacy-Preserving Telemetry Retention  |
+-------------------------------------------------------------------------+
```

---

## 3. Core Modules Specification

### Module 1: Phishing Detection System
- **URL Syntax Analysis**: Validates RFC protocols, hostname structures, paths, and query parameters.
- **Direct IP Detection**: Identifies URLs bypassing DNS domain registration (e.g., `http://192.168.1.50/login.php`).
- **Brand Squatting / Spoofing**: Detects high-value targets (PayPal, Apple, Google, Chase) nested within subdomains or paths.
- **Insecure Protocol Checks**: Penalizes unencrypted HTTP destinations.
- **Linguistic Urgency Analysis**: Flags coercion markers ("suspended in 24 hours", "click immediately") and prize lures.
- **Risk Scoring (0 - 100)**: Transparent weighted score mapped to `Safe` (0-30), `Suspicious` (31-70), and `High Risk` (71-100).

### Module 2: Password Security Analyzer
- **Shannon Entropy Calculation**: `H = L * log2(R)` where `L` is length and `R` is the character pool.
- **Dictionary Vulnerability Check**: Cross-references passwords against notorious dictionary lists.
- **Structural Anomaly Checks**: Catches repeated characters (`aaa`) and sequential ladders (`123`, `abc`).
- **Cryptographic Generator**: Employs `window.crypto.getRandomValues` to ensure unguessable character distributions.

### Module 3: Zero-Knowledge Password Vault
- **Master Password Protection**: The Master Password never leaves the client's memory and is never written to PostgreSQL.
- **Key Derivation (KDF)**: Derives a 256-bit AES operational key using PBKDF2/Argon2 with 100,000 iterations and a random 16-byte salt.
- **Authenticated Encryption (AES-256-GCM)**: Every credential generates a unique 12-byte random nonce and 16-byte authentication tag.
- **Auto-Lock Defense**: Vault state automatically locks after 5 minutes of inactivity.

### Module 4: Cryptography Lab
- **AES-256-GCM Interactive Suite**: Live encryption, decryption, and a tamper simulation button demonstrating authentication failure.
- **RSA-2048 & OAEP**: Generates keypairs, demonstrates public key encryption, and private key decryption.
- **SHA-256 Playground**: Real-time hashing demonstrating the avalanche effect.
- **Digital Signatures**: Signs arbitrary messages with RSA-SHA256 and verifies authenticity.
- **Learning Center**: Pedagogical reference on modern applied cryptography.
