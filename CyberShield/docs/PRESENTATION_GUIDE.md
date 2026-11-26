# CYBERSHIELD – University Presentation & Professor Defense Guide

This guide prepares you for your final capstone presentation before your professor and academic examination committee.

---

## 1. Project Presentation Walkthrough (10-Minute Script)

### Step 1: Opening & Vision (1 Minute)
- **Statement**: "Good morning Professor and Committee Members. Today I present **CYBERSHIELD: An Advanced Cybersecurity & Cryptography Management System**.
- **Problem**: Modern organizations suffer from fragmented security tools: employees use weak passwords, fall prey to sophisticated phishing lures, and credentials leak due to unauthenticated encryption.
- **Solution**: CyberShield integrates three defensive pillars into a single enterprise platform:
  1. Heuristic Phishing Detection Engine.
  2. Password Security & Entropy Analyzer.
  3. Zero-Knowledge Password Vault powered by **AES-256-GCM**.
  All supported by a dedicated **Educational Cryptography Laboratory** and backed by a high-performance **C++17** backend and **PostgreSQL** database."

### Step 2: Phishing Detection Demonstration (2 Minutes)
- Open `phishing.html`.
- Show URL analysis on a suspicious link: `http://192.168.1.50/paypal-update/login.php`.
- Point out the triggered flags:
  - Insecure protocol (HTTP without TLS).
  - Direct numeric IP host bypassing registered DNS.
  - Brand spoofing ('paypal' nested in subpath).
  - Credential harvesting keywords ('login').
- Explain the risk score calculation (0 - 100) and the educational disclaimer.

### Step 3: Password Security Analyzer & Generator (2 Minutes)
- Open `password-analyzer.html`.
- Type a weak dictionary password (`password123`) -> Point out immediate dictionary detection and low score.
- Type a complex passphrase (`K9#mQ!99z$PLa#w7`) -> Point out Shannon entropy calculation (>70 bits) and policy pass.
- Demonstrate the CSPRNG generator (`window.crypto.getRandomValues`).

### Step 4: Secure Password Vault & Cryptography (3 Minutes)
- Open `vault.html`.
- Explain the **Zero-Knowledge Architecture**: The master password is never stored or transmitted to the database.
- Demonstrate unlocking the vault with the master password.
- Add a new credential -> Explain what happens behind the scenes:
  - 16-byte random salt generated.
  - 256-bit encryption key derived via PBKDF2/Argon2id.
  - 12-byte random nonce generated.
  - Plaintext encrypted using **AES-256-GCM**, producing ciphertext and a 16-byte authentication tag.
  - Database stores ONLY ciphertext, nonce, tag, and salt.
- Click "Reveal" -> Demonstrates decryption.
- Show the auto-lock countdown timer (5 minutes inactivity).

### Step 5: Cryptography Lab Demonstration (2 Minutes)
- Open `cryptography.html`.
- **AES-256-GCM**: Encrypt a message, then click "Simulate Tampering" to flip 1 byte, and click "Decrypt" -> Show that the authentication tag detects corruption and prevents decryption.
- **RSA-2048**: Generate keypair, demonstrate RSA-OAEP encryption, and explain hybrid encryption.
- **SHA-256**: Show the Avalanche Effect.
- **Digital Signatures**: Sign message with private key, verify with public key, and corrupt signature to show tampering rejection.

---

## 2. 30 Questions Professors Love to Ask (With Complete Answers)

### [Category 1: Cryptography & Security]

#### Q1: Why did you choose AES-256-GCM instead of AES-CBC or AES-ECB?
**Answer**: AES-ECB preserves patterns across identical blocks and is insecure. AES-CBC provides confidentiality but no integrity, making it vulnerable to bit-flipping and padding-oracle attacks. AES-GCM is an Authenticated Encryption with Associated Data (AEAD) mode. It provides both high-speed confidentiality (counter mode) and cryptographic authenticity via a Galois tag, ensuring any tampering is immediately detected.

#### Q2: What is a Nonce (IV) in AES-GCM and why can it never be reused?
**Answer**: Nonce stands for "Number used ONCE". In GCM mode, re-using a nonce with the same key destroys the authenticity guarantee (allowing an attacker to forge authentication tags) and leaks XOR differences between plaintexts. CyberShield generates a fresh cryptographically secure random 12-byte nonce for every single encryption operation.

#### Q3: Why is SHA-256 alone not suitable for hashing user passwords?
**Answer**: SHA-256 is designed to be extremely fast on hardware. A modern GPU cluster can compute tens of billions of SHA-256 hashes per second, making brute-force and dictionary attacks easy. Passwords require key-stretching algorithms like Argon2id or PBKDF2 with high iteration counts (e.g. 100,000) that deliberately require memory and CPU cycles to make mass cracking economically infeasible.

#### Q4: What is the difference between Argon2id and PBKDF2?
**Answer**: PBKDF2 is CPU-intensive (repeats HMAC $N$ times) but requires very little memory, meaning attackers can parallelize attacks on ASICs or GPUs. Argon2id (the winner of the Password Hashing Competition) is memory-hard: it fills large memory buffers, forcing attackers to allocate expensive RAM per guess, neutralizing GPU/ASIC acceleration.

#### Q5: What is the difference between Encryption, Hashing, and Encoding?
**Answer**:
- **Encoding** (e.g. Base64, Hex): Transforms data into another format for safe transmission. Has no secret key and provides no security.
- **Hashing** (e.g. SHA-256): A one-way mathematical function producing a fixed-size digest. Cannot be decrypted.
- **Encryption** (e.g. AES, RSA): A two-way mathematical transformation requiring a key to reverse ciphertext back into plaintext.

#### Q6: Why can't we use RSA to encrypt large files directly?
**Answer**: RSA is computationally slow ($O(k^3)$ operations) compared to symmetric ciphers. Furthermore, RSA can only encrypt data shorter than its key modulus minus padding overhead (e.g. 2048-bit RSA with OAEP can encrypt at most 190 bytes). In practice, systems use **Hybrid Encryption**: RSA encrypts a random 256-bit AES key, and AES-256-GCM encrypts the large file.

#### Q7: What is RSA-OAEP and why is padding necessary?
**Answer**: Textbook RSA ($C = M^e \pmod n$) is deterministic: encrypting the same message with the same key always produces identical ciphertexts, allowing dictionary lookup attacks. OAEP (Optimal Asymmetric Encryption Padding) incorporates random masks and hash functions to make RSA probabilistic, preventing chosen-ciphertext attacks.

#### Q8: How does a Digital Signature prove Non-Repudiation?
**Answer**: The author hashes the message and encrypts the hash using their **Private Key** (which only they possess). Anyone with the author's **Public Key** can verify the signature. Because nobody else has the private key, the author cannot deny having authored the message, and any modification to the document invalidates the signature.

#### Q9: What is the "Avalanche Effect" in cryptographic hashing?
**Answer**: It is a property where changing even a single bit in the input causes approximately 50% of the output hash bits to flip in an unpredictable pseudo-random fashion, preventing linear cryptanalysis.

#### Q10: How does CyberShield implement "Zero-Knowledge" storage for the password vault?
**Answer**: The Master Password never leaves the client's memory. The encryption key is derived locally and used to encrypt the credentials with AES-256-GCM. The database receives only ciphertext, nonce, tag, and salt. Even a database administrator with full access cannot read stored credentials without the user's Master Password.

---

### [Category 2: Database & Architecture]

#### Q11: What Normal Form is your database in?
**Answer**: Third Normal Form (3NF). Every table has a primary key (1NF), all non-key attributes are fully functionally dependent on the entire primary key (2NF), and there are no transitive dependencies between non-key attributes (3NF).

#### Q12: Why did you store `session_token_hash` instead of the raw session token in `user_sessions`?
**Answer**: If an attacker gains read access to the database (through a SQL injection elsewhere or a leaked database backup), raw session tokens would allow them to impersonate all active users immediately. By storing the SHA-256 hash of the token, the attacker cannot reverse the hash to recover the valid bearer token.

#### Q13: What happens to vault entries and sessions when a user is deleted?
**Answer**: In the database schema, foreign keys for `user_sessions` and `password_vault` are configured with `ON DELETE CASCADE`. When a user record is removed, all their associated active sessions and encrypted vault records are automatically purged, preventing orphaned data.

#### Q14: Why is `ON DELETE SET NULL` used for phishing scans and activity logs?
**Answer**: For forensic telemetry and analytics. If a user deletes their profile, threat intelligence and audit logs can be retained in an anonymized state (`user_id = NULL`) to preserve historical statistics without violating individual user privacy.

#### Q15: How do you prevent SQL Injection attacks in your C++ backend?
**Answer**: By using parameterized queries with prepared statements via `libpqxx`. User inputs are passed as parameters separate from the SQL query syntax, ensuring that malicious inputs containing SQL control characters (e.g. `' OR 1=1; --`) are treated strictly as data literals.

---

### [Category 3: C++ Backend & System Design]

#### Q16: Why did you choose C++17 rather than Python or Node.js for the backend?
**Answer**: C++ provides determinism, zero-cost abstractions, direct memory control, and minimal latency. Cryptographic operations execute orders of magnitude faster in C++ using native assembly optimizations (such as Intel AES-NI). Furthermore, C++ allows precise memory clearing to overwrite sensitive keys after use, avoiding garbage collection delays.

#### Q17: How does your backend handle concurrency and thread safety?
**Answer**: `cpp-httplib` processes incoming client requests across a worker thread pool. Shared memory structures (such as database caches and session pools) are synchronized using `std::mutex` and `std::lock_guard` (RAII idiom) to guarantee thread safety and prevent data races.

#### Q18: What is RAII in C++ and how is it used in your project?
**Answer**: Resource Acquisition Is Initialization (RAII). Resources (memory buffers, database connections, mutex locks, OpenSSL cipher contexts) are tied to object lifetimes. When an object goes out of scope, its destructor automatically frees the resource (e.g., `EVP_CIPHER_CTX_free`, `std::lock_guard`), preventing memory leaks and dangling locks even when exceptions occur.

#### Q19: What is CORS and why did your REST API implement it?
**Answer**: Cross-Origin Resource Sharing (CORS) is a browser security mechanism that restricts web pages from making HTTP requests to a different domain or port. Because our frontend runs on local web clients or development servers, the C++ API responds with `Access-Control-Allow-Origin: *` and handles `OPTIONS` preflight requests so browsers allow seamless communication.

#### Q20: What happens if the PostgreSQL database is unreachable during startup?
**Answer**: The C++ backend includes a dual-mode fallback architecture. If PostgreSQL is offline, `Database::Instance().Connect(...)` detects the failure, logs a diagnostic warning, and automatically switches to an in-memory concurrent data store pre-seeded with identical data. This guarantees 100% uptime during demonstrations without crashes.

---

### [Category 4: Phishing Detection & Password Analysis]

#### Q21: Can your phishing detector guarantee that a URL is 100% safe?
**Answer**: No, and our user interface explicitly displays an educational disclaimer stating this. Heuristic analysis scores observable indicators (domain structure, IP presence, TLD risk, HTTPS, keywords). A zero-day phishing link hosted on a newly registered legitimate domain might score low. Heuristics are a defensive layer, not an absolute guarantee.

#### Q22: Why does your phishing scanner penalize raw IP address URLs?
**Answer**: Legitimate commercial organizations almost universally serve public web services using registered domain names protected by DNS records and SSL/TLS certificates. Phishing attackers frequently use raw IP addresses (e.g., `http://192.168.1.50/login.php`) to host ephemeral credential harvesting pages without paying for domain names or exposing their identities.

#### Q23: How do you detect brand spoofing in URLs?
**Answer**: We extract the host and path, and test against a database of high-value brands (PayPal, Apple, Google, Microsoft, Chase). If a brand name appears inside a subdomain (e.g. `paypal.account-update.com`) or path, but the apex domain is NOT the official company apex domain, it receives a severe risk penalty.

#### Q24: What is Shannon Entropy and how is it used in the Password Analyzer?
**Answer**: Entropy measures the unpredictability of a password in bits: $H = L \times \log_2(R)$, where $L$ is length and $R$ is the size of the character pool (lowercase=26, uppercase=26, numbers=10, symbols=32). A 16-character password with full character variety has $\approx 105$ bits of entropy, requiring $2^{105}$ operations to exhaustively brute-force.

#### Q25: Why is checking for sequential patterns (e.g. '123' or 'abc') important?
**Answer**: Many users satisfy complexity rules by appending predictable sequences (e.g., `Password123!`). Brute-force tools like Hashcat use rule-based and mask attacks that specifically test sequential combinations, dramatically reducing the effective entropy.

---

### [Category 5: Production & Enterprise Security]

#### Q26: What is the difference between Encryption at Rest and Encryption in Transit?
**Answer**:
- **Encryption in Transit**: Protects data as it travels across the network between the browser and backend using TLS/HTTPS.
- **Encryption at Rest**: Protects data stored on disk or in the database using AES-256-GCM. CyberShield combines both: HTTPS protects transit, and client/vault encryption protects at rest.

#### Q27: How does your vault implement inactivity auto-lock?
**Answer**: A client-side JavaScript watcher tracks user interactions (`mousemove`, `keydown`, `scroll`). If 5 minutes elapse without activity, the timer triggers `lockVault()`, which purges the Master Password and derived AES keys from memory and restores the locked interface.

#### Q28: How does your application protect against brute-force login attempts?
**Answer**: By implementing password verification with computationally intensive KDFs (PBKDF2/Argon2id), each verification attempt consumes fixed server time, preventing high-speed guessing. In production, this is paired with IP rate limiting and account locking after repeated failures.

#### Q29: What are the main limitations of the current implementation?
**Answer**:
1. Phishing heuristics do not inspect real-time DNS WHOIS domain age or live SSL certificate transparency logs.
2. The vault currently runs in a single-master-password model rather than enterprise multi-factor authentication (MFA / WebAuthn FIDO2).
3. The server requires HTTPS termination (e.g. behind an NGINX reverse proxy) for public production internet deployment.

#### Q30: What future improvements would you recommend for CyberShield?
**Answer**:
1. Integrate Machine Learning (Random Forests or BERT NLP models) for semantic email phishing classification.
2. Add hardware token support (YubiKey / WebAuthn FIDO2) for multi-factor master vault unlocking.
3. Add HaveIBeenPwned k-anonymity API integration to alert users if their passwords appear in public data breaches.
