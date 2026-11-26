# CYBERSHIELD
### Advanced Cybersecurity & Cryptography Management System

![CyberShield Banner](frontend/css/style.css)

> **University Capstone Project**  
> **Technologies**: C++17, PostgreSQL, OpenSSL, AES-256-GCM, RSA-2048/OAEP, SHA-256, Argon2id/PBKDF2, HTML5, CSS3, Vanilla JavaScript.

---

## 🛡️ Project Overview
**CYBERSHIELD** is an enterprise-grade cybersecurity and applied cryptography management platform. Designed with a zero-knowledge security philosophy and production-minded engineering, it integrates three major defensive modules into a single, cohesive dashboard:

1. **Phishing Detection System**: Multidimensional defensive heuristic analysis of URLs, emails, and messages (IP detection, brand spoofing, TLD risks, urgency linguistic indicators).
2. **Password Security Analyzer & Generator**: Real-time Shannon entropy calculation, dictionary vulnerability defenses, structural ladder checks, and client-side CSPRNG generator.
3. **Secure Password Vault**: Zero-knowledge credential storage powered by **AES-256-GCM** authenticated encryption and **Argon2id / PBKDF2** key derivation with 5-minute auto-locking.
4. **Educational Cryptography Laboratory**: Interactive, live demonstrations of AES-256-GCM (including tamper resistance / authentication failure), RSA-2048 with OAEP, SHA-256 integrity hashing, and RSA digital signatures.

---

## 📁 Repository Directory Structure

```
CyberShield/
├── backend/
│   ├── main.cpp                  # Server entry point & configuration
│   ├── routes.h / routes.cpp     # REST API endpoints & static frontend serving
│   ├── crypto.h / crypto.cpp     # AES-GCM, RSA-OAEP, SHA-256, PBKDF2, Signatures
│   ├── database.h / database.cpp # PostgreSQL connection & thread-safe fallback store
│   ├── auth.h / auth.cpp         # User registration, login, and session tokens
│   ├── phishing.h / phishing.cpp # Heuristic threat detection algorithms
│   ├── password_analyzer.h/.cpp  # Entropy and password policy analyzers
│   ├── vault.h / vault.cpp       # Zero-knowledge vault manager
│   ├── test_runner.cpp           # Automated verification test suite
│   ├── CMakeLists.txt            # CMake build configuration
│   └── vcpkg.json                # Dependency manifest
├── database/
│   ├── database.sql              # Complete PostgreSQL schema, constraints & seed
│   └── ERD.md                    # Entity-Relationship diagram & normalization docs
├── frontend/
│   ├── index.html                # Unified Security Dashboard
│   ├── login.html                # Sign-In portal with quick demo autofills
│   ├── register.html             # User registration
│   ├── phishing.html             # Phishing Detection Module
│   ├── password-analyzer.html    # Password Strength & Generator
│   ├── vault.html                # Authenticated Password Vault
│   ├── cryptography.html         # Educational Cryptography Lab
│   ├── reports.html              # Security Reports Dossier
│   ├── settings.html             # System Configuration & Telemetry Purge
│   ├── css/
│   │   └── style.css             # Enterprise dark glassmorphism SaaS theme
│   └── js/
│       ├── app.js                # Core app, session management, toast notifications
│       ├── auth.js               # Login and registration controllers
│       ├── phishing.js           # Threat scanner and history table controller
│       ├── password.js           # Real-time entropy meter and generator
│       ├── vault.js              # AES-256-GCM vault and auto-lock controller
│       └── crypto.js             # Cryptography Lab interactive controllers
├── config/
│   └── .env.example              # Environment variables template
├── docs/
│   ├── PROJECT_DOCUMENTATION.md  # Architectural specification
│   ├── DATABASE_DOCUMENTATION.md # PostgreSQL catalog and security controls
│   ├── CRYPTOGRAPHY_GUIDE.md     # Deep dive into AES, RSA, SHA, and KDFs
│   ├── INSTALLATION_GUIDE.md     # Windows setup & compilation instructions
│   └── PRESENTATION_GUIDE.md     # 10-minute presentation script & 30 professor Q&A
└── README.md                     # Project overview
```

---

## 🚀 Quick Start on Windows

### 1. Compile & Run Automated Tests
```powershell
cd "CyberShield\backend"

# Build using MSVC compiler:
cl /std:c++17 /EHsc /utf-8 /Fe:cybershield_tests.exe test_runner.cpp crypto.cpp database.cpp auth.cpp phishing.cpp password_analyzer.cpp vault.cpp

# Execute tests:
.\cybershield_tests.exe
```

### 2. Run the Full Platform (Backend + Frontend)
```powershell
# In CyberShield\backend:
cl /std:c++17 /EHsc /utf-8 /Fe:cybershield_server.exe main.cpp routes.cpp crypto.cpp database.cpp auth.cpp phishing.cpp password_analyzer.cpp vault.cpp ws2_32.lib crypt32.lib bcrypt.lib

# Launch the server:
.\cybershield_server.exe
```
Then open your browser to **`http://localhost:8080/index.html`** or **`http://localhost:8080/login.html`**.

### 3. Demo Credentials
- **Administrator**: `admin@cybershield.local` / `CyberShield@2026!`
- **Security Analyst**: `analyst@cybershield.local` / `CyberShield@2026!`
- Quick-fill buttons are provided on the login page for immediate demonstration.

---

## 🔒 Security Principles
- **No Plaintext Passwords**: Neither user account passwords nor vault credentials touch the database in plaintext.
- **Hashed Session Tokens**: Stored as SHA-256 digests in `user_sessions`.
- **Authenticated Integrity**: AES-256-GCM tags detect any unauthorized byte tampering.
- **Constant-Time Verification**: Password verifications use constant-time comparisons to mitigate timing attacks.
