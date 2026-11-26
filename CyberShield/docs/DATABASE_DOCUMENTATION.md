# CYBERSHIELD – Database Schema & Architecture Guide

## 1. Database Overview
The database engine for CyberShield is **PostgreSQL** (`cybershield_db`). The schema adheres strictly to **Third Normal Form (3NF)** with explicit foreign key cascading, check constraints, and performance indexes.

---

## 2. Table Catalog

### 1. `users`
Stores user identities and account credentials.
- `user_id SERIAL PRIMARY KEY`
- `full_name VARCHAR(100) NOT NULL`
- `email VARCHAR(255) NOT NULL UNIQUE`
- `password_hash VARCHAR(255) NOT NULL` (PBKDF2/Argon2 hash format)
- `role VARCHAR(50) DEFAULT 'user' CHECK (role IN ('user', 'admin', 'analyst'))`
- `created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`
- `account_status VARCHAR(20) DEFAULT 'active' CHECK (account_status IN ('active', 'suspended', 'locked'))`

### 2. `user_sessions`
Active user authentication tokens.
- `session_id SERIAL PRIMARY KEY`
- `user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE`
- `session_token_hash VARCHAR(64) NOT NULL UNIQUE` (SHA-256 hash of random bearer token)
- `created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`
- `expires_at TIMESTAMP WITH TIME ZONE NOT NULL`

### 3. `password_vault`
Logical vault containers owned by users.
- `vault_id SERIAL PRIMARY KEY`
- `user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE`
- `vault_name VARCHAR(100) NOT NULL DEFAULT 'Personal Security Vault'`
- `created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`
- `last_unlocked_at TIMESTAMP WITH TIME ZONE`

### 4. `vault_entries`
Authenticated encrypted credential payloads.
- `entry_id SERIAL PRIMARY KEY`
- `vault_id INT NOT NULL REFERENCES password_vault(vault_id) ON DELETE CASCADE`
- `website_name VARCHAR(150) NOT NULL`
- `website_url VARCHAR(500)`
- `username VARCHAR(150) NOT NULL`
- `encrypted_password TEXT NOT NULL` (AES-256-GCM ciphertext hex)
- `encryption_nonce VARCHAR(64) NOT NULL` (Unique 12-byte IV hex)
- `authentication_tag VARCHAR(64) NOT NULL` (16-byte GCM authentication tag hex)
- `kdf_salt VARCHAR(64) NOT NULL` (16-byte random salt hex)
- `created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`
- `updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`

### 5. `phishing_scans`
Audited results of threat scans.
- `scan_id SERIAL PRIMARY KEY`
- `user_id INT REFERENCES users(user_id) ON DELETE SET NULL`
- `submitted_content_type VARCHAR(20) NOT NULL CHECK (submitted_content_type IN ('url', 'email', 'message'))`
- `submitted_content TEXT NOT NULL`
- `risk_score INT NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100)`
- `classification VARCHAR(20) NOT NULL CHECK (classification IN ('safe', 'suspicious', 'high_risk'))`
- `scan_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`

### 6. `password_analysis`
Historical password strength telemetry (Never stores passwords).
- `analysis_id SERIAL PRIMARY KEY`
- `user_id INT REFERENCES users(user_id) ON DELETE SET NULL`
- `strength_score INT NOT NULL CHECK (strength_score >= 0 AND strength_score <= 100)`
- `strength_level VARCHAR(20) NOT NULL CHECK (strength_level IN ('very_weak', 'weak', 'moderate', 'strong', 'very_strong'))`
- `analysis_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`

### 7. `security_reports`
Executive security summaries.
- `report_id SERIAL PRIMARY KEY`
- `user_id INT REFERENCES users(user_id) ON DELETE SET NULL`
- `report_type VARCHAR(50) NOT NULL`
- `report_summary TEXT NOT NULL`
- `created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`

### 8. `activity_logs`
Non-sensitive forensic audit trail.
- `activity_id SERIAL PRIMARY KEY`
- `user_id INT REFERENCES users(user_id) ON DELETE SET NULL`
- `activity_type VARCHAR(50) NOT NULL`
- `activity_description TEXT NOT NULL`
- `created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`

### 9. `cryptography_operations`
Audit records of educational cryptographic operations.
- `operation_id SERIAL PRIMARY KEY`
- `user_id INT REFERENCES users(user_id) ON DELETE SET NULL`
- `operation_type VARCHAR(50) NOT NULL`
- `algorithm_name VARCHAR(50) NOT NULL`
- `operation_status VARCHAR(20) NOT NULL CHECK (operation_status IN ('success', 'failed'))`
- `created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP`

---

## 3. Database Security Controls
1. **Prepared Statements**: Eliminates SQL Injection risks across all queries.
2. **Session Hash Storage**: By storing `session_token_hash` rather than raw tokens, even a read-only database compromise cannot be converted into active session hijackings.
3. **Nonce & Tag Isolation**: Enforces nonce uniqueness and separates tag storage for AES-256-GCM verification.
4. **Data Retention & Right to be Forgotten**: Provides deletion queries for clearing scan logs older than 90 days or on demand.
