# CYBERSHIELD – Database Entity-Relationship Architecture

## 1. Overview
The **CYBERSHIELD** database (`cybershield_db`) is designed according to **Third Normal Form (3NF)** principles to guarantee structural integrity, prevent data redundancy, and enforce strict cybersecurity safeguards.

Sensitive security assets (passwords, master vault keys, cryptographic tokens) are guarded by zero-knowledge storage principles:
- **Zero Raw Passwords**: Plaintext passwords never enter database tables.
- **Client-Side/GCM Cryptographic Isolation**: Vault records store only authenticated ciphertexts, nonces, GCM tags, and KDF salts.
- **Hashed Sessions**: Active authentication tokens are stored strictly as SHA-256 hashes (`session_token_hash`).

---

## 2. Entity-Relationship Diagram (ERD)

```mermaid
erDiagram
    USERS ||--o{ USER_SESSIONS : "authenticates (1:N)"
    USERS ||--o{ PASSWORD_VAULT : "owns (1:N)"
    USERS ||--o{ PHISHING_SCANS : "initiates (1:N)"
    USERS ||--o{ PASSWORD_ANALYSIS : "evaluates (1:N)"
    USERS ||--o{ SECURITY_REPORTS : "receives (1:N)"
    USERS ||--o{ ACTIVITY_LOGS : "triggers (1:N)"
    USERS ||--o{ CRYPTOGRAPHY_OPERATIONS : "executes (1:N)"
    PASSWORD_VAULT ||--o{ VAULT_ENTRIES : "contains (1:N)"

    USERS {
        int user_id PK
        string full_name
        string email UK
        string password_hash
        string role
        timestamp created_at
        string account_status
    }

    USER_SESSIONS {
        int session_id PK
        int user_id FK
        string session_token_hash UK
        timestamp created_at
        timestamp expires_at
    }

    PASSWORD_VAULT {
        int vault_id PK
        int user_id FK
        string vault_name
        timestamp created_at
        timestamp last_unlocked_at
    }

    VAULT_ENTRIES {
        int entry_id PK
        int vault_id FK
        string website_name
        string website_url
        string username
        text encrypted_password
        string encryption_nonce
        string authentication_tag
        string kdf_salt
        timestamp created_at
        timestamp updated_at
    }

    PHISHING_SCANS {
        int scan_id PK
        int user_id FK
        string submitted_content_type
        text submitted_content
        int risk_score
        string classification
        timestamp scan_date
    }

    PASSWORD_ANALYSIS {
        int analysis_id PK
        int user_id FK
        int strength_score
        string strength_level
        timestamp analysis_date
    }

    SECURITY_REPORTS {
        int report_id PK
        int user_id FK
        string report_type
        text report_summary
        timestamp created_at
    }

    ACTIVITY_LOGS {
        int activity_id PK
        int user_id FK
        string activity_type
        text activity_description
        timestamp created_at
    }

    CRYPTOGRAPHY_OPERATIONS {
        int operation_id PK
        int user_id FK
        string operation_type
        string algorithm_name
        string operation_status
        timestamp created_at
    }
```

---

## 3. Relationship Explanations & Referential Integrity

### 1. `users` ➔ `user_sessions` (1 : N)
- **Cardinality**: One User can have Many Sessions across different devices or logins.
- **Foreign Key Constraint**: `user_sessions.user_id REFERENCES users(user_id) ON DELETE CASCADE`.
- **Security Rule**: Deleting a user immediately purges all active session tokens, revoking system access.

### 2. `users` ➔ `password_vault` (1 : N)
- **Cardinality**: One User can own one or more logical Password Vaults (e.g., Personal, Work, Enterprise).
- **Foreign Key Constraint**: `password_vault.user_id REFERENCES users(user_id) ON DELETE CASCADE`.
- **Security Rule**: Eliminating a user account cascades to remove vault definitions.

### 3. `password_vault` ➔ `vault_entries` (1 : N)
- **Cardinality**: One Vault holds Many encrypted credential entries.
- **Foreign Key Constraint**: `vault_entries.vault_id REFERENCES password_vault(vault_id) ON DELETE CASCADE`.
- **Cryptographic Independence**: Every entry maintains its own unique `encryption_nonce` (IV) and `authentication_tag` (GCM) ensuring no nonce reuse occurs across ciphertexts.

### 4. `users` ➔ `phishing_scans` (1 : N)
- **Cardinality**: One User can perform Many threat scans.
- **Foreign Key Constraint**: `phishing_scans.user_id REFERENCES users(user_id) ON DELETE SET NULL`.
- **Privacy Rule**: Allows guest/anonymous scans (`user_id = NULL`), and if a user account is deleted, anonymized threat telemetry can be retained without violating user privacy.

### 5. `users` ➔ `password_analysis` (1 : N)
- **Cardinality**: One User can evaluate multiple password security profiles.
- **Foreign Key Constraint**: `password_analysis.user_id REFERENCES users(user_id) ON DELETE SET NULL`.
- **Hygiene Rule**: Only numerical scores and quality tiers are recorded.

### 6. `users` ➔ `security_reports` (1 : N)
- **Cardinality**: One User receives scheduled or on-demand security intelligence reports.
- **Foreign Key Constraint**: `security_reports.user_id REFERENCES users(user_id) ON DELETE SET NULL`.

### 7. `users` ➔ `activity_logs` (1 : N)
- **Cardinality**: One User action triggers audit log entries (logins, vault unlocks, threat detections).
- **Foreign Key Constraint**: `activity_logs.user_id REFERENCES users(user_id) ON DELETE SET NULL`.
- **Forensic Rule**: Audit trails are preserved for security compliance even if user profiles are terminated.

### 8. `users` ➔ `cryptography_operations` (1 : N)
- **Cardinality**: One User can execute educational cryptographic routines (AES-256-GCM, RSA keygen, digital signing, hashing).
- **Foreign Key Constraint**: `cryptography_operations.user_id REFERENCES users(user_id) ON DELETE SET NULL`.

---

## 4. Key Constraints & Data Security Summary

| Table | Primary Key | Critical Foreign Keys | Unique Constraints | Check Constraints |
|---|---|---|---|---|
| `users` | `user_id` | - | `email` | `role IN ('user', 'admin', 'analyst')`, `account_status IN ('active', 'suspended', 'locked')` |
| `user_sessions` | `session_id` | `user_id` | `session_token_hash` | `expires_at > created_at` |
| `password_vault` | `vault_id` | `user_id` | - | - |
| `vault_entries` | `entry_id` | `vault_id` | - | Nonces and Tags must be non-empty |
| `phishing_scans` | `scan_id` | `user_id` | - | `risk_score BETWEEN 0 AND 100`, `classification IN ('safe', 'suspicious', 'high_risk')` |
| `password_analysis` | `analysis_id` | `user_id` | - | `strength_score BETWEEN 0 AND 100`, `strength_level IN ('very_weak', 'weak', 'moderate', 'strong', 'very_strong')` |
| `security_reports` | `report_id` | `user_id` | - | - |
| `activity_logs` | `activity_id` | `user_id` | - | - |
| `cryptography_operations` | `operation_id` | `user_id` | - | `operation_status IN ('success', 'failed')` |
