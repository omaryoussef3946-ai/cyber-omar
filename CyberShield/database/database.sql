-- ============================================================================
-- CYBERSHIELD – Advanced Cybersecurity & Cryptography Management System
-- Database Schema: PostgreSQL 12+ (cybershield_db)
-- ============================================================================

-- If creating from scratch in psql or pgAdmin:
-- CREATE DATABASE cybershield_db WITH ENCODING 'UTF8';
-- \c cybershield_db;

-- Drop existing tables in reverse dependency order for clean re-creation
DROP TABLE IF EXISTS cryptography_operations CASCADE;
DROP TABLE IF EXISTS activity_logs CASCADE;
DROP TABLE IF EXISTS security_reports CASCADE;
DROP TABLE IF EXISTS password_analysis CASCADE;
DROP TABLE IF EXISTS phishing_scans CASCADE;
DROP TABLE IF EXISTS vault_entries CASCADE;
DROP TABLE IF EXISTS password_vault CASCADE;
DROP TABLE IF EXISTS user_sessions CASCADE;
DROP TABLE IF EXISTS users CASCADE;

-- ============================================================================
-- 1. USERS TABLE
-- Stores authenticated users of the platform with secure password hashes.
-- Never stores raw passwords.
-- ============================================================================
CREATE TABLE users (
    user_id SERIAL PRIMARY KEY,
    full_name VARCHAR(100) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) DEFAULT 'user' CHECK (role IN ('user', 'admin', 'analyst')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    account_status VARCHAR(20) DEFAULT 'active' CHECK (account_status IN ('active', 'suspended', 'locked'))
);

-- Index for rapid login lookups by email
CREATE INDEX idx_users_email ON users (email);
CREATE INDEX idx_users_status ON users (account_status);

-- ============================================================================
-- 2. USER SESSIONS TABLE
-- Stores active session tokens. Stores SHA-256 hashes of session tokens,
-- not raw tokens, to prevent token leakage in case of database inspection.
-- ============================================================================
CREATE TABLE user_sessions (
    session_id SERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    session_token_hash VARCHAR(64) NOT NULL UNIQUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_sessions_user ON user_sessions (user_id);
CREATE INDEX idx_sessions_token_hash ON user_sessions (session_token_hash);
CREATE INDEX idx_sessions_expires ON user_sessions (expires_at);

-- ============================================================================
-- 3. PASSWORD VAULT TABLE
-- Represents a logical encrypted vault container owned by a user.
-- ============================================================================
CREATE TABLE password_vault (
    vault_id SERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    vault_name VARCHAR(100) NOT NULL DEFAULT 'Personal Security Vault',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    last_unlocked_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_vault_user ON password_vault (user_id);

-- ============================================================================
-- 4. VAULT ENTRIES TABLE
-- Stores encrypted credentials.
-- CRYPTOGRAPHY GUARANTEE:
--   - Plaintext passwords NEVER touch the database.
--   - Encrypted with AES-256-GCM.
--   - Requires encryption_nonce (12-byte IV, hex encoded, 24 chars).
--   - Requires authentication_tag (16-byte GCM tag, hex encoded, 32 chars).
--   - Requires kdf_salt (16-byte random salt, hex encoded, 32 chars).
-- ============================================================================
CREATE TABLE vault_entries (
    entry_id SERIAL PRIMARY KEY,
    vault_id INT NOT NULL REFERENCES password_vault(vault_id) ON DELETE CASCADE,
    website_name VARCHAR(150) NOT NULL,
    website_url VARCHAR(500),
    username VARCHAR(150) NOT NULL,
    encrypted_password TEXT NOT NULL,
    encryption_nonce VARCHAR(64) NOT NULL,
    authentication_tag VARCHAR(64) NOT NULL,
    kdf_salt VARCHAR(64) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_vault_entries_vault ON vault_entries (vault_id);
CREATE INDEX idx_vault_entries_site ON vault_entries (website_name);

-- ============================================================================
-- 5. PHISHING SCANS TABLE
-- Stores results of URL, email, and message threat analyses.
-- Allows deletion of history for privacy retention.
-- ============================================================================
CREATE TABLE phishing_scans (
    scan_id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(user_id) ON DELETE SET NULL,
    submitted_content_type VARCHAR(20) NOT NULL CHECK (submitted_content_type IN ('url', 'email', 'message')),
    submitted_content TEXT NOT NULL,
    risk_score INT NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    classification VARCHAR(20) NOT NULL CHECK (classification IN ('safe', 'suspicious', 'high_risk')),
    scan_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_phishing_user ON phishing_scans (user_id);
CREATE INDEX idx_phishing_date ON phishing_scans (scan_date DESC);
CREATE INDEX idx_phishing_class ON phishing_scans (classification);

-- ============================================================================
-- 6. PASSWORD ANALYSIS TABLE
-- Stores metadata regarding password security evaluations.
-- CRITICAL: Raw passwords are NEVER stored in this table.
-- ============================================================================
CREATE TABLE password_analysis (
    analysis_id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(user_id) ON DELETE SET NULL,
    strength_score INT NOT NULL CHECK (strength_score >= 0 AND strength_score <= 100),
    strength_level VARCHAR(20) NOT NULL CHECK (strength_level IN ('very_weak', 'weak', 'moderate', 'strong', 'very_strong')),
    analysis_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_pwd_analysis_user ON password_analysis (user_id);
CREATE INDEX idx_pwd_analysis_date ON password_analysis (analysis_date DESC);

-- ============================================================================
-- 7. SECURITY REPORTS TABLE
-- Stores generated executive and technical security summaries.
-- ============================================================================
CREATE TABLE security_reports (
    report_id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(user_id) ON DELETE SET NULL,
    report_type VARCHAR(50) NOT NULL,
    report_summary TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_reports_user ON security_reports (user_id);

-- ============================================================================
-- 8. ACTIVITY LOGS TABLE
-- Records non-sensitive audit logs of user actions within the platform.
-- ============================================================================
CREATE TABLE activity_logs (
    activity_id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(user_id) ON DELETE SET NULL,
    activity_type VARCHAR(50) NOT NULL,
    activity_description TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_activity_user ON activity_logs (user_id);
CREATE INDEX idx_activity_date ON activity_logs (created_at DESC);

-- ============================================================================
-- 9. CRYPTOGRAPHY OPERATIONS TABLE
-- Audit log of educational cryptographic demonstrations performed.
-- ============================================================================
CREATE TABLE cryptography_operations (
    operation_id SERIAL PRIMARY KEY,
    user_id INT REFERENCES users(user_id) ON DELETE SET NULL,
    operation_type VARCHAR(50) NOT NULL,
    algorithm_name VARCHAR(50) NOT NULL,
    operation_status VARCHAR(20) NOT NULL CHECK (operation_status IN ('success', 'failed')),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_crypto_user ON cryptography_operations (user_id);

-- ============================================================================
-- SAMPLE SEED DATA
-- Demonstrates realistic platform usage with security-first test records
-- ============================================================================

-- Seed 1: Admin User and Analyst User
-- Passwords hashed with PBKDF2/Argon2 simulation format:
-- 'CyberShield@2026!' -> Hash format: $pbkdf2-sha256$i=100000$salt$hash...
INSERT INTO users (full_name, email, password_hash, role, account_status)
VALUES 
('CyberShield Administrator', 'admin@cybershield.local', '$pbkdf2-sha256$i=100000$04f815a4b791e233$5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8', 'admin', 'active'),
('Security Analyst Demo', 'analyst@cybershield.local', '$pbkdf2-sha256$i=100000$1a2b3c4d5e6f7a8b$4c7d5a8e2b1c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e', 'user', 'active');

-- Seed 2: Default Vault for Admin
INSERT INTO password_vault (user_id, vault_name, last_unlocked_at)
VALUES 
(1, 'Primary Enterprise Vault', CURRENT_TIMESTAMP);

-- Seed 3: Vault Entries with AES-256-GCM ciphertext, nonces, and tags
INSERT INTO vault_entries (vault_id, website_name, website_url, username, encrypted_password, encryption_nonce, authentication_tag, kdf_salt)
VALUES
(1, 'GitHub Enterprise', 'https://github.com', 'sec-lead-cybershield', 'f6d19a3b8417c801e3b5ca90a34ff1b4', '9a8b7c6d5e4f3a2b1c0d9e8f', 'a1b2c3d4e5f60718293a4b5c6d7e8f90', '5f4dcc3b5aa765d61d8327deb882cf99'),
(1, 'Cloudflare Dashboard', 'https://dash.cloudflare.com', 'admin@cybershield.local', '8b3c1d9f4a7e2b6c5d0e1f3a9b8c7d6e', '1f2e3d4c5b6a708192a3b4c5', 'c0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f', '25d55ad283aa400af464c76d713c07ad');

-- Seed 4: Realistic Phishing Scans
INSERT INTO phishing_scans (user_id, submitted_content_type, submitted_content, risk_score, classification)
VALUES
(1, 'url', 'https://secure-login.paypal.account-verify.com/signin', 92, 'high_risk'),
(1, 'url', 'http://192.168.1.50/bank-update/login.html', 88, 'high_risk'),
(1, 'url', 'https://docs.github.com/en/rest', 5, 'safe'),
(1, 'email', 'URGENT: Your bank account will be suspended in 24 hours. Click here to verify your credentials immediately!', 85, 'high_risk'),
(1, 'message', 'Hello team, the weekly security meeting starts at 10:00 AM on Google Meet.', 8, 'safe');

-- Seed 5: Password Security Analyses
INSERT INTO password_analysis (user_id, strength_score, strength_level)
VALUES
(1, 95, 'very_strong'),
(1, 20, 'weak'),
(1, 75, 'strong');

-- Seed 6: Security Reports
INSERT INTO security_reports (user_id, report_type, report_summary)
VALUES
(1, 'Weekly Threat Analysis', 'Total 5 scans performed. 3 high-risk phishing threats neutralized. Vault integrity checked with AES-256-GCM verification.');

-- Seed 7: Activity Logs
INSERT INTO activity_logs (user_id, activity_type, activity_description)
VALUES
(1, 'USER_LOGIN', 'User admin@cybershield.local logged in successfully from authenticated session.'),
(1, 'VAULT_ACCESS', 'Primary Enterprise Vault was unlocked via Master Password key derivation.'),
(1, 'PHISHING_SCAN', 'Scanned suspicious URL: https://secure-login.paypal.account-verify.com (Risk: 92/100).'),
(1, 'CRYPTO_DEMO', 'Executed AES-256-GCM authenticated encryption lab demonstration.');

-- Seed 8: Cryptography Operations Audit
INSERT INTO cryptography_operations (user_id, operation_type, algorithm_name, operation_status)
VALUES
(1, 'SYMMETRIC_ENCRYPT', 'AES-256-GCM', 'success'),
(1, 'ASYMMETRIC_KEYGEN', 'RSA-2048', 'success'),
(1, 'DIGITAL_SIGNATURE', 'RSA-SHA256', 'success'),
(1, 'HASH_INTEGRITY', 'SHA-256', 'success');

-- ============================================================================
-- DEMONSTRATION & ANALYTICS SQL QUERIES FOR PRESENTATION
-- ============================================================================

-- Query 1: INNER JOIN - Retrieve all Vault entries along with their Vault and Owner information
SELECT 
    v.vault_name,
    u.full_name AS owner_name,
    u.email AS owner_email,
    e.entry_id,
    e.website_name,
    e.website_url,
    e.username,
    e.encryption_nonce,
    e.created_at
FROM vault_entries e
INNER JOIN password_vault v ON e.vault_id = v.vault_id
INNER JOIN users u ON v.user_id = u.user_id
WHERE u.account_status = 'active';

-- Query 2: LEFT JOIN - User summary with total scans and total vault items
SELECT 
    u.user_id,
    u.full_name,
    u.email,
    u.role,
    COUNT(DISTINCT s.scan_id) AS total_scans_conducted,
    COUNT(DISTINCT e.entry_id) AS total_vault_credentials_stored
FROM users u
LEFT JOIN phishing_scans s ON u.user_id = s.user_id
LEFT JOIN password_vault v ON u.user_id = v.user_id
LEFT JOIN vault_entries e ON v.vault_id = e.vault_id
GROUP BY u.user_id, u.full_name, u.email, u.role
ORDER BY total_scans_conducted DESC;

-- Query 3: GROUP BY & COUNT - Phishing threats aggregated by classification category
SELECT 
    classification,
    COUNT(*) AS total_scans,
    ROUND(AVG(risk_score), 2) AS average_risk_score,
    MIN(risk_score) AS min_score,
    MAX(risk_score) AS max_score
FROM phishing_scans
GROUP BY classification
ORDER BY average_risk_score DESC;

-- Query 4: UPDATE - Rotate vault item or update timestamp
UPDATE vault_entries
SET updated_at = CURRENT_TIMESTAMP
WHERE entry_id = 1;

-- Query 5: DELETE - Safe cleanup of expired user sessions (Session Hygiene)
DELETE FROM user_sessions
WHERE expires_at < CURRENT_TIMESTAMP;

-- Query 6: DELETE - Privacy retention purge: remove scan history older than 90 days
DELETE FROM phishing_scans
WHERE scan_date < CURRENT_TIMESTAMP - INTERVAL '90 days';
