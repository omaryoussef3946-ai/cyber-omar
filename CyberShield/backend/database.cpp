#include "database.h"
#include <chrono>
#include <iomanip>
#include <sstream>
#include <algorithm>
#include <iostream>

#if defined(HAVE_LIBPQXX)
#include <pqxx/pqxx>
#endif

namespace CyberShield {

Database& Database::Instance() {
    static Database instance;
    return instance;
}

Database::Database() {
    SeedDefaultMemoryData();
}

std::string Database::CurrentTimestamp() const {
    auto now = std::chrono::system_clock::now();
    auto in_time_t = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    ss << std::put_time(std::gmtime(&in_time_t), "%Y-%m-%d %H:%M:%SZ");
    return ss.str();
}

void Database::SeedDefaultMemoryData() {
    std::lock_guard<std::mutex> lock(db_mutex_);

    // Seed Admin User (Password: CyberShield@2026!)
    UserRecord admin;
    admin.user_id = next_user_id_++;
    admin.full_name = "CyberShield Administrator";
    admin.email = "admin@cybershield.local";
    admin.password_hash = "$pbkdf2-sha256$i=100000$04f815a4b791e233$5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
    admin.role = "admin";
    admin.created_at = CurrentTimestamp();
    admin.account_status = "active";
    users_.push_back(admin);

    // Seed Analyst Demo User
    UserRecord analyst;
    analyst.user_id = next_user_id_++;
    analyst.full_name = "Security Analyst Demo";
    analyst.email = "analyst@cybershield.local";
    analyst.password_hash = "$pbkdf2-sha256$i=100000$1a2b3c4d5e6f7a8b$4c7d5a8e2b1c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e";
    analyst.role = "user";
    analyst.created_at = CurrentTimestamp();
    analyst.account_status = "active";
    users_.push_back(analyst);

    // Seed Vault for Admin
    VaultRecord v;
    v.vault_id = next_vault_id_++;
    v.user_id = admin.user_id;
    v.vault_name = "Primary Enterprise Vault";
    v.created_at = CurrentTimestamp();
    v.last_unlocked_at = CurrentTimestamp();
    vaults_.push_back(v);

    // Seed Vault Entries
    VaultEntryRecord e1;
    e1.entry_id = next_entry_id_++;
    e1.vault_id = v.vault_id;
    e1.website_name = "GitHub Enterprise";
    e1.website_url = "https://github.com";
    e1.username = "sec-lead-cybershield";
    e1.encrypted_password = "f6d19a3b8417c801e3b5ca90a34ff1b4";
    e1.encryption_nonce = "9a8b7c6d5e4f3a2b1c0d9e8f";
    e1.authentication_tag = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    e1.kdf_salt = "5f4dcc3b5aa765d61d8327deb882cf99";
    e1.created_at = CurrentTimestamp();
    e1.updated_at = CurrentTimestamp();
    vault_entries_.push_back(e1);

    VaultEntryRecord e2;
    e2.entry_id = next_entry_id_++;
    e2.vault_id = v.vault_id;
    e2.website_name = "Cloudflare Dashboard";
    e2.website_url = "https://dash.cloudflare.com";
    e2.username = "admin@cybershield.local";
    e2.encrypted_password = "8b3c1d9f4a7e2b6c5d0e1f3a9b8c7d6e";
    e2.encryption_nonce = "1f2e3d4c5b6a708192a3b4c5";
    e2.authentication_tag = "c0d1e2f3a4b5c6d7e8f90a1b2c3d4e5f";
    e2.kdf_salt = "25d55ad283aa400af464c76d713c07ad";
    e2.created_at = CurrentTimestamp();
    e2.updated_at = CurrentTimestamp();
    vault_entries_.push_back(e2);

    // Seed Phishing Scans
    PhishingScanRecord s1{next_scan_id_++, admin.user_id, "url", "https://secure-login.paypal.account-verify.com/signin", 92, "high_risk", CurrentTimestamp()};
    PhishingScanRecord s2{next_scan_id_++, admin.user_id, "url", "http://192.168.1.50/bank-update/login.html", 88, "high_risk", CurrentTimestamp()};
    PhishingScanRecord s3{next_scan_id_++, admin.user_id, "url", "https://docs.github.com/en/rest", 5, "safe", CurrentTimestamp()};
    phishing_scans_.push_back(s1);
    phishing_scans_.push_back(s2);
    phishing_scans_.push_back(s3);

    // Password Analyses
    password_analyses_.push_back({next_analysis_id_++, admin.user_id, 95, "very_strong", CurrentTimestamp()});
    password_analyses_.push_back({next_analysis_id_++, admin.user_id, 20, "weak", CurrentTimestamp()});
    password_analyses_.push_back({next_analysis_id_++, admin.user_id, 75, "strong", CurrentTimestamp()});

    // Activity Logs
    activity_logs_.push_back({next_activity_id_++, admin.user_id, "USER_LOGIN", "User admin@cybershield.local logged in successfully.", CurrentTimestamp()});
    activity_logs_.push_back({next_activity_id_++, admin.user_id, "VAULT_ACCESS", "Primary Enterprise Vault unlocked via Master Password.", CurrentTimestamp()});
    activity_logs_.push_back({next_activity_id_++, admin.user_id, "PHISHING_SCAN", "Scanned URL: https://secure-login.paypal.account-verify.com (Risk: 92/100)", CurrentTimestamp()});

    // Reports
    security_reports_.push_back({next_report_id_++, admin.user_id, "Weekly Threat Summary", "Threat scans processed: 5. Neutralized high-risk URLs: 2.", CurrentTimestamp()});
}

bool Database::Connect(const std::string& conn_str) {
#if defined(HAVE_LIBPQXX)
    try {
        pqxx::connection conn(conn_str);
        if (conn.is_open()) {
            is_connected_pg_ = true;
            std::cout << "[PostgreSQL] Connected to " << conn.dbname() << " successfully.\n";
            return true;
        }
    } catch (const std::exception& e) {
        std::cerr << "[PostgreSQL Warning] Connection failed: " << e.what() << ". Operating in high-reliability memory fallback mode.\n";
        is_connected_pg_ = false;
    }
#else
    (void)conn_str;
    std::cout << "[Database Engine] Operating in thread-safe memory storage mode.\n";
#endif
    return false;
}

bool Database::IsConnected() const {
    return is_connected_pg_;
}

std::optional<UserRecord> Database::GetUserByEmail(const std::string& email) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    for (const auto& u : users_) {
        if (u.email == email) return u;
    }
    return std::nullopt;
}

std::optional<UserRecord> Database::GetUserById(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    for (const auto& u : users_) {
        if (u.user_id == user_id) return u;
    }
    return std::nullopt;
}

int Database::CreateUser(const std::string& full_name, const std::string& email, const std::string& password_hash, const std::string& role) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    for (const auto& u : users_) {
        if (u.email == email) return -1; // Duplicate
    }
    UserRecord u;
    u.user_id = next_user_id_++;
    u.full_name = full_name;
    u.email = email;
    u.password_hash = password_hash;
    u.role = role;
    u.created_at = CurrentTimestamp();
    u.account_status = "active";
    users_.push_back(u);

    // Auto-create default vault for new user
    VaultRecord v;
    v.vault_id = next_vault_id_++;
    v.user_id = u.user_id;
    v.vault_name = "My Personal Vault";
    v.created_at = CurrentTimestamp();
    v.last_unlocked_at = "";
    vaults_.push_back(v);

    return u.user_id;
}

bool Database::CreateSession(int user_id, const std::string& token_hash, int duration_seconds) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    SessionRecord s;
    s.session_id = next_session_id_++;
    s.user_id = user_id;
    s.session_token_hash = token_hash;
    s.created_at = CurrentTimestamp();

    auto now = std::chrono::system_clock::now();
    auto expire_time = now + std::chrono::seconds(duration_seconds);
    auto in_time_t = std::chrono::system_clock::to_time_t(expire_time);
    std::stringstream ss;
    ss << std::put_time(std::gmtime(&in_time_t), "%Y-%m-%d %H:%M:%SZ");
    s.expires_at = ss.str();

    sessions_.push_back(s);
    return true;
}

std::optional<SessionRecord> Database::GetSession(const std::string& token_hash) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    for (const auto& s : sessions_) {
        if (s.session_token_hash == token_hash) {
            return s;
        }
    }
    return std::nullopt;
}

bool Database::DeleteSession(const std::string& token_hash) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    auto it = std::remove_if(sessions_.begin(), sessions_.end(), [&](const SessionRecord& s) {
        return s.session_token_hash == token_hash;
    });
    if (it != sessions_.end()) {
        sessions_.erase(it, sessions_.end());
        return true;
    }
    return false;
}

std::optional<VaultRecord> Database::GetVaultByUserId(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    for (const auto& v : vaults_) {
        if (v.user_id == user_id) return v;
    }
    return std::nullopt;
}

int Database::CreateVault(int user_id, const std::string& vault_name) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    VaultRecord v;
    v.vault_id = next_vault_id_++;
    v.user_id = user_id;
    v.vault_name = vault_name;
    v.created_at = CurrentTimestamp();
    vaults_.push_back(v);
    return v.vault_id;
}

int Database::AddVaultEntry(const VaultEntryRecord& entry) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    VaultEntryRecord e = entry;
    e.entry_id = next_entry_id_++;
    e.created_at = CurrentTimestamp();
    e.updated_at = CurrentTimestamp();
    vault_entries_.push_back(e);
    return e.entry_id;
}

std::vector<VaultEntryRecord> Database::GetVaultEntries(int vault_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<VaultEntryRecord> res;
    for (const auto& e : vault_entries_) {
        if (e.vault_id == vault_id) res.push_back(e);
    }
    return res;
}

bool Database::UpdateVaultEntry(int entry_id, const std::string& website_name, const std::string& website_url, const std::string& username, const std::string& enc_pwd, const std::string& nonce, const std::string& tag, const std::string& salt) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    for (auto& e : vault_entries_) {
        if (e.entry_id == entry_id) {
            e.website_name = website_name;
            e.website_url = website_url;
            e.username = username;
            e.encrypted_password = enc_pwd;
            e.encryption_nonce = nonce;
            e.authentication_tag = tag;
            e.kdf_salt = salt;
            e.updated_at = CurrentTimestamp();
            return true;
        }
    }
    return false;
}

bool Database::DeleteVaultEntry(int entry_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    auto it = std::remove_if(vault_entries_.begin(), vault_entries_.end(), [&](const VaultEntryRecord& e) {
        return e.entry_id == entry_id;
    });
    if (it != vault_entries_.end()) {
        vault_entries_.erase(it, vault_entries_.end());
        return true;
    }
    return false;
}

int Database::AddPhishingScan(int user_id, const std::string& type, const std::string& content, int score, const std::string& classification) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    PhishingScanRecord r;
    r.scan_id = next_scan_id_++;
    r.user_id = user_id;
    r.submitted_content_type = type;
    r.submitted_content = content;
    r.risk_score = score;
    r.classification = classification;
    r.scan_date = CurrentTimestamp();
    phishing_scans_.push_back(r);
    return r.scan_id;
}

std::vector<PhishingScanRecord> Database::GetPhishingScans(int user_id, int limit) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<PhishingScanRecord> list;
    for (auto it = phishing_scans_.rbegin(); it != phishing_scans_.rend(); ++it) {
        if (it->user_id == user_id || user_id == 0) {
            list.push_back(*it);
            if (static_cast<int>(list.size()) >= limit) break;
        }
    }
    return list;
}

bool Database::DeletePhishingScan(int scan_id, int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    auto it = std::remove_if(phishing_scans_.begin(), phishing_scans_.end(), [&](const PhishingScanRecord& s) {
        return s.scan_id == scan_id && (s.user_id == user_id || user_id == 0);
    });
    if (it != phishing_scans_.end()) {
        phishing_scans_.erase(it, phishing_scans_.end());
        return true;
    }
    return false;
}

int Database::AddPasswordAnalysis(int user_id, int score, const std::string& level) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    PasswordAnalysisRecord r;
    r.analysis_id = next_analysis_id_++;
    r.user_id = user_id;
    r.strength_score = score;
    r.strength_level = level;
    r.analysis_date = CurrentTimestamp();
    password_analyses_.push_back(r);
    return r.analysis_id;
}

std::vector<SecurityReportRecord> Database::GetSecurityReports(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<SecurityReportRecord> res;
    for (auto it = security_reports_.rbegin(); it != security_reports_.rend(); ++it) {
        if (it->user_id == user_id || user_id == 0) res.push_back(*it);
    }
    return res;
}

int Database::AddSecurityReport(int user_id, const std::string& type, const std::string& summary) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    SecurityReportRecord r;
    r.report_id = next_report_id_++;
    r.user_id = user_id;
    r.report_type = type;
    r.report_summary = summary;
    r.created_at = CurrentTimestamp();
    security_reports_.push_back(r);
    return r.report_id;
}

std::vector<ActivityLogRecord> Database::GetActivityLogs(int user_id, int limit) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    std::vector<ActivityLogRecord> res;
    for (auto it = activity_logs_.rbegin(); it != activity_logs_.rend(); ++it) {
        if (it->user_id == user_id || user_id == 0) {
            res.push_back(*it);
            if (static_cast<int>(res.size()) >= limit) break;
        }
    }
    return res;
}

void Database::LogActivity(int user_id, const std::string& type, const std::string& description) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    ActivityLogRecord r;
    r.activity_id = next_activity_id_++;
    r.user_id = user_id;
    r.activity_type = type;
    r.activity_description = description;
    r.created_at = CurrentTimestamp();
    activity_logs_.push_back(r);
}

void Database::LogCryptoOperation(int user_id, const std::string& type, const std::string& algorithm, const std::string& status) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    CryptoOperationRecord r;
    r.operation_id = next_crypto_op_id_++;
    r.user_id = user_id;
    r.operation_type = type;
    r.algorithm_name = algorithm;
    r.operation_status = status;
    r.created_at = CurrentTimestamp();
    crypto_ops_.push_back(r);
}

DashboardStats Database::GetDashboardStats(int user_id) {
    std::lock_guard<std::mutex> lock(db_mutex_);
    DashboardStats s;
    for (const auto& scan : phishing_scans_) {
        if (scan.user_id == user_id || user_id == 0) {
            s.total_scans++;
            if (scan.classification == "safe") s.safe_urls++;
            else s.suspicious_urls++;
        }
    }
    for (const auto& pa : password_analyses_) {
        if (pa.user_id == user_id || user_id == 0) s.passwords_analyzed++;
    }
    for (const auto& e : vault_entries_) {
        s.encrypted_vault_entries++;
    }
    return s;
}

} // namespace CyberShield
