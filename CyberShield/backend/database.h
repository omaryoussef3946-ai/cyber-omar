#ifndef CYBERSHIELD_DATABASE_H
#define CYBERSHIELD_DATABASE_H

#include <string>
#include <vector>
#include <memory>
#include <mutex>
#include <optional>

namespace CyberShield {

struct UserRecord {
    int user_id{0};
    std::string full_name;
    std::string email;
    std::string password_hash;
    std::string role{"user"};
    std::string created_at;
    std::string account_status{"active"};
};

struct SessionRecord {
    int session_id{0};
    int user_id{0};
    std::string session_token_hash;
    std::string created_at;
    std::string expires_at;
};

struct VaultRecord {
    int vault_id{0};
    int user_id{0};
    std::string vault_name;
    std::string created_at;
    std::string last_unlocked_at;
};

struct VaultEntryRecord {
    int entry_id{0};
    int vault_id{0};
    std::string website_name;
    std::string website_url;
    std::string username;
    std::string encrypted_password;
    std::string encryption_nonce;
    std::string authentication_tag;
    std::string kdf_salt;
    std::string created_at;
    std::string updated_at;
};

struct PhishingScanRecord {
    int scan_id{0};
    int user_id{0};
    std::string submitted_content_type;
    std::string submitted_content;
    int risk_score{0};
    std::string classification;
    std::string scan_date;
};

struct PasswordAnalysisRecord {
    int analysis_id{0};
    int user_id{0};
    int strength_score{0};
    std::string strength_level;
    std::string analysis_date;
};

struct SecurityReportRecord {
    int report_id{0};
    int user_id{0};
    std::string report_type;
    std::string report_summary;
    std::string created_at;
};

struct ActivityLogRecord {
    int activity_id{0};
    int user_id{0};
    std::string activity_type;
    std::string activity_description;
    std::string created_at;
};

struct CryptoOperationRecord {
    int operation_id{0};
    int user_id{0};
    std::string operation_type;
    std::string algorithm_name;
    std::string operation_status;
    std::string created_at;
};

struct DashboardStats {
    int total_scans{0};
    int safe_urls{0};
    int suspicious_urls{0};
    int passwords_analyzed{0};
    int encrypted_vault_entries{0};
};

class Database {
public:
    static Database& Instance();

    bool Connect(const std::string& conn_str);
    bool IsConnected() const;

    // Users & Auth
    std::optional<UserRecord> GetUserByEmail(const std::string& email);
    std::optional<UserRecord> GetUserById(int user_id);
    int CreateUser(const std::string& full_name, const std::string& email, const std::string& password_hash, const std::string& role = "user");
    
    // Sessions
    bool CreateSession(int user_id, const std::string& token_hash, int duration_seconds);
    std::optional<SessionRecord> GetSession(const std::string& token_hash);
    bool DeleteSession(const std::string& token_hash);

    // Vault
    std::optional<VaultRecord> GetVaultByUserId(int user_id);
    int CreateVault(int user_id, const std::string& vault_name = "Personal Vault");
    int AddVaultEntry(const VaultEntryRecord& entry);
    std::vector<VaultEntryRecord> GetVaultEntries(int vault_id);
    bool UpdateVaultEntry(int entry_id, const std::string& website_name, const std::string& website_url, const std::string& username, const std::string& enc_pwd, const std::string& nonce, const std::string& tag, const std::string& salt);
    bool DeleteVaultEntry(int entry_id);

    // Phishing
    int AddPhishingScan(int user_id, const std::string& type, const std::string& content, int score, const std::string& classification);
    std::vector<PhishingScanRecord> GetPhishingScans(int user_id, int limit = 20);
    bool DeletePhishingScan(int scan_id, int user_id);

    // Password Analysis
    int AddPasswordAnalysis(int user_id, int score, const std::string& level);

    // Reports & Activity
    std::vector<SecurityReportRecord> GetSecurityReports(int user_id);
    int AddSecurityReport(int user_id, const std::string& type, const std::string& summary);
    std::vector<ActivityLogRecord> GetActivityLogs(int user_id, int limit = 20);
    void LogActivity(int user_id, const std::string& type, const std::string& description);

    // Crypto Operations
    void LogCryptoOperation(int user_id, const std::string& type, const std::string& algorithm, const std::string& status);

    // Dashboard
    DashboardStats GetDashboardStats(int user_id);

private:
    Database();
    void SeedDefaultMemoryData();
    std::string CurrentTimestamp() const;

    bool is_connected_pg_{false};
    mutable std::mutex db_mutex_;

    // Internal in-memory fallback store
    std::vector<UserRecord> users_;
    std::vector<SessionRecord> sessions_;
    std::vector<VaultRecord> vaults_;
    std::vector<VaultEntryRecord> vault_entries_;
    std::vector<PhishingScanRecord> phishing_scans_;
    std::vector<PasswordAnalysisRecord> password_analyses_;
    std::vector<SecurityReportRecord> security_reports_;
    std::vector<ActivityLogRecord> activity_logs_;
    std::vector<CryptoOperationRecord> crypto_ops_;
    
    int next_user_id_{1};
    int next_session_id_{1};
    int next_vault_id_{1};
    int next_entry_id_{1};
    int next_scan_id_{1};
    int next_analysis_id_{1};
    int next_report_id_{1};
    int next_activity_id_{1};
    int next_crypto_op_id_{1};
};

} // namespace CyberShield

#endif // CYBERSHIELD_DATABASE_H
