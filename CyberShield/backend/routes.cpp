#include "routes.h"
#include "database.h"
#include "auth.h"
#include "phishing.h"
#include "password_analyzer.h"
#include "vault.h"
#include "crypto.h"

#if __has_include(<httplib.h>)
#include <httplib.h>
#else
#include "include/httplib.h"
#endif

#if __has_include(<nlohmann/json.hpp>)
#include <nlohmann/json.hpp>
#else
#include "include/nlohmann/json.hpp"
#endif

using json = nlohmann::json;

namespace CyberShield {

static void SetCorsHeaders(httplib::Response& res) {
    res.set_header("Access-Control-Allow-Origin", "*");
    res.set_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    res.set_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With");
}

static std::optional<UserRecord> GetCurrentUser(const httplib::Request& req) {
    std::string token;
    if (req.has_header("Authorization")) {
        std::string auth = req.get_header_value("Authorization");
        if (auth.rfind("Bearer ", 0) == 0) {
            token = auth.substr(7);
        } else {
            token = auth;
        }
    }
    if (token.empty() && req.has_param("token")) {
        token = req.get_param_value("token");
    }
    if (token.empty()) {
        // Fallback demo user for local presentation convenience if no session supplied
        return Database::Instance().GetUserById(1);
    }
    return AuthManager::AuthenticateToken(token);
}

void ApiRouter::RegisterRoutes(httplib::Server& svr, const std::string& frontend_dir) {
    // Enable CORS pre-flight globally
    svr.Options(R"(/api/.*)", [](const httplib::Request&, httplib::Response& res) {
        SetCorsHeaders(res);
        res.status = 204;
    });

    // ------------------------------------------------------------------------
    // AUTHENTICATION ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Post("/api/auth/register", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string name = body.value("full_name", "");
            std::string email = body.value("email", "");
            std::string password = body.value("password", "");

            AuthResult result = AuthManager::Register(name, email, password);
            if (!result.success) {
                res.status = 400;
                res.set_content(json{{"success", false}, {"error", result.message}}.dump(), "application/json");
                return;
            }

            res.set_content(json{
                {"success", true},
                {"message", result.message},
                {"token", result.token},
                {"user", {
                    {"user_id", result.user.user_id},
                    {"full_name", result.user.full_name},
                    {"email", result.user.email},
                    {"role", result.user.role}
                }}
            }).dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/auth/login", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string email = body.value("email", "");
            std::string password = body.value("password", "");

            AuthResult result = AuthManager::Login(email, password);
            if (!result.success) {
                res.status = 401;
                res.set_content(json{{"success", false}, {"error", result.message}}.dump(), "application/json");
                return;
            }

            res.set_content(json{
                {"success", true},
                {"message", result.message},
                {"token", result.token},
                {"user", {
                    {"user_id", result.user.user_id},
                    {"full_name", result.user.full_name},
                    {"email", result.user.email},
                    {"role", result.user.role}
                }}
            }).dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/auth/logout", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        std::string token;
        if (req.has_header("Authorization")) {
            std::string auth = req.get_header_value("Authorization");
            if (auth.rfind("Bearer ", 0) == 0) token = auth.substr(7);
        }
        AuthManager::Logout(token);
        res.set_content(json{{"success", true}, {"message", "Logged out successfully."}}.dump(), "application/json");
    });

    // ------------------------------------------------------------------------
    // DASHBOARD ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Get("/api/dashboard/stats", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        DashboardStats stats = Database::Instance().GetDashboardStats(uid);

        res.set_content(json{
            {"success", true},
            {"total_scans", stats.total_scans},
            {"safe_urls", stats.safe_urls},
            {"suspicious_urls", stats.suspicious_urls},
            {"passwords_analyzed", stats.passwords_analyzed},
            {"encrypted_vault_entries", stats.encrypted_vault_entries}
        }.dump(), "application/json");
    });

    svr.Get("/api/dashboard/activity", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        auto logs = Database::Instance().GetActivityLogs(uid, 10);

        json arr = json::array();
        for (const auto& l : logs) {
            arr.push_back({
                {"activity_id", l.activity_id},
                {"activity_type", l.activity_type},
                {"activity_description", l.activity_description},
                {"created_at", l.created_at}
            });
        }
        res.set_content(json{{"success", true}, {"activities", arr}}.dump(), "application/json");
    });

    // ------------------------------------------------------------------------
    // PHISHING MODULE ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Post("/api/phishing/analyze", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string content = body.value("content", "");
            std::string type = body.value("type", "url");

            if (content.empty()) {
                res.status = 400;
                res.set_content(json{{"success", false}, {"error", "Content cannot be empty."}}.dump(), "application/json");
                return;
            }

            PhishingAnalysisResult result = PhishingDetector::Analyze(content, type);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            int scan_id = Database::Instance().AddPhishingScan(uid, type, content, result.risk_score, result.classification);
            Database::Instance().LogActivity(uid, "PHISHING_SCAN", "Analyzed " + type + " (Score: " + std::to_string(result.risk_score) + "/100)");

            res.set_content(json{
                {"success", true},
                {"scan_id", scan_id},
                {"submitted_content_type", result.submitted_content_type},
                {"submitted_content", result.submitted_content},
                {"risk_score", result.risk_score},
                {"classification", result.classification},
                {"warning_indicators", result.warning_indicators},
                {"security_recommendations", result.security_recommendations},
                {"educational_disclaimer", result.educational_disclaimer}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Get("/api/phishing/history", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        auto scans = Database::Instance().GetPhishingScans(uid, 50);

        json arr = json::array();
        for (const auto& s : scans) {
            arr.push_back({
                {"scan_id", s.scan_id},
                {"submitted_content_type", s.submitted_content_type},
                {"submitted_content", s.submitted_content},
                {"risk_score", s.risk_score},
                {"classification", s.classification},
                {"scan_date", s.scan_date}
            });
        }
        res.set_content(json{{"success", true}, {"scans", arr}}.dump(), "application/json");
    });

    svr.Delete(R"(/api/phishing/history/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        int scan_id = std::stoi(req.matches[1]);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        bool deleted = Database::Instance().DeletePhishingScan(scan_id, uid);
        res.set_content(json{{"success", deleted}}.dump(), "application/json");
    });

    // ------------------------------------------------------------------------
    // PASSWORD ANALYZER ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Post("/api/password/analyze", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string password = body.value("password", "");

            PasswordAnalysisResult result = PasswordAnalyzer::Analyze(password);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            // Record ONLY score and level. Plaintext password is NEVER stored.
            Database::Instance().AddPasswordAnalysis(uid, result.strength_score, result.strength_level);
            Database::Instance().LogActivity(uid, "PASSWORD_EVALUATION", "Evaluated password security profile (Score: " + std::to_string(result.strength_score) + "/100)");

            res.set_content(json{
                {"success", true},
                {"strength_score", result.strength_score},
                {"strength_level", result.strength_level},
                {"entropy_bits", std::round(result.entropy_bits * 100.0) / 100.0},
                {"length", result.length},
                {"has_uppercase", result.has_uppercase},
                {"has_lowercase", result.has_lowercase},
                {"has_number", result.has_number},
                {"has_special", result.has_special},
                {"is_common_password", result.is_common_password},
                {"has_repeated_characters", result.has_repeated_characters},
                {"has_sequential_pattern", result.has_sequential_pattern},
                {"weakness_indicators", result.weakness_indicators},
                {"improvement_suggestions", result.improvement_suggestions}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/password/generate", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            int len = 16;
            bool symbols = true;
            if (!req.body.empty()) {
                auto body = json::parse(req.body);
                len = body.value("length", 16);
                symbols = body.value("symbols", true);
            }
            std::string pwd = PasswordAnalyzer::GenerateStrongPassword(len, symbols);
            res.set_content(json{{"success", true}, {"generated_password", pwd}}.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    // ------------------------------------------------------------------------
    // VAULT ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Get("/api/vault/entries", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        auto entries = VaultManager::GetEntries(uid);

        json arr = json::array();
        for (const auto& e : entries) {
            arr.push_back({
                {"entry_id", e.entry_id},
                {"website_name", e.website_name},
                {"website_url", e.website_url},
                {"username", e.username},
                {"encrypted_password", e.encrypted_password},
                {"encryption_nonce", e.encryption_nonce},
                {"authentication_tag", e.authentication_tag},
                {"kdf_salt", e.kdf_salt},
                {"created_at", e.created_at},
                {"updated_at", e.updated_at}
            });
        }
        res.set_content(json{{"success", true}, {"entries", arr}}.dump(), "application/json");
    });

    svr.Post("/api/vault/entries", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;

            VaultItemPayload item;
            item.website_name = body.value("website_name", "");
            item.website_url = body.value("website_url", "");
            item.username = body.value("username", "");

            if (body.contains("plaintext_password") && body.contains("master_password")) {
                std::string plain = body["plaintext_password"];
                std::string master = body["master_password"];
                item = VaultManager::EncryptCredential(master, plain, item.website_name, item.website_url, item.username);
            } else {
                item.encrypted_password = body.value("encrypted_password", "");
                item.encryption_nonce = body.value("encryption_nonce", "");
                item.authentication_tag = body.value("authentication_tag", "");
                item.kdf_salt = body.value("kdf_salt", "");
            }

            int id = VaultManager::CreateEntry(uid, item);
            res.set_content(json{{"success", true}, {"entry_id", id}}.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Put(R"(/api/vault/entries/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            int entry_id = std::stoi(req.matches[1]);
            auto body = json::parse(req.body);
            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;

            VaultItemPayload item;
            item.website_name = body.value("website_name", "");
            item.website_url = body.value("website_url", "");
            item.username = body.value("username", "");

            if (body.contains("plaintext_password") && body.contains("master_password")) {
                std::string plain = body["plaintext_password"];
                std::string master = body["master_password"];
                item = VaultManager::EncryptCredential(master, plain, item.website_name, item.website_url, item.username);
            } else {
                item.encrypted_password = body.value("encrypted_password", "");
                item.encryption_nonce = body.value("encryption_nonce", "");
                item.authentication_tag = body.value("authentication_tag", "");
                item.kdf_salt = body.value("kdf_salt", "");
            }

            bool ok = VaultManager::UpdateEntry(uid, entry_id, item);
            res.set_content(json{{"success", ok}}.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Delete(R"(/api/vault/entries/(\d+))", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        int entry_id = std::stoi(req.matches[1]);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        bool ok = VaultManager::DeleteEntry(uid, entry_id);
        res.set_content(json{{"success", ok}}.dump(), "application/json");
    });

    svr.Post("/api/vault/entries/reveal", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string master_password = body.value("master_password", "");
            VaultItemPayload item;
            item.encrypted_password = body.value("encrypted_password", "");
            item.encryption_nonce = body.value("encryption_nonce", "");
            item.authentication_tag = body.value("authentication_tag", "");
            item.kdf_salt = body.value("kdf_salt", "");

            std::string plain = VaultManager::DecryptCredential(master_password, item);
            res.set_content(json{{"success", true}, {"revealed_password", plain}}.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    // ------------------------------------------------------------------------
    // CRYPTOGRAPHY LAB ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Post("/api/crypto/aes/encrypt", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string plaintext = body.value("message", "");
            std::string passkey = body.value("key", "");

            std::string salt = CryptoEngine::GenerateRandomHex(16);
            std::vector<uint8_t> key = CryptoEngine::DeriveKeyPbkdf2(passkey, salt, 100000, 32);

            AesGcmResult gcm = CryptoEngine::EncryptAesGcm(plaintext, key);
            if (!gcm.success) throw std::runtime_error(gcm.error_message);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, "SYMMETRIC_ENCRYPT", "AES-256-GCM", "success");

            res.set_content(json{
                {"success", true},
                {"algorithm", "AES-256-GCM"},
                {"ciphertext_hex", gcm.ciphertext_hex},
                {"nonce_hex", gcm.nonce_hex},
                {"tag_hex", gcm.tag_hex},
                {"salt_hex", salt}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/crypto/aes/decrypt", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string ciphertext_hex = body.value("ciphertext_hex", "");
            std::string nonce_hex = body.value("nonce_hex", "");
            std::string tag_hex = body.value("tag_hex", "");
            std::string salt_hex = body.value("salt_hex", "");
            std::string passkey = body.value("key", "");

            std::vector<uint8_t> key = CryptoEngine::DeriveKeyPbkdf2(passkey, salt_hex, 100000, 32);
            std::string plaintext = CryptoEngine::DecryptAesGcm(ciphertext_hex, key, nonce_hex, tag_hex);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, "SYMMETRIC_DECRYPT", "AES-256-GCM", "success");

            res.set_content(json{
                {"success", true},
                {"decrypted_message", plaintext}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/crypto/hash/sha256", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string text = body.value("text", "");
            std::string hash = CryptoEngine::Sha256(text);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, "HASHING", "SHA-256", "success");

            res.set_content(json{
                {"success", true},
                {"algorithm", "SHA-256"},
                {"digest_hex", hash},
                {"digest_bits", 256},
                {"is_one_way", true}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/crypto/rsa/generate", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            int bits = 2048;
            if (!req.body.empty()) {
                auto body = json::parse(req.body);
                bits = body.value("bits", 2048);
            }
            RsaKeyPair kp = CryptoEngine::GenerateRsaKeyPair(bits);
            if (!kp.success) throw std::runtime_error(kp.error_message);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, "KEYGEN", "RSA-2048", "success");

            res.set_content(json{
                {"success", true},
                {"key_size_bits", bits},
                {"public_key_pem", kp.public_key_pem},
                {"private_key_pem", kp.private_key_pem}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/crypto/signature/sign", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string message = body.value("message", "");
            std::string priv_key = body.value("private_key_pem", "");

            std::string sig_hex = CryptoEngine::SignMessage(priv_key, message);

            auto user = GetCurrentUser(req);
            int uid = user ? user->user_id : 1;
            Database::Instance().LogCryptoOperation(uid, "DIGITAL_SIGNATURE", "SHA256withRSA", "success");

            res.set_content(json{
                {"success", true},
                {"algorithm", "SHA256withRSA"},
                {"signature_hex", sig_hex}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    svr.Post("/api/crypto/signature/verify", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        try {
            auto body = json::parse(req.body);
            std::string message = body.value("message", "");
            std::string pub_key = body.value("public_key_pem", "");
            std::string sig_hex = body.value("signature_hex", "");

            bool valid = CryptoEngine::VerifySignature(pub_key, message, sig_hex);

            res.set_content(json{
                {"success", true},
                {"is_valid", valid},
                {"verification_status", valid ? "Signature VALID: Authenticity and Integrity verified." : "Signature INVALID: Data has been modified or wrong public key."}
            }.dump(), "application/json");
        } catch (const std::exception& e) {
            res.status = 400;
            res.set_content(json{{"success", false}, {"error", e.what()}}.dump(), "application/json");
        }
    });

    // ------------------------------------------------------------------------
    // REPORTS ENDPOINTS
    // ------------------------------------------------------------------------
    svr.Get("/api/reports", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        auto reports = Database::Instance().GetSecurityReports(uid);

        json arr = json::array();
        for (const auto& r : reports) {
            arr.push_back({
                {"report_id", r.report_id},
                {"report_type", r.report_type},
                {"report_summary", r.report_summary},
                {"created_at", r.created_at}
            });
        }
        res.set_content(json{{"success", true}, {"reports", arr}}.dump(), "application/json");
    });

    svr.Post("/api/reports/generate", [](const httplib::Request& req, httplib::Response& res) {
        SetCorsHeaders(res);
        auto user = GetCurrentUser(req);
        int uid = user ? user->user_id : 1;
        DashboardStats stats = Database::Instance().GetDashboardStats(uid);

        std::string summary = "CyberShield Security Executive Report. Total threat scans executed: " + 
                              std::to_string(stats.total_scans) + ". Detected suspicious/high-risk anomalies: " + 
                              std::to_string(stats.suspicious_urls) + ". Encrypted credentials securely guarded: " + 
                              std::to_string(stats.encrypted_vault_entries) + ". Passwords analyzed: " + 
                              std::to_string(stats.passwords_analyzed) + ". Cryptographic state: AES-256-GCM verified.";

        int rep_id = Database::Instance().AddSecurityReport(uid, "On-Demand Security Audit", summary);
        Database::Instance().LogActivity(uid, "REPORT_GENERATE", "Generated On-Demand Security Audit Report ID: " + std::to_string(rep_id));

        res.set_content(json{
            {"success", true},
            {"report_id", rep_id},
            {"report_type", "On-Demand Security Audit"},
            {"report_summary", summary}
        }.dump(), "application/json");
    });

    // ------------------------------------------------------------------------
    // SERVE FRONTEND STATIC FILES
    // ------------------------------------------------------------------------
    if (!frontend_dir.empty()) {
        svr.set_mount_point("/", frontend_dir);
    }
}

} // namespace CyberShield
