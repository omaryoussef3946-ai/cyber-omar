#include "auth.h"
#include "crypto.h"

namespace CyberShield {

AuthResult AuthManager::Register(const std::string& full_name, const std::string& email, const std::string& password) {
    AuthResult res;
    if (full_name.empty() || email.empty() || password.empty()) {
        res.message = "All registration fields are required.";
        return res;
    }
    if (password.length() < 8) {
        res.message = "Password must be at least 8 characters long.";
        return res;
    }

    auto existing = Database::Instance().GetUserByEmail(email);
    if (existing.has_value()) {
        res.message = "An account with this email address already exists.";
        return res;
    }

    std::string password_hash = CryptoEngine::HashPassword(password);
    int user_id = Database::Instance().CreateUser(full_name, email, password_hash, "user");
    if (user_id <= 0) {
        res.message = "Failed to register user account.";
        return res;
    }

    Database::Instance().LogActivity(user_id, "USER_REGISTER", "New user account created: " + email);

    // Auto-login upon registration
    return Login(email, password);
}

AuthResult AuthManager::Login(const std::string& email, const std::string& password) {
    AuthResult res;
    auto user_opt = Database::Instance().GetUserByEmail(email);
    if (!user_opt.has_value()) {
        res.message = "Invalid email or credentials.";
        return res;
    }

    UserRecord user = user_opt.value();
    if (user.account_status != "active") {
        res.message = "This account is currently locked or suspended.";
        return res;
    }

    if (!CryptoEngine::VerifyPassword(password, user.password_hash)) {
        res.message = "Invalid email or credentials.";
        Database::Instance().LogActivity(user.user_id, "LOGIN_FAILED", "Failed login attempt detected.");
        return res;
    }

    // Generate cryptographically secure random session token
    std::string raw_token = CryptoEngine::GenerateRandomHex(32);
    std::string token_hash = CryptoEngine::Sha256(raw_token);

    // 24-hour expiration = 86400 seconds
    Database::Instance().CreateSession(user.user_id, token_hash, 86400);
    Database::Instance().LogActivity(user.user_id, "USER_LOGIN", "User logged in successfully.");

    res.success = true;
    res.message = "Authentication successful.";
    res.token = raw_token;
    res.user = user;
    res.user.password_hash = ""; // Never expose hash in response
    return res;
}

bool AuthManager::Logout(const std::string& token) {
    if (token.empty()) return false;
    std::string token_hash = CryptoEngine::Sha256(token);
    auto session_opt = Database::Instance().GetSession(token_hash);
    if (session_opt.has_value()) {
        Database::Instance().LogActivity(session_opt->user_id, "USER_LOGOUT", "User logged out.");
        return Database::Instance().DeleteSession(token_hash);
    }
    return false;
}

std::optional<UserRecord> AuthManager::AuthenticateToken(const std::string& token) {
    if (token.empty()) return std::nullopt;
    std::string token_hash = CryptoEngine::Sha256(token);
    auto session_opt = Database::Instance().GetSession(token_hash);
    if (!session_opt.has_value()) {
        return std::nullopt;
    }
    return Database::Instance().GetUserById(session_opt->user_id);
}

} // namespace CyberShield
