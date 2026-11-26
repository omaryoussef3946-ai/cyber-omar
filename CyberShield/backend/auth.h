#ifndef CYBERSHIELD_AUTH_H
#define CYBERSHIELD_AUTH_H

#include "database.h"
#include <string>
#include <optional>

namespace CyberShield {

struct AuthResult {
    bool success{false};
    std::string message;
    std::string token;
    UserRecord user;
};

class AuthManager {
public:
    static AuthResult Register(const std::string& full_name, const std::string& email, const std::string& password);
    static AuthResult Login(const std::string& email, const std::string& password);
    static bool Logout(const std::string& token);
    static std::optional<UserRecord> AuthenticateToken(const std::string& token);
};

} // namespace CyberShield

#endif // CYBERSHIELD_AUTH_H
