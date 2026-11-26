#ifndef CYBERSHIELD_VAULT_H
#define CYBERSHIELD_VAULT_H

#include "database.h"
#include <string>
#include <vector>

namespace CyberShield {

struct VaultItemPayload {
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

class VaultManager {
public:
    static std::vector<VaultItemPayload> GetEntries(int user_id);
    static int CreateEntry(int user_id, const VaultItemPayload& item);
    static bool UpdateEntry(int user_id, int entry_id, const VaultItemPayload& item);
    static bool DeleteEntry(int user_id, int entry_id);

    // Backend-assisted encryption helper for demonstration
    static VaultItemPayload EncryptCredential(const std::string& master_password, const std::string& plaintext_password, const std::string& website_name, const std::string& website_url, const std::string& username);
    static std::string DecryptCredential(const std::string& master_password, const VaultItemPayload& item);
};

} // namespace CyberShield

#endif // CYBERSHIELD_VAULT_H
