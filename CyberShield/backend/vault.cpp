#include "vault.h"
#include "crypto.h"
#include <stdexcept>

namespace CyberShield {

std::vector<VaultItemPayload> VaultManager::GetEntries(int user_id) {
    auto vault_opt = Database::Instance().GetVaultByUserId(user_id);
    if (!vault_opt.has_value()) return {};

    std::vector<VaultEntryRecord> records = Database::Instance().GetVaultEntries(vault_opt->vault_id);
    std::vector<VaultItemPayload> items;
    for (const auto& r : records) {
        VaultItemPayload item;
        item.entry_id = r.entry_id;
        item.vault_id = r.vault_id;
        item.website_name = r.website_name;
        item.website_url = r.website_url;
        item.username = r.username;
        item.encrypted_password = r.encrypted_password;
        item.encryption_nonce = r.encryption_nonce;
        item.authentication_tag = r.authentication_tag;
        item.kdf_salt = r.kdf_salt;
        item.created_at = r.created_at;
        item.updated_at = r.updated_at;
        items.push_back(item);
    }
    return items;
}

int VaultManager::CreateEntry(int user_id, const VaultItemPayload& item) {
    auto vault_opt = Database::Instance().GetVaultByUserId(user_id);
    int vault_id = 0;
    if (!vault_opt.has_value()) {
        vault_id = Database::Instance().CreateVault(user_id, "Personal Vault");
    } else {
        vault_id = vault_opt->vault_id;
    }

    VaultEntryRecord rec;
    rec.vault_id = vault_id;
    rec.website_name = item.website_name;
    rec.website_url = item.website_url;
    rec.username = item.username;
    rec.encrypted_password = item.encrypted_password;
    rec.encryption_nonce = item.encryption_nonce;
    rec.authentication_tag = item.authentication_tag;
    rec.kdf_salt = item.kdf_salt;

    int new_id = Database::Instance().AddVaultEntry(rec);
    if (new_id > 0) {
        Database::Instance().LogActivity(user_id, "VAULT_ENTRY_ADD", "Added encrypted credential entry for " + item.website_name);
    }
    return new_id;
}

bool VaultManager::UpdateEntry(int user_id, int entry_id, const VaultItemPayload& item) {
    bool ok = Database::Instance().UpdateVaultEntry(
        entry_id, item.website_name, item.website_url, item.username,
        item.encrypted_password, item.encryption_nonce, item.authentication_tag, item.kdf_salt
    );
    if (ok) {
        Database::Instance().LogActivity(user_id, "VAULT_ENTRY_UPDATE", "Updated vault entry ID: " + std::to_string(entry_id));
    }
    return ok;
}

bool VaultManager::DeleteEntry(int user_id, int entry_id) {
    bool ok = Database::Instance().DeleteVaultEntry(entry_id);
    if (ok) {
        Database::Instance().LogActivity(user_id, "VAULT_ENTRY_DELETE", "Deleted vault entry ID: " + std::to_string(entry_id));
    }
    return ok;
}

VaultItemPayload VaultManager::EncryptCredential(const std::string& master_password, const std::string& plaintext_password, const std::string& website_name, const std::string& website_url, const std::string& username) {
    VaultItemPayload p;
    p.website_name = website_name;
    p.website_url = website_url;
    p.username = username;
    p.kdf_salt = CryptoEngine::GenerateRandomHex(16);

    // Derive 256-bit AES encryption key from master password and unique random salt
    std::vector<uint8_t> key = CryptoEngine::DeriveKeyPbkdf2(master_password, p.kdf_salt, 100000, 32);

    AesGcmResult gcm = CryptoEngine::EncryptAesGcm(plaintext_password, key);
    if (!gcm.success) throw std::runtime_error("Encryption failed: " + gcm.error_message);

    p.encrypted_password = gcm.ciphertext_hex;
    p.encryption_nonce = gcm.nonce_hex;
    p.authentication_tag = gcm.tag_hex;
    return p;
}

std::string VaultManager::DecryptCredential(const std::string& master_password, const VaultItemPayload& item) {
    std::vector<uint8_t> key = CryptoEngine::DeriveKeyPbkdf2(master_password, item.kdf_salt, 100000, 32);
    return CryptoEngine::DecryptAesGcm(item.encrypted_password, key, item.encryption_nonce, item.authentication_tag);
}

} // namespace CyberShield
