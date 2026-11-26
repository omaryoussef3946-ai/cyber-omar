#ifndef CYBERSHIELD_CRYPTO_H
#define CYBERSHIELD_CRYPTO_H

#include <string>
#include <vector>

namespace CyberShield {

struct AesGcmResult {
    std::string ciphertext_hex;
    std::string nonce_hex;
    std::string tag_hex;
    bool success{false};
    std::string error_message;
};

struct RsaKeyPair {
    std::string public_key_pem;
    std::string private_key_pem;
    bool success{false};
    std::string error_message;
};

class CryptoEngine {
public:
    static std::string Sha256(const std::string& input);
    static std::string GenerateRandomHex(size_t byte_count);
    
    // Key Derivation and Password Hashing
    static std::string HashPassword(const std::string& password, const std::string& salt_hex = "");
    static bool VerifyPassword(const std::string& password, const std::string& stored_hash);
    static std::vector<uint8_t> DeriveKeyPbkdf2(const std::string& password, const std::string& salt_hex, int iterations = 100000, size_t key_len = 32);

    // AES-256-GCM Authenticated Encryption
    static AesGcmResult EncryptAesGcm(const std::string& plaintext, const std::vector<uint8_t>& key);
    static std::string DecryptAesGcm(const std::string& ciphertext_hex, const std::vector<uint8_t>& key, const std::string& nonce_hex, const std::string& tag_hex);

    // RSA-2048 Asymmetric Encryption (RSA-OAEP)
    static RsaKeyPair GenerateRsaKeyPair(int bits = 2048);
    static std::string EncryptRsaOaep(const std::string& public_key_pem, const std::string& plaintext);
    static std::string DecryptRsaOaep(const std::string& private_key_pem, const std::string& ciphertext_hex);

    // Digital Signatures (SHA256withRSA)
    static std::string SignMessage(const std::string& private_key_pem, const std::string& message);
    static bool VerifySignature(const std::string& public_key_pem, const std::string& message, const std::string& signature_hex);

    // Utilities
    static std::string BytesToHex(const uint8_t* data, size_t len);
    static std::vector<uint8_t> HexToBytes(const std::string& hex);
};

} // namespace CyberShield

#endif // CYBERSHIELD_CRYPTO_H
