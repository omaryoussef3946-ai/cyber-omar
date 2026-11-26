#include "crypto.h"
#include "password_analyzer.h"
#include "phishing.h"
#include "vault.h"
#include "auth.h"
#include "database.h"
#include <iostream>
#include <cassert>

using namespace CyberShield;

void TestCrypto() {
    std::cout << "[TEST] Running Cryptography Suite...\n";

    // 1. SHA-256
    std::string h1 = CryptoEngine::Sha256("hello");
    std::string h2 = CryptoEngine::Sha256("hello");
    std::string h3 = CryptoEngine::Sha256("world");
    assert(h1 == h2 && "SHA-256 determinism test failed");
    assert(h1 != h3 && "SHA-256 collision avoidance test failed");
    std::cout << "  [PASS] SHA-256 hashing verified.\n";

    // 2. Password Hashing (PBKDF2/Argon2)
    std::string plain = "SecureProf@2026!";
    std::string hash = CryptoEngine::HashPassword(plain);
    assert(CryptoEngine::VerifyPassword(plain, hash) && "Password verification failed");
    assert(!CryptoEngine::VerifyPassword("WrongPassword123", hash) && "Incorrect password falsely accepted");
    std::cout << "  [PASS] Password KDF & constant-time verification verified.\n";

    // 3. AES-256-GCM Authenticated Encryption & Decryption
    std::vector<uint8_t> key = CryptoEngine::DeriveKeyPbkdf2("master_vault_secret", "random_salt_hex_1234", 100000, 32);
    std::string secret_data = "CyberShield#TopSecretCredentials#9920";
    AesGcmResult enc = CryptoEngine::EncryptAesGcm(secret_data, key);
    assert(enc.success && "AES-GCM encryption failed");

    std::string decrypted = CryptoEngine::DecryptAesGcm(enc.ciphertext_hex, key, enc.nonce_hex, enc.tag_hex);
    assert(decrypted == secret_data && "AES-GCM decrypted text mismatch");
    std::cout << "  [PASS] AES-256-GCM encryption and decryption round-trip verified.\n";

    // 4. Authentication Failure on Tampering
    bool caught_tamper = false;
    try {
        std::string tampered_cipher = enc.ciphertext_hex;
        tampered_cipher[0] = (tampered_cipher[0] == 'a') ? 'b' : 'a';
        CryptoEngine::DecryptAesGcm(tampered_cipher, key, enc.nonce_hex, enc.tag_hex);
    } catch (const std::exception&) {
        caught_tamper = true;
    }
    assert(caught_tamper && "Tampered ciphertext failed to trigger authentication failure");
    std::cout << "  [PASS] Tamper detection and authentication integrity tag verified.\n";
}

void TestPhishing() {
    std::cout << "[TEST] Running Phishing Detection Suite...\n";
    
    // High Risk URL
    auto r1 = PhishingDetector::Analyze("http://192.168.1.100/paypal-update/login.php?user=admin");
    assert(r1.risk_score >= 70 && "Malicious URL should score high risk");
    assert(r1.classification == "high_risk");

    // Legitimate URL
    auto r2 = PhishingDetector::Analyze("https://docs.github.com/en/rest");
    assert(r2.risk_score < 30 && "Safe URL scored too high");
    assert(r2.classification == "safe");

    // Email content
    auto r3 = PhishingDetector::Analyze("URGENT: Your bank account will be suspended within 24 hours. Click here to verify your password immediately!", "email");
    assert(r3.risk_score >= 70 && "Phishing email should score high risk");
    assert(r3.classification == "high_risk");

    std::cout << "  [PASS] Phishing analysis defensive heuristics verified.\n";
}

void TestPasswordAnalyzer() {
    std::cout << "[TEST] Running Password Analyzer Suite...\n";

    auto weak = PasswordAnalyzer::Analyze("123456");
    assert(weak.is_common_password && "Common password failed detection");
    assert(weak.strength_score <= 20 && "Common password scored too high");

    auto strong = PasswordAnalyzer::Analyze("K9#mQ!99z$PLa#w7");
    assert(strong.strength_score >= 80 && "Strong password scored too low");

    std::string generated = PasswordAnalyzer::GenerateStrongPassword(20, true);
    assert(generated.length() == 20 && "Password generator length mismatch");

    std::cout << "  [PASS] Password analyzer and generator verified.\n";
}

void TestVaultAndAuth() {
    std::cout << "[TEST] Running Vault & Auth Suite...\n";

    auto reg = AuthManager::Register("Dr. Kamal", "kamal@university.edu", "ProfPass#2026!");
    assert(reg.success && "Registration failed");

    auto login = AuthManager::Login("kamal@university.edu", "ProfPass#2026!");
    assert(login.success && "Login failed");
    assert(!login.token.empty() && "Session token empty");

    auto user_opt = AuthManager::AuthenticateToken(login.token);
    assert(user_opt.has_value() && "Token authentication failed");
    assert(user_opt->email == "kamal@university.edu");

    // Test Vault Entry Creation and Encryption
    auto item = VaultManager::EncryptCredential("MasterKey#789", "SuperSecretBankPassword", "Swiss Banking", "https://swissbank.ch", "kamal_vip");
    int entry_id = VaultManager::CreateEntry(user_opt->user_id, item);
    assert(entry_id > 0 && "Vault entry creation failed");

    std::string decrypted_pwd = VaultManager::DecryptCredential("MasterKey#789", item);
    assert(decrypted_pwd == "SuperSecretBankPassword" && "Decrypted vault password mismatch");

    std::cout << "  [PASS] Vault cryptographic storage and authentication flow verified.\n";
}

int main() {
    std::cout << "========================================================\n";
    std::cout << "  CYBERSHIELD BACKEND INTEGRATED VERIFICATION SUITE\n";
    std::cout << "========================================================\n";

    TestCrypto();
    TestPhishing();
    TestPasswordAnalyzer();
    TestVaultAndAuth();

    std::cout << "\n>>> ALL CYBERSHIELD BACKEND UNIT & INTEGRATION TESTS PASSED! <<<\n";
    return 0;
}
