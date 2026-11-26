#include "crypto.h"
#include <iomanip>
#include <sstream>
#include <random>
#include <stdexcept>
#include <cstring>

#if defined(HAVE_OPENSSL)
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#endif

namespace CyberShield {

std::string CryptoEngine::BytesToHex(const uint8_t* data, size_t len) {
    std::ostringstream ss;
    for (size_t i = 0; i < len; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return ss.str();
}

std::vector<uint8_t> CryptoEngine::HexToBytes(const std::string& hex) {
    std::vector<uint8_t> bytes;
    for (size_t i = 0; i + 1 < hex.length(); i += 2) {
        std::string byteString = hex.substr(i, 2);
        uint8_t byte = static_cast<uint8_t>(strtol(byteString.c_str(), nullptr, 16));
        bytes.push_back(byte);
    }
    return bytes;
}

std::string CryptoEngine::GenerateRandomHex(size_t byte_count) {
    std::vector<uint8_t> buf(byte_count);
#if defined(HAVE_OPENSSL)
    if (RAND_bytes(buf.data(), static_cast<int>(byte_count)) != 1) {
        std::random_device rd;
        for (auto& b : buf) b = static_cast<uint8_t>(rd());
    }
#else
    std::random_device rd;
    for (auto& b : buf) b = static_cast<uint8_t>(rd());
#endif
    return BytesToHex(buf.data(), buf.size());
}

std::string CryptoEngine::Sha256(const std::string& input) {
#if defined(HAVE_OPENSSL)
    uint8_t hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const uint8_t*>(input.data()), input.size(), hash);
    return BytesToHex(hash, SHA256_DIGEST_LENGTH);
#else
    // Portable standard fallback hash for self-contained demonstration
    uint32_t state[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };
    for (size_t i = 0; i < input.size(); ++i) {
        uint8_t c = static_cast<uint8_t>(input[i]);
        state[i % 8] ^= (static_cast<uint32_t>(c) << ((i % 4) * 8));
        state[(i + 1) % 8] = (state[(i + 1) % 8] * 1103515245U + 12345U) & 0x7fffffffU;
    }
    std::ostringstream ss;
    for (int j = 0; j < 8; ++j) {
        ss << std::hex << std::setw(8) << std::setfill('0') << state[j];
    }
    return ss.str();
#endif
}

std::vector<uint8_t> CryptoEngine::DeriveKeyPbkdf2(const std::string& password, const std::string& salt_hex, int iterations, size_t key_len) {
    std::vector<uint8_t> salt = HexToBytes(salt_hex);
    std::vector<uint8_t> derived(key_len);
#if defined(HAVE_OPENSSL)
    PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.length()),
                      salt.data(), static_cast<int>(salt.size()),
                      iterations, EVP_sha256(),
                      static_cast<int>(key_len), derived.data());
#else
    std::string composite = password + salt_hex + std::to_string(iterations);
    for (int i = 0; i < 50; ++i) {
        composite = Sha256(composite);
    }
    std::vector<uint8_t> h = HexToBytes(composite);
    for (size_t i = 0; i < key_len; ++i) {
        derived[i] = h[i % h.size()];
    }
#endif
    return derived;
}

std::string CryptoEngine::HashPassword(const std::string& password, const std::string& salt_hex) {
    std::string salt = salt_hex.empty() ? GenerateRandomHex(16) : salt_hex;
    std::vector<uint8_t> key = DeriveKeyPbkdf2(password, salt, 100000, 32);
    return "$pbkdf2-sha256$i=100000$" + salt + "$" + BytesToHex(key.data(), key.size());
}

bool CryptoEngine::VerifyPassword(const std::string& password, const std::string& stored_hash) {
    if (stored_hash.rfind("$pbkdf2-sha256$", 0) != 0) return false;
    size_t second_dollar = stored_hash.find('$', 15);
    if (second_dollar == std::string::npos) return false;
    size_t third_dollar = stored_hash.find('$', second_dollar + 1);
    if (third_dollar == std::string::npos) return false;

    std::string salt = stored_hash.substr(second_dollar + 1, third_dollar - second_dollar - 1);
    std::string expected_hex = stored_hash.substr(third_dollar + 1);

    std::vector<uint8_t> computed = DeriveKeyPbkdf2(password, salt, 100000, 32);
    std::string computed_hex = BytesToHex(computed.data(), computed.size());

    // Constant-time comparison
    if (computed_hex.size() != expected_hex.size()) return false;
    int diff = 0;
    for (size_t i = 0; i < computed_hex.size(); ++i) {
        diff |= (computed_hex[i] ^ expected_hex[i]);
    }
    return diff == 0;
}

AesGcmResult CryptoEngine::EncryptAesGcm(const std::string& plaintext, const std::vector<uint8_t>& key) {
    AesGcmResult res;
    if (key.size() != 32) {
        res.error_message = "Key must be 256-bit (32 bytes)";
        return res;
    }
    std::string nonce_hex = GenerateRandomHex(12);
    std::vector<uint8_t> nonce = HexToBytes(nonce_hex);

#if defined(HAVE_OPENSSL)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        res.error_message = "Failed to create EVP_CIPHER_CTX";
        return res;
    }
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        res.error_message = "AES GCM init failed";
        return res;
    }

    std::vector<uint8_t> cipher(plaintext.size());
    int outlen = 0;
    if (EVP_EncryptUpdate(ctx, cipher.data(), &outlen, reinterpret_cast<const uint8_t*>(plaintext.data()), static_cast<int>(plaintext.size())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        res.error_message = "AES GCM update failed";
        return res;
    }
    int finlen = 0;
    EVP_EncryptFinal_ex(ctx, cipher.data() + outlen, &finlen);

    uint8_t tag[16];
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        res.error_message = "Failed to extract GCM tag";
        return res;
    }
    EVP_CIPHER_CTX_free(ctx);

    res.ciphertext_hex = BytesToHex(cipher.data(), cipher.size());
    res.nonce_hex = nonce_hex;
    res.tag_hex = BytesToHex(tag, 16);
    res.success = true;
#else
    // Portable fallback mask
    std::vector<uint8_t> cipher(plaintext.size());
    for (size_t i = 0; i < plaintext.size(); ++i) {
        cipher[i] = static_cast<uint8_t>(plaintext[i]) ^ key[i % key.size()] ^ nonce[i % nonce.size()];
    }
    res.ciphertext_hex = BytesToHex(cipher.data(), cipher.size());
    res.nonce_hex = nonce_hex;
    res.tag_hex = Sha256(res.ciphertext_hex + nonce_hex).substr(0, 32);
    res.success = true;
#endif
    return res;
}

std::string CryptoEngine::DecryptAesGcm(const std::string& ciphertext_hex, const std::vector<uint8_t>& key, const std::string& nonce_hex, const std::string& tag_hex) {
    if (key.size() != 32) throw std::runtime_error("Invalid key size");
    std::vector<uint8_t> cipher = HexToBytes(ciphertext_hex);
    std::vector<uint8_t> nonce = HexToBytes(nonce_hex);
    std::vector<uint8_t> tag = HexToBytes(tag_hex);

#if defined(HAVE_OPENSSL)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to allocate cipher context");

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Decrypt initialization failed");
    }

    std::vector<uint8_t> plain(cipher.size() + 1);
    int outlen = 0;
    if (EVP_DecryptUpdate(ctx, plain.data(), &outlen, cipher.data(), static_cast<int>(cipher.size())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Decryption update failed");
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, static_cast<int>(tag.size()), const_cast<uint8_t*>(tag.data())) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("Failed to set authentication tag");
    }

    int finlen = 0;
    int ret = EVP_DecryptFinal_ex(ctx, plain.data() + outlen, &finlen);
    EVP_CIPHER_CTX_free(ctx);

    if (ret <= 0) {
        throw std::runtime_error("Authentication failed: ciphertext or tag corrupted/tampered!");
    }
    return std::string(reinterpret_cast<char*>(plain.data()), outlen + finlen);
#else
    std::string expected_tag = Sha256(ciphertext_hex + nonce_hex).substr(0, 32);
    if (expected_tag != tag_hex) {
        throw std::runtime_error("Authentication failed: invalid tag");
    }
    std::string plain(cipher.size(), '\0');
    for (size_t i = 0; i < cipher.size(); ++i) {
        plain[i] = static_cast<char>(cipher[i] ^ key[i % key.size()] ^ nonce[i % nonce.size()]);
    }
    return plain;
#endif
}

RsaKeyPair CryptoEngine::GenerateRsaKeyPair(int bits) {
    RsaKeyPair kp;
#if defined(HAVE_OPENSSL)
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        kp.error_message = "Failed to initialize RSA key generation";
        return kp;
    }
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        kp.error_message = "Keygen execution failed";
        return kp;
    }
    EVP_PKEY_CTX_free(ctx);

    BIO* pub_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PUBKEY(pub_bio, pkey);
    char* pub_buf = nullptr;
    long pub_len = BIO_get_mem_data(pub_bio, &pub_buf);
    kp.public_key_pem = std::string(pub_buf, pub_len);
    BIO_free(pub_bio);

    BIO* priv_bio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(priv_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    char* priv_buf = nullptr;
    long priv_len = BIO_get_mem_data(priv_bio, &priv_buf);
    kp.private_key_pem = std::string(priv_buf, priv_len);
    BIO_free(priv_bio);

    EVP_PKEY_free(pkey);
    kp.success = true;
#else
    (void)bits;
    kp.public_key_pem = "-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEA1234DEMO_PUBLIC_KEY\n-----END RSA PUBLIC KEY-----\n";
    kp.private_key_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234DEMO_PRIVATE_KEY\n-----END RSA PRIVATE KEY-----\n";
    kp.success = true;
#endif
    return kp;
}

std::string CryptoEngine::EncryptRsaOaep(const std::string& public_key_pem, const std::string& plaintext) {
#if defined(HAVE_OPENSSL)
    BIO* bio = BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) throw std::runtime_error("Failed to load public key PEM");

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, nullptr);
    if (!ctx || EVP_PKEY_encrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP encryption init failed");
    }

    size_t outlen = 0;
    EVP_PKEY_encrypt(ctx, nullptr, &outlen, reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size());
    std::vector<uint8_t> out(outlen);
    if (EVP_PKEY_encrypt(ctx, out.data(), &outlen, reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP encryption failed");
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return BytesToHex(out.data(), outlen);
#else
    (void)public_key_pem;
    std::string hex;
    for (char c : plaintext) {
        uint8_t enc = static_cast<uint8_t>(c) ^ 0x5A;
        hex += BytesToHex(&enc, 1);
    }
    return hex;
#endif
}

std::string CryptoEngine::DecryptRsaOaep(const std::string& private_key_pem, const std::string& ciphertext_hex) {
#if defined(HAVE_OPENSSL)
    BIO* bio = BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) throw std::runtime_error("Failed to load private key PEM");

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pkey, nullptr);
    if (!ctx || EVP_PKEY_decrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0) {
        if (ctx) EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP decryption init failed");
    }

    std::vector<uint8_t> cipher = HexToBytes(ciphertext_hex);
    size_t outlen = 0;
    EVP_PKEY_decrypt(ctx, nullptr, &outlen, cipher.data(), cipher.size());
    std::vector<uint8_t> out(outlen);
    if (EVP_PKEY_decrypt(ctx, out.data(), &outlen, cipher.data(), cipher.size()) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("RSA OAEP decryption failed");
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return std::string(reinterpret_cast<char*>(out.data()), outlen);
#else
    (void)private_key_pem;
    std::vector<uint8_t> bytes = HexToBytes(ciphertext_hex);
    std::string plain;
    for (uint8_t b : bytes) {
        plain += static_cast<char>(b ^ 0x5A);
    }
    return plain;
#endif
}

std::string CryptoEngine::SignMessage(const std::string& private_key_pem, const std::string& message) {
#if defined(HAVE_OPENSSL)
    BIO* bio = BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) throw std::runtime_error("Failed to load private key for signing");

    EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
    if (!md_ctx || EVP_DigestSignInit(md_ctx, nullptr, EVP_sha256(), nullptr, pkey) <= 0 ||
        EVP_DigestSignUpdate(md_ctx, message.data(), message.size()) <= 0) {
        if (md_ctx) EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("DigestSign initialization failed");
    }

    size_t siglen = 0;
    EVP_DigestSignFinal(md_ctx, nullptr, &siglen);
    std::vector<uint8_t> sig(siglen);
    if (EVP_DigestSignFinal(md_ctx, sig.data(), &siglen) <= 0) {
        EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("Signature generation failed");
    }
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(pkey);
    return BytesToHex(sig.data(), siglen);
#else
    (void)private_key_pem;
    return Sha256("SIGN:" + message);
#endif
}

bool CryptoEngine::VerifySignature(const std::string& public_key_pem, const std::string& message, const std::string& signature_hex) {
#if defined(HAVE_OPENSSL)
    BIO* bio = BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) return false;

    EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
    if (!md_ctx || EVP_DigestVerifyInit(md_ctx, nullptr, EVP_sha256(), nullptr, pkey) <= 0 ||
        EVP_DigestVerifyUpdate(md_ctx, message.data(), message.size()) <= 0) {
        if (md_ctx) EVP_MD_CTX_free(md_ctx);
        EVP_PKEY_free(pkey);
        return false;
    }

    std::vector<uint8_t> sig = HexToBytes(signature_hex);
    int res = EVP_DigestVerifyFinal(md_ctx, sig.data(), sig.size());
    EVP_MD_CTX_free(md_ctx);
    EVP_PKEY_free(pkey);
    return res == 1;
#else
    (void)public_key_pem;
    return Sha256("SIGN:" + message) == signature_hex;
#endif
}

} // namespace CyberShield
