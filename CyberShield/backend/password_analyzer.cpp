#include "password_analyzer.h"
#include <algorithm>
#include <cmath>
#include <random>

namespace CyberShield {

bool PasswordAnalyzer::CheckCommonPasswords(const std::string& password) {
    static const std::vector<std::string> common = {
        "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
        "111111", "1234567", "dragon", "welcome", "admin", "admin123", "root",
        "iloveyou", "trustno1", "football", "master", "sunshine", "monkey"
    };
    std::string lower = password;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    for (const auto& c : common) {
        if (lower == c) return true;
    }
    return false;
}

bool PasswordAnalyzer::DetectRepeats(const std::string& password) {
    if (password.length() < 3) return false;
    for (size_t i = 0; i + 2 < password.length(); ++i) {
        if (password[i] == password[i+1] && password[i] == password[i+2]) {
            return true;
        }
    }
    return false;
}

bool PasswordAnalyzer::DetectSequences(const std::string& password) {
    if (password.length() < 3) return false;
    for (size_t i = 0; i + 2 < password.length(); ++i) {
        char a = password[i];
        char b = password[i+1];
        char c = password[i+2];
        if ((b == a + 1 && c == b + 1) || (b == a - 1 && c == b - 1)) {
            return true;
        }
    }
    return false;
}

double PasswordAnalyzer::CalculateEntropy(const std::string& password, int pool_size) {
    if (password.empty() || pool_size <= 0) return 0.0;
    return static_cast<double>(password.length()) * (std::log2(static_cast<double>(pool_size)));
}

PasswordAnalysisResult PasswordAnalyzer::Analyze(const std::string& password) {
    PasswordAnalysisResult res;
    res.length = static_cast<int>(password.length());

    int pool_size = 0;
    for (char c : password) {
        if (c >= 'A' && c <= 'Z') res.has_uppercase = true;
        else if (c >= 'a' && c <= 'z') res.has_lowercase = true;
        else if (c >= '0' && c <= '9') res.has_number = true;
        else res.has_special = true;
    }

    if (res.has_uppercase) pool_size += 26;
    if (res.has_lowercase) pool_size += 26;
    if (res.has_number) pool_size += 10;
    if (res.has_special) pool_size += 32;

    res.entropy_bits = CalculateEntropy(password, pool_size);
    res.is_common_password = CheckCommonPasswords(password);
    res.has_repeated_characters = DetectRepeats(password);
    res.has_sequential_pattern = DetectSequences(password);

    int score = 0;

    // Length evaluation
    if (res.length >= 16) score += 35;
    else if (res.length >= 12) score += 25;
    else if (res.length >= 8) score += 15;
    else score += 5;

    // Character diversity
    int variety_count = (res.has_uppercase ? 1 : 0) + (res.has_lowercase ? 1 : 0) +
                        (res.has_number ? 1 : 0) + (res.has_special ? 1 : 0);
    score += variety_count * 12;

    // Deductions
    if (res.is_common_password) {
        score = std::min(score, 10);
        res.weakness_indicators.push_back("Critical Flaw: This is a widely known dictionary password vulnerable to immediate brute-force.");
    }
    if (res.has_repeated_characters) {
        score -= 15;
        res.weakness_indicators.push_back("Repeated Characters: Sequential triple repeats detected (e.g. 'aaa').");
    }
    if (res.has_sequential_pattern) {
        score -= 15;
        res.weakness_indicators.push_back("Predictable Sequences: Sequential characters detected (e.g. '123' or 'abc').");
    }
    if (res.length < 8) {
        res.weakness_indicators.push_back("Insufficient Length: Password is shorter than the recommended minimum of 8 characters.");
        res.improvement_suggestions.push_back("Increase password length to at least 12-16 characters.");
    }
    if (!res.has_uppercase) res.improvement_suggestions.push_back("Incorporate uppercase letters (A-Z).");
    if (!res.has_lowercase) res.improvement_suggestions.push_back("Incorporate lowercase letters (a-z).");
    if (!res.has_number) res.improvement_suggestions.push_back("Include numeric digits (0-9).");
    if (!res.has_special) res.improvement_suggestions.push_back("Add special symbols (!@#$%^&*).");

    res.strength_score = std::max(5, std::min(100, score));

    if (res.strength_score >= 85) res.strength_level = "very_strong";
    else if (res.strength_score >= 70) res.strength_level = "strong";
    else if (res.strength_score >= 50) res.strength_level = "moderate";
    else if (res.strength_score >= 30) res.strength_level = "weak";
    else res.strength_level = "very_weak";

    return res;
}

std::string PasswordAnalyzer::GenerateStrongPassword(int length, bool use_symbols) {
    if (length < 8) length = 16;
    std::string uppercase = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    std::string lowercase = "abcdefghijkmnopqrstuvwxyz";
    std::string numbers = "23456789";
    std::string symbols = "!@#$%^&*-_=+";

    std::string charset = uppercase + lowercase + numbers;
    if (use_symbols) charset += symbols;

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, static_cast<int>(charset.length() - 1));

    std::string pwd;
    pwd.reserve(length);
    // Guarantee at least one of each class
    pwd += uppercase[gen() % uppercase.length()];
    pwd += lowercase[gen() % lowercase.length()];
    pwd += numbers[gen() % numbers.length()];
    if (use_symbols) pwd += symbols[gen() % symbols.length()];

    while (static_cast<int>(pwd.length()) < length) {
        pwd += charset[dis(gen)];
    }
    std::shuffle(pwd.begin(), pwd.end(), gen);
    return pwd;
}

} // namespace CyberShield
