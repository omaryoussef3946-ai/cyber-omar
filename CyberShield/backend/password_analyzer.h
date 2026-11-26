#ifndef CYBERSHIELD_PASSWORD_ANALYZER_H
#define CYBERSHIELD_PASSWORD_ANALYZER_H

#include <string>
#include <vector>

namespace CyberShield {

struct PasswordAnalysisResult {
    int strength_score{0}; // 0 - 100
    std::string strength_level; // very_weak, weak, moderate, strong, very_strong
    double entropy_bits{0.0};
    int length{0};
    bool has_uppercase{false};
    bool has_lowercase{false};
    bool has_number{false};
    bool has_special{false};
    bool is_common_password{false};
    bool has_repeated_characters{false};
    bool has_sequential_pattern{false};
    std::vector<std::string> weakness_indicators;
    std::vector<std::string> improvement_suggestions;
};

class PasswordAnalyzer {
public:
    static PasswordAnalysisResult Analyze(const std::string& password);
    static std::string GenerateStrongPassword(int length = 16, bool use_symbols = true);

private:
    static bool CheckCommonPasswords(const std::string& password);
    static bool DetectRepeats(const std::string& password);
    static bool DetectSequences(const std::string& password);
    static double CalculateEntropy(const std::string& password, int pool_size);
};

} // namespace CyberShield

#endif // CYBERSHIELD_PASSWORD_ANALYZER_H
