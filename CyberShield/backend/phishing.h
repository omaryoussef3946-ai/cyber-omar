#ifndef CYBERSHIELD_PHISHING_H
#define CYBERSHIELD_PHISHING_H

#include <string>
#include <vector>

namespace CyberShield {

struct PhishingAnalysisResult {
    std::string submitted_content_type;
    std::string submitted_content;
    int risk_score{0}; // 0 - 100
    std::string classification; // safe, suspicious, high_risk
    std::vector<std::string> warning_indicators;
    std::vector<std::string> security_recommendations;
    std::string educational_disclaimer;
};

class PhishingDetector {
public:
    static PhishingAnalysisResult Analyze(const std::string& content, const std::string& type = "url");

private:
    static PhishingAnalysisResult AnalyzeUrl(const std::string& url);
    static PhishingAnalysisResult AnalyzeEmailOrMessage(const std::string& text, const std::string& type);

    static bool ContainsIpAddress(const std::string& host);
    static bool IsSuspiciousTld(const std::string& domain);
    static bool ContainsBrandSpoofing(const std::string& host, const std::string& path);
};

} // namespace CyberShield

#endif // CYBERSHIELD_PHISHING_H
