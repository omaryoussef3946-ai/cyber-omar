#include "phishing.h"
#include <algorithm>
#include <cctype>
#include <regex>

namespace CyberShield {

static std::string ToLower(const std::string& str) {
    std::string lower = str;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return std::tolower(c); });
    return lower;
}

bool PhishingDetector::ContainsIpAddress(const std::string& host) {
    static const std::regex ip_regex(R"(^(\d{1,3}\.){3}\d{1,3}(:\d+)?$)");
    return std::regex_match(host, ip_regex);
}

bool PhishingDetector::IsSuspiciousTld(const std::string& domain) {
    static const std::vector<std::string> risky_tlds = {
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".buzz", ".work", ".click", ".link", ".loan", ".vip"
    };
    for (const auto& tld : risky_tlds) {
        if (domain.length() >= tld.length() && 
            domain.compare(domain.length() - tld.length(), tld.length(), tld) == 0) {
            return true;
        }
    }
    return false;
}

bool PhishingDetector::ContainsBrandSpoofing(const std::string& host, const std::string& path) {
    static const std::vector<std::string> targets = {
        "paypal", "apple", "google", "microsoft", "amazon", "netflix", "chase", "wellsfargo", "bankofamerica", "binance"
    };
    std::string combined = host + "/" + path;
    for (const auto& brand : targets) {
        if (combined.find(brand) != std::string::npos) {
            // Check if it's the legitimate apex domain
            if (host != brand + ".com" && 
                host != "www." + brand + ".com" &&
                !std::regex_match(host, std::regex(".*\\." + brand + "\\.com$"))) {
                return true;
            }
        }
    }
    return false;
}

PhishingAnalysisResult PhishingDetector::Analyze(const std::string& content, const std::string& type) {
    if (type == "url") {
        return AnalyzeUrl(content);
    }
    return AnalyzeEmailOrMessage(content, type);
}

PhishingAnalysisResult PhishingDetector::AnalyzeUrl(const std::string& raw_url) {
    PhishingAnalysisResult res;
    res.submitted_content_type = "url";
    res.submitted_content = raw_url;
    res.educational_disclaimer = "Notice: This is an educational heuristic detection system. A low risk score does not guarantee absolute safety. Always verify URLs directly with official providers.";

    std::string url = ToLower(raw_url);
    int score = 0;

    // 1. HTTPS Protocol Check
    if (url.rfind("https://", 0) != 0) {
        score += 25;
        res.warning_indicators.push_back("Insecure Protocol: URL does not use TLS/HTTPS encryption.");
        res.security_recommendations.push_back("Avoid transmitting sensitive personal or financial data over unencrypted HTTP.");
    }

    // Parse host and path
    std::string host = url;
    size_t proto_pos = host.find("://");
    if (proto_pos != std::string::npos) host = host.substr(proto_pos + 3);
    
    std::string path = "";
    size_t slash_pos = host.find('/');
    if (slash_pos != std::string::npos) {
        path = host.substr(slash_pos + 1);
        host = host.substr(0, slash_pos);
    }

    // 2. Direct IP Address in URL
    if (ContainsIpAddress(host)) {
        score += 35;
        res.warning_indicators.push_back("Direct IP Host: The domain is represented by a raw IP address rather than a registered domain name.");
        res.security_recommendations.push_back("Reputable organizations rarely serve customer-facing portals directly via numeric IP addresses.");
    }

    // 3. Excessive URL Length
    if (raw_url.length() > 75) {
        score += 15;
        res.warning_indicators.push_back("Excessive URL Length (" + std::to_string(raw_url.length()) + " characters): Attackers frequently pad URLs with redundant parameters to obscure malicious destinations.");
    }

    // 4. Misleading Domain / Hyphen Flooding
    int hyphen_count = static_cast<int>(std::count(host.begin(), host.end(), '-'));
    if (hyphen_count >= 2) {
        score += 20;
        res.warning_indicators.push_back("Suspicious Subdomain Structuring: Domain contains " + std::to_string(hyphen_count) + " hyphens, a common pattern in typosquatting and impersonation.");
    }

    // 5. Multiple Subdomains
    int dot_count = static_cast<int>(std::count(host.begin(), host.end(), '.'));
    if (dot_count > 3) {
        score += 15;
        res.warning_indicators.push_back("Abnormal Subdomain Nesting: More than 3 dot separators detected in hostname.");
    }

    // 6. Suspicious TLD
    if (IsSuspiciousTld(host)) {
        score += 20;
        res.warning_indicators.push_back("High-Risk Top-Level Domain (TLD): Domain uses a TLD with statistically elevated phishing rates.");
    }

    // 7. Brand Impersonation / Spoofing
    if (ContainsBrandSpoofing(host, path)) {
        score += 40;
        res.warning_indicators.push_back("High-Risk Brand Spoofing: Prominent brand name detected within domain or path of an unofficial host.");
        res.security_recommendations.push_back("Verify the official domain directly in your browser bookmark bar rather than following this link.");
    }

    // 8. Suspicious Keywords in path or query
    static const std::vector<std::string> suspicious_keywords = {
        "login", "signin", "verify", "secure", "account", "update", "banking", "confirm", "wallet", "suspend"
    };
    int keyword_hits = 0;
    for (const auto& kw : suspicious_keywords) {
        if (path.find(kw) != std::string::npos) keyword_hits++;
    }
    if (keyword_hits > 0) {
        score += std::min(25, keyword_hits * 10);
        res.warning_indicators.push_back("Credential Harvesting Keywords: Suspicious authentication-related keywords found in URL path.");
    }

    // Clamp score
    res.risk_score = std::max(0, std::min(100, score));

    if (res.risk_score >= 71) {
        res.classification = "high_risk";
        res.security_recommendations.push_back("Do not click, open, or enter any credentials into this destination.");
    } else if (res.risk_score >= 31) {
        res.classification = "suspicious";
        res.security_recommendations.push_back("Exercise heightened caution. Inspect domain certificates before interacting.");
    } else {
        res.classification = "safe";
        if (res.security_recommendations.empty()) {
            res.security_recommendations.push_back("No prominent heuristic threat signatures detected. Standard browsing precautions apply.");
        }
    }

    return res;
}

PhishingAnalysisResult PhishingDetector::AnalyzeEmailOrMessage(const std::string& text, const std::string& type) {
    PhishingAnalysisResult res;
    res.submitted_content_type = type;
    res.submitted_content = text;
    res.educational_disclaimer = "Notice: This text analysis uses defensive linguistic heuristics. It does not replace full email security gateway filters.";

    std::string lower = ToLower(text);
    int score = 0;

    // 1. Urgency / Coercion Tactics
    static const std::vector<std::string> urgency_phrases = {
        "immediately", "within 24 hours", "account suspended", "urgent action", "act now", "immediate attention", "action required", "locked out"
    };
    for (const auto& phrase : urgency_phrases) {
        if (lower.find(phrase) != std::string::npos) {
            score += 25;
            res.warning_indicators.push_back("Urgency Coercion: Detected psychological pressure ('" + phrase + "') designed to force impulsive action.");
            break;
        }
    }

    // 2. Sensitive Credential Demands
    static const std::vector<std::string> cred_phrases = {
        "verify your password", "confirm your account", "update billing info", "enter your ssn", "wire transfer", "verify credit card"
    };
    for (const auto& phrase : cred_phrases) {
        if (lower.find(phrase) != std::string::npos) {
            score += 35;
            res.warning_indicators.push_back("Credential Request: Inquiries regarding passwords, billing, or identity credentials.");
            break;
        }
    }

    // 3. Prize / Financial Lures
    static const std::vector<std::string> lure_phrases = {
        "lottery winner", "congratulations you won", "claim your prize", "free crypto", "inheritance funds", "refund pending"
    };
    for (const auto& phrase : lure_phrases) {
        if (lower.find(phrase) != std::string::npos) {
            score += 30;
            res.warning_indicators.push_back("Financial Lure Signature: Detected unprompted monetary award or refund claim.");
            break;
        }
    }

    // 4. Embedded Link Detection
    if (lower.find("http://") != std::string::npos || lower.find("https://") != std::string::npos || lower.find("click here") != std::string::npos) {
        score += 15;
        res.warning_indicators.push_back("Actionable Redirects: Content contains embedded hyperlinks or call-to-action redirect phrases.");
    }

    res.risk_score = std::max(0, std::min(100, score));

    if (res.risk_score >= 71) {
        res.classification = "high_risk";
        res.security_recommendations.push_back("Block sender, do not click embedded links, and report to your organization's security team.");
    } else if (res.risk_score >= 31) {
        res.classification = "suspicious";
        res.security_recommendations.push_back("Verify the authenticity of the sender through a known trusted secondary communication channel.");
    } else {
        res.classification = "safe";
        res.security_recommendations.push_back("Low heuristic probability of phishing. Standard operational security vigilance recommended.");
    }

    return res;
}

} // namespace CyberShield
