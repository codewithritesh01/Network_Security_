import re
from urllib.parse import urlparse

class RiskAnalysisEngine:
    def __init__(self):
        # Professional Security Patterns
        self.suspicious_keywords = ['login', 'verify', 'secure', 'update', 'account', 'bank', 'signin', 'confirm', 'wp-admin', 'webscr']
        self.brand_keywords = ['paypal', 'google', 'amazon', 'facebook', 'microsoft', 'apple', 'netflix', 'bankofamerica', 'chase', 'wellsfargo']
        self.suspicious_tlds = [".xyz", ".tk", ".ml", ".ga", ".cf"]
        
    def analyze_url(self, url):
        factors = []
        risk_score = 0
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        path = parsed.path.lower()
        
        # 1. Protocol Check
        if parsed.scheme == 'http':
            factors.append("Uses insecure HTTP protocol")
            risk_score += 2
            
        # 2. Brand Impersonation Check
        for brand in self.brand_keywords:
            if brand in domain and brand != domain.split('.')[-2]:
                factors.append(f"Potential Brand Impersonation detected ({brand})")
                risk_score += 4
                break
                
        # 3. Phishing Keyword Check
        detected_keywords = [k for k in self.suspicious_keywords if k in url.lower()]
        if detected_keywords:
            factors.append(f"Contains suspicious keywords: {', '.join(detected_keywords)}")
            risk_score += 3
            
        # 4. Domain Anomaly Check
        if '-' in domain:
            factors.append("Suspicious use of hyphens in domain")
            risk_score += 1
            
        if len(url) > 75:
            factors.append("Abnormally long URL detected")
            risk_score += 1
            
        # 5. IP Address Check
        ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
        if re.search(ip_pattern, domain):
            factors.append("URL contains raw IP address instead of domain")
            risk_score += 3
            
        return factors, risk_score

    def get_risk_level(self, risk_score, ml_prediction):
        # Hybrid logic: Combines Rule-based score with ML prediction
        if ml_prediction == "Safe" and risk_score < 3:
            return "Safe", 0
        elif risk_score >= 8 or (ml_prediction == "Phishing" and risk_score >= 5):
            return "Critical", 10
        elif ml_prediction == "Phishing" or risk_score >= 5:
            return "High Risk", 8
        elif risk_score >= 3:
            return "Medium Risk", 5
        else:
            return "Suspicious", 3
