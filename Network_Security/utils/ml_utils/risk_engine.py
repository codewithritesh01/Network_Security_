import re
import math
import whois
import requests
import os
import socket
from urllib.parse import urlparse
from datetime import datetime

class RiskAnalysisEngine:
    def __init__(self):
        self.suspicious_keywords = [
            'login', 'verify', 'secure', 'update', 'account','bank', 'signin', 'confirm', 
            'wp-admin', 'webscr','wallet', 'billing', 'recover', 'support', 'security',
            'authenticate', 'payment', 'invoice', 'password','credential', 'unlock', 
            'alert', 'suspended'
        ]
        self.suspicious_tlds = ['.xyz', '.tk', '.ml', '.ga', '.cf','.gq', '.top', '.work', '.click','.buzz', '.country', '.stream']
        self.vt_api_key = os.getenv("VIRUSTOTAL_API_KEY")

    # --- HELPER UTILITIES ---
    def _normalize_url(self, url):
        url = url.strip().lower()
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        return url

    def _calculate_entropy(self, text):
        if not text: return 0
        probs = [text.count(c) / len(text) for c in set(text)]
        return -sum(p * math.log2(p) for p in probs)

    # --- SECURITY CHECK PLUGINS ---
    def _check_dns(self, domain):
        try:
            socket.gethostbyname(domain)
            return True, []
        except:
            return False, ["Domain is not active or could not be reached (DNS failed)"]

    def _check_whois(self, domain, is_live):
        factors = []
        score = 0
        try:
            w = whois.whois(domain)
            if not w.domain_name:
                factors.append("Domain is not currently registered in WHOIS")
                score += 1
            else:
                creation_date = w.creation_date
                if isinstance(creation_date, list): creation_date = creation_date[0]
                if creation_date:
                    age_days = (datetime.now() - creation_date).days
                    if age_days < 30:
                        factors.append(f"Newly registered domain (Age: {age_days} days)")
                        score += 5
        except:
            if not is_live:
                factors.append("Could not retrieve WHOIS data (Likely unregistered)")
        return factors, score

    def _check_randomness(self, domain):
        factors = []
        score = 0
        entropy = self._calculate_entropy(domain)
        vowels = "aeiou"
        vowel_count = sum(1 for char in domain if char in vowels)
        vowel_ratio = vowel_count / len(domain) if len(domain) > 0 else 1
        consonant_streak = max([len(s) for s in re.findall(r'[^aeiou0-9\.\-]+', domain)] + [0])

        if entropy > 3.8 or vowel_ratio <= 0.2 or consonant_streak >= 4:
            factors.append(f"High-randomness / Gibberish domain pattern detected")
            score += 4
        return factors, score

    def _check_virustotal(self, domain):
        if not self.vt_api_key: return [], 0
        try:
            url = f"https://www.virustotal.com/api/v3/domains/{domain}"
            headers = {"x-apikey": self.vt_api_key}
            response = requests.get(url, headers=headers, timeout=5)
            if response.status_code == 200:
                stats = response.json()['data']['attributes']['last_analysis_stats']
                if stats['malicious'] > 0:
                    return [f"Flagged by {stats['malicious']} engines on VirusTotal"], 10
            return [], 0
        except:
            return [], 0

    # --- MAIN ENGINE ---
    def analyze_url(self, url):
        url = self._normalize_url(url)
        factors = []
        risk_score = 0
        parsed = urlparse(url)
        domain = parsed.netloc.lower().replace('www.', '')
        
        # 1. Existence Check
        is_live, dns_factors = self._check_dns(domain)
        factors.extend(dns_factors)
        if not is_live: risk_score += 2

        # 2. Registration Check
        whois_factors, whois_score = self._check_whois(domain, is_live)
        factors.extend(whois_factors)
        risk_score += whois_score

        # 3. Pattern Analysis
        rand_factors, rand_score = self._check_randomness(domain)
        factors.extend(rand_factors)
        risk_score += rand_score

        # 4. Keyword & Protocol Analysis
        if parsed.scheme == 'http':
            factors.append("Uses insecure HTTP protocol")
            risk_score += 2
        
        detected_keywords = [k for k in self.suspicious_keywords if k in url]
        if detected_keywords:
            factors.append(f"Contains phishing keywords: {', '.join(detected_keywords[:3])}")
            risk_score += 3

        # 5. External Intelligence
        vt_factors, vt_score = self._check_virustotal(domain)
        factors.extend(vt_factors)
        risk_score += vt_score

        return factors, risk_score

    def get_risk_level(self, risk_score, ml_prediction, confidence):
        # Balanced Decision Logic
        if risk_score == 0:
            return ("Safe", 0) if ml_prediction in ["Safe", "Suspicious"] else ("Suspicious", 3)

        if risk_score >= 10:
            return "Critical Phishing", 10
        
        if (ml_prediction == "Phishing" and confidence >= 80 and risk_score >= 7):
            return "Critical Phishing", 10
        elif (ml_prediction == "Phishing" or risk_score >= 7):
            return "High Risk Phishing", 8
        elif (ml_prediction == "Suspicious" or risk_score >= 3):
            return "Medium Risk", 5

        return "Suspicious", 3
