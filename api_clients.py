import os
import requests
import whois
from urllib.parse import urlparse
import base64
from datetime import datetime

THREAT_DB = [
    "malicious-domain.com",
    "phishing-attempt.net",
    "fake-login.org",
    "stealer-logs.cc"
]

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "bank", "paypal", "apple"
]

def check_virustotal(url):
    """Check url against VirusTotal API v3."""
    api_key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not api_key or "your_" in api_key:
        return {"status": "skipped", "message": "VirusTotal API key not configured."}
        
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    
    headers = {
        "accept": "application/json",
        "x-apikey": api_key
    }
    
    try:
        response = requests.get(api_url, headers=headers, timeout=5)
        if response.status_code == 200:
            data = response.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            return {
                "status": "success",
                "malicious": malicious,
                "suspicious": suspicious,
                "total": sum(stats.values()),
                "is_dangerous": (malicious + suspicious) > 0
            }
        elif response.status_code == 404:
            return {"status": "success", "malicious": 0, "suspicious": 0, "message": "Not found in VirusTotal"}
        else:
            return {"status": "error", "message": f"VT API returned {response.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

def check_google_safe_browsing(url):
    """Check url against Google Safe Browsing API v4."""
    api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")
    if not api_key or "your_" in api_key:
        return {"status": "skipped", "message": "GSB API key not configured."}
        
    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {
            "clientId": "url-rep-checker",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [
                {"url": url}
            ]
        }
    }
    
    try:
        response = requests.post(api_url, json=payload, timeout=5)
        if response.status_code == 200:
            data = response.json()
            matches = data.get("matches", [])
            return {
                "status": "success",
                "is_dangerous": len(matches) > 0,
                "threats": [match.get("threatType") for match in matches]
            }
        else:
            error_msg = f"GSB API returned {response.status_code}"
            try:
                error_msg += ": " + response.json().get('error', {}).get('message', 'Unknown Error')
            except:
                error_msg += ": " + response.text
            return {"status": "error", "message": error_msg}
    except Exception as e:
        return {"status": "error", "message": str(e)}

def check_whois(url):
    """Perform WHOIS lookup to check domain age and registration info."""
    try:
        parsed_url = urlparse(url)
        domain = parsed_url.netloc
        if not domain:
            domain = url  

        domain = domain.split(':')[0]
        
        w = whois.whois(domain)
        creation_date = w.creation_date
        
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
            
        if creation_date:
            try:
                creation_dt = creation_date.replace(tzinfo=None)
                age_days = (datetime.utcnow() - creation_dt).days
                is_new = age_days < 30
            except:
                age_days = 0
                is_new = False
                
            return {
                "status": "success",
                "creation_date": creation_date.isoformat(),
                "age_days": age_days,
                "is_new_domain": is_new,
                "registrar": w.registrar
            }
        else:
             return {"status": "error", "message": "WHOIS creation date not found"}
    except Exception as e:
        return {"status": "error", "message": str(e)}

def aggregate_threat_intelligence(url):
    """Combines all API checks into a single report."""
    vt_result = check_virustotal(url)
    gsb_result = check_google_safe_browsing(url)
    whois_result = check_whois(url)
    
    score = 0
    threat_indicators = []
    
    if vt_result.get("is_dangerous"):
        score += 60
        threat_indicators.append(f"VirusTotal detected {vt_result.get('malicious')} malicious engines.")
    
    if gsb_result.get("is_dangerous"):
        score += 60
        threat_indicators.append(f"Google Safe Browsing flagged as: {', '.join(gsb_result.get('threats', []))}")
        
    if whois_result.get("status") == "success":
        if whois_result.get("is_new_domain"):
            score += 30
            threat_indicators.append(f"Domain is newly registered ({whois_result.get('age_days')} days old).")
            
    if vt_result.get("status") == "skipped" or gsb_result.get("status") == "skipped":
        parsed_url = urlparse(url)
        domain = parsed_url.netloc.lower()
        
        if any(bad_domain in domain for bad_domain in THREAT_DB):
            score += 90
            threat_indicators.append("Domain found in local Mock Threat DB.")
            
        found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()]
        if found_keywords:
            score += 15 * len(found_keywords)
            threat_indicators.append(f"Suspicious keywords found in URL: {', '.join(found_keywords)}")
            
        if parsed_url.scheme != "https":
            score += 20
            threat_indicators.append("Connection is not secure (HTTP).")
            
        if len(url) > 75:
            score += 10
            threat_indicators.append("URL is unusually long.")
            
    score = min(score, 100)
    
    if score > 75:
        risk_level = "Critical"
    elif score > 40:
        risk_level = "Medium"
    elif score > 15:
        risk_level = "Low"
    else:
        risk_level = "Safe"
        
    if not threat_indicators:
        threat_indicators.append("No immediate threats detected.")
        
    return {
        "status": "success",
        "url": url,
        "risk_level": risk_level,
        "score": score,
        "threat_indicators": threat_indicators,
        "api_raw_data": {
            "virustotal": vt_result,
            "google_safe_browsing": gsb_result,
            "whois": whois_result
        }
    }
