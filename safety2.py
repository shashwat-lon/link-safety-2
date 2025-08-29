import re
from urllib.parse import urlparse

def check_url_safety(url):
    # Suspicious keywords often used in phishing/malware URLs
    suspicious_keywords = [
        "login", "verify", "update", "secure", "account", 
        "banking", "free", "click", "confirm", "password"
    ]
    
    # Check if URL contains an IP address instead of domain
    ip_pattern = re.compile(r'http[s]?://(?:\d{1,3}\.){3}\d{1,3}')
    if ip_pattern.match(url):
        return " Unsafe: URL uses IP instead of domain"
    
    # Check for '@' symbol (used to mislead users)
    if "@" in url:
        return " Unsafe: URL contains '@' symbol"
    
    # Check for very long domain names (often suspicious)
    domain = urlparse(url).netloc
    if len(domain) > 50:
        return " Suspicious: Very long domain name"
    
    # Check for suspicious keywords
    for word in suspicious_keywords:
        if word in url.lower():
            return f" Suspicious: Contains keyword '{word}'"
    
    return "Safe (no common threats detected)"

# --- Main Program ---
if __name__ == "__main__":
    user_url = input(" Enter a URL to check: ")
    result = check_url_safety(user_url.strip())
    print("\nResult:", result)
