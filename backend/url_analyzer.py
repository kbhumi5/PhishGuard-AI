
from urllib.parse import urlsplit
import ipaddress
import re

def analyze_url(url):

    findings = []

    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "shorturl.at"
    ]

    suspicious_keywords = [
        "verify",
        "login",
        "signin",
        "secure",
        "account",
        "update",
        "password",
        "confirm"
    ]

    # 1. Validate input
    if not isinstance(url, str) or not url.strip():
        return {
            "valid": False,
            "findings": ["URL is empty or invalid"]
        }

    url = url.strip()

    # 2. Parse URL
    try:
        parsed = urlsplit(url)

        if parsed.scheme not in ("http", "https"):
            raise ValueError("Unsupported URL scheme")

        hostname = parsed.hostname

        if not hostname:
            raise ValueError("Missing hostname")

        # Validate port if provided
        _ = parsed.port

    except ValueError as error:
        return {
            "valid": False,
            "findings": [str(error)]
        }

    hostname = hostname.lower()

    # 3. Check HTTPS
    if parsed.scheme != "https":
        findings.append("URL does not use HTTPS")

    # 4. Check IP address
    is_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
        findings.append(
            "URL uses an IP address instead of a domain"
        )
    except ValueError:
        pass

    # 5. Check hostname length
    if len(hostname) > 50:
        findings.append("Unusually long hostname")

    # 6. Check multiple subdomains
    if not is_ip and hostname.count(".") >= 3:
        findings.append("URL contains multiple subdomains")

    # 7. Check URL shorteners
    if hostname in shorteners:
        findings.append(
            "URL uses a known URL shortening service"
        )

    # 8. Check suspicious URL structure
    if "@" in parsed.netloc:
        findings.append("URL contains an @ symbol")

    # 9. Check suspicious keywords
    url_text = (hostname + parsed.path).lower()

    detected_keywords = [
        word for word in suspicious_keywords
        if word in url_text
    ]

    if detected_keywords:
        findings.append(
            "Suspicious keywords detected: "
            + ", ".join(detected_keywords)
        )

    # 10. Check Punycode
    if "xn--" in hostname:
        findings.append(
            "Hostname contains Punycode encoding"
        )

    # 11. Basic domain validation
    if not is_ip:

        domain_pattern = (
            r"^(?=.{1,253}$)"
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}"
            r"[a-z0-9])?\.)+"
            r"[a-z]{2,63}$"
        )

        if not re.fullmatch(domain_pattern, hostname):
            findings.append(
                "Hostname has an invalid domain format"
            )

    # 12. Return results
    return {
        "valid": True,
        "url": url,
        "hostname": hostname,
        "findings": findings,
        "status": (
            "Potentially suspicious"
            if findings
            else "No basic suspicious indicators found"
        )
    }

# Test the analyzer
if __name__ == "__main__":

    test_urls = [
        "https://example.com",
        "http://example.com",
        "http://192.168.1.10/login",
        "https://login.account.example.com",
        "https://bit.ly/example",
        "https://tinyurl.com/example",
        "https://example.com/verify-account",
        "https://xn--pple-43d.com",
        "https://invalid_domain.com"
    ]

    for test_url in test_urls:

        result = analyze_url(test_url)

        print("\n" + "=" * 50)
        print("PHISHGUARD AI - URL ANALYSIS")
        print("=" * 50)

        print("URL:", test_url)
        print("Valid:", result["valid"])
        print("Hostname:", result.get("hostname", "N/A"))
        print("Findings:", result["findings"])
        print("Status:", result.get("status", "Invalid URL"))