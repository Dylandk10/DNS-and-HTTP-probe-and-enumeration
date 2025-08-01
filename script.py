import requests
import argparse
import json
import ssl
import socket
import datetime
from urllib.parse import urlparse
import dns.resolver  # Requires 'dnspython' package

# Security headers to check
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Helps enforce HTTPS connections.",
    "Content-Security-Policy": "Prevents XSS by controlling allowed sources.",
    "X-Content-Type-Options": "Prevents MIME-sniffing attacks.",
    "X-Frame-Options": "Prevents clickjacking attacks.",
    "Referrer-Policy": "Controls how much referrer info is shared.",
    "Permissions-Policy": "Restricts browser features like camera, mic, etc."
}

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "api", "dev", "test", "m", "blog", "webmail",
    "smtp", "portal", "secure", "vpn", "shop"
]

def probe_subdomain(subdomain, scheme="https"):
    url = f"{scheme}://{subdomain}"
    try:
        resp = requests.get(url, timeout=5, allow_redirects=True)
        return {
            "status_code": resp.status_code,
            "final_url": resp.url,
            "reachable": True
        }
    except requests.RequestException:
        return {
            "status_code": None,
            "final_url": None,
            "reachable": False
        }

def check_tls_version_and_cert_expiry(host, sni_name=None):
    context = ssl.create_default_context()
    if sni_name is None:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=sni_name or host) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
                cipher = ssock.cipher()
                
                # Get certificate expiration date
                expiry_str = cert.get('notAfter')
                expiry_date = datetime.datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z') if expiry_str else None
                days_left = (expiry_date - datetime.datetime.utcnow()).days if expiry_date else None
                
                return {
                    "tls_version": tls_version,
                    "cipher": cipher,
                    "cert_subject": cert.get('subject', []),
                    "cert_expiry_date": expiry_str,
                    "cert_days_left": days_left
                }
    except Exception as e:
        return {"error": f"TLS check failed: {e}"}

def scan_url(url):
    results = {
        "url": url,
        "headers": {},
        "missing_headers": [],
        "https": False,
        "tls": {},
        "subdomains_found": [],
    }

    parsed_url = urlparse(url)
    hostname = parsed_url.hostname
    scheme = parsed_url.scheme

    try:
        response = requests.get(url, timeout=5)
        results["https"] = scheme == "https"
        if results["https"]:
            results["tls"] = check_tls_version_and_cert_expiry(hostname)

        # Check security headers
        for header, desc in SECURITY_HEADERS.items():
            if header in response.headers:
                results["headers"][header] = response.headers[header]
            else:
                results["missing_headers"].append({"header": header, "why_it_matters": desc})

    except requests.exceptions.RequestException as e:
        results["error"] = str(e)

    # Subdomain enumeration
    try:
        resolver = dns.resolver.Resolver()
        for subdomain in COMMON_SUBDOMAINS:
            fqdn = f"{subdomain}.{hostname}"
            try:
                answers = resolver.resolve(fqdn, 'A')
                ips = [answer.to_text() for answer in answers]
                results["subdomains_found"].append({"subdomain": fqdn, "ips": ips})
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
                # No such subdomain or no answer, ignore
                continue
    except Exception as e:
        # DNS resolution issues (network, resolver config, etc)
        results.setdefault("dns_error", str(e))

    try:
        resolver = dns.resolver.Resolver()
        for subdomain in COMMON_SUBDOMAINS:
            fqdn = f"{subdomain}.{hostname}"
            try:
                answers = resolver.resolve(fqdn, 'A')
                ips = [answer.to_text() for answer in answers]
                probe_result = probe_subdomain(fqdn, scheme=scheme)
                results["subdomains_found"].append({
                    "subdomain": fqdn,
                    "ips": ips,
                    "probe": probe_result
                })
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
                continue
    except Exception as e:
        results.setdefault("dns_error", str(e))

    return results

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simple security header scanner with subdomain enumeration and cert expiry check")
    parser.add_argument("--url", required=True, help="URL to scan (e.g. https://example.com)")
    parser.add_argument("--output", help="Save results to a JSON file (e.g. report.json)")

    args = parser.parse_args()
    results = scan_url(args.url)

    print(json.dumps(results, indent=2))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nReport saved to {args.output}")
