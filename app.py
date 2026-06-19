#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Nexra Deep URL Analyzer - Flask Backend Controller
Designed for B.Tech CSE Cybersecurity Internship Portfolio.
Implements multi-pass unescaping, custom Base24 binary-to-text decoding, 
and recursive threat heuristics scoring.
"""

import math
import re
import urllib.parse
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

# Base24 Alphabet - Excludes confusing characters representation (O, I, L, S, Z, 0, 1, 5)
BASE24_ALPHABET = "BCDFGHJKMPQRTVWXY2346789"

# Pre-compiled high-severity keyword list that signals credential harvesting
SUSPICIOUS_KEYWORDS = [
    "login", "signin", "update", "secure", "verification", "account", "billing", 
    "banking", "authenticate", "credential", "password", "support", "disputed", 
    "recovery", "portal", "webscr", "confirm", "admin", "oauth", "wallet", "invoice"
]

# Genuine brands verification mappings
BRAND_DB = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "amazon": "amazon.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "linkedin": "linkedin.com",
    "stripe": "stripe.com",
    "binance": "binance.com",
    "coinbase": "coinbase.com"
}

def decode_base24(b24_str: str) -> str:
    """
    Decodes a Base24 obscured string back to UTF-8 using mathematical base-24 reduction.
    """
    cleaned = re.sub(f"[^{BASE24_ALPHABET}]", "", b24_str.upper())
    if not cleaned:
        return ""
    
    num = 0
    for char in cleaned:
        val = BASE24_ALPHABET.index(char)
        num = (num * 24) + val
    
    # Mathematical big integer translation back to byte-array
    byte_list = []
    temp = num
    while temp > 0:
        byte_list.insert(0, temp & 0xFF)
        temp = temp >> 8
        
    try:
        return bytes(byte_list).decode("utf-8", errors="ignore")
    except Exception:
        return ""

def is_base24_candidate(token: str) -> bool:
    """
    Heuristically checks if a token is a candidate matching the Base24 alphabet.
    """
    if len(token) < 5:
        return False
    # Validate token consists strictly of Base24 alphabet letters and numbers
    return bool(re.match(f"^[{BASE24_ALPHABET}]+$", token, re.IGNORECASE))

def verify_base24_payload(token: str):
    """
    Verifies if decoded Base24 string matches coherent structures (URLs or paths).
    """
    if not is_base24_candidate(token):
        return False, "", ""
        
    decoded = decode_base24(token)
    if not decoded or len(decoded) < 5:
        return False, "", ""
        
    has_scheme = "://" in decoded
    has_domain = "." in decoded and "/" in decoded
    contains_keywords = any(w in decoded.lower() for w in SUSPICIOUS_KEYWORDS)
    is_printable = all(32 <= ord(c) < 127 for c in decoded)
    
    if is_printable:
        if has_scheme:
            return True, decoded, "Nested URL Redirect"
        elif has_domain:
            return True, decoded, "Nested Host/Domain"
        elif contains_keywords:
            return True, decoded, "Obfuscated Phishing Threat Vector"
        elif decoded.count('/') >= 2 or '?' in decoded:
            return True, decoded, "Obfuscated Path/Query"
            
    return False, "", ""

def compute_shannon_entropy(text: str) -> float:
    """
    Computes character-distribution Shannon entropy. 
    Elevated values suggest compressed, randomized, or encoded payloads.
    """
    if not text:
        return 0.0
    freqs = {}
    for char in text:
        freqs[char] = freqs.get(char, 0) + 1
    
    entropy = 0.0
    for count in freqs.values():
        p = count / len(text)
        entropy -= p * math.log2(p)
    return round(entropy, 3)

def recursive_url_decode(url: str, limit: int = 4) -> tuple:
    """
    Successively attempts to unescape percent characters in targeted domains.
    Detects double-encoding evasion attempts (e.g., %25%33%32).
    """
    decoded = url
    depth = 0
    for i in range(limit):
        next_decoded = urllib.parse.unquote(decoded)
        if next_decoded == decoded:
            break
        decoded = next_decoded
        depth += 1
    return decoded, depth

def normalize_url_heuristic(url: str) -> str:
    """
    Applies standard sanitization rules (rectifying mixed backslashes).
    """
    cleaned = url.strip()
    cleaned = cleaned.replace("\\", "/")
    cleaned = re.sub(r"([^:])//+", r"\1/", cleaned)
    return cleaned

def parse_domain_structure(host: str) -> tuple:
    """
    Breaks host down into subdomains and primary registration registry.
    """
    parts = host.split(".")
    if len(parts) < 2:
        return host, []
    
    # Check for UK structured secondary registries
    is_co_uk = len(parts) >= 3 and parts[-2] == "co" and parts[-1] == "uk"
    domain_length = 3 if is_co_uk else 2
    
    primary_domain = ".".join(parts[-domain_length:])
    subdomains = parts[:-domain_length]
    return primary_domain, subdomains

def extract_base24_tokens(url: str) -> list:
    """
    Scans URL queries, path segments, and anchor values for potential Base24 tokens.
    """
    tokens = []
    try:
        url_obj = urllib.parse.urlparse(url if "://" in url else "https://" + url)
        
        # 1. Scan query parameters
        queries = urllib.parse.parse_qs(url_obj.query)
        for param, vals in queries.items():
            for v in vals:
                # Divide possible sub-delimiters
                for part in re.split(r"[&,_|/]", v):
                    if len(part) >= 6 and is_base24_candidate(part):
                        tokens.append({"token": part, "source": f"query parameter ID '{param}'"})
                        
        # 2. Scan path structures 
        paths = url_obj.path.split("/")
        for p in paths:
            if len(p) >= 8 and is_base24_candidate(p):
                tokens.append({"token": p, "source": "path segment"})
                
        # 3. Scan anchor links
        if url_obj.fragment:
            frags = re.split(r"[&=?/]", url_obj.fragment)
            for f in frags:
                if len(f) >= 8 and is_base24_candidate(f):
                    tokens.append({"token": f, "source": "fragment parameters"})
                    
    except Exception:
        # Fallback raw character match regex
        matches = re.findall(r"[a-zA-Z0-9]{8,}", url)
        for m in matches:
            if is_base24_candidate(m):
                tokens.append({"token": m, "source": "raw text segment"})
                
    return tokens

def perform_deep_analysis(url_input: str, recursive_depth: int = 0) -> dict:
    """
    Core Heuristic Threat Scoring and Recursive Analysis Pipeline.
    """
    original_url = url_input.strip()
    normalized = normalize_url_heuristic(original_url)
    decoded, decode_depth = recursive_url_decode(normalized)
    
    # Identify protocol and hosts
    try:
        to_parse = decoded if "://" in decoded else "https://" + decoded
        parsed = urllib.parse.urlsplit(to_parse)
        host = parsed.netloc
    except Exception:
        host = decoded.split("/")[0] if "/" in decoded else decoded
        
    indicators = []
    decoded_payloads = []
    suspicious_keywords_found = []
    score = 0
    
    # Rule 1: Length threat markers
    if len(original_url) > 120:
        indicators.append({
            "id": "len_high",
            "category": "structure",
            "severity": "high",
            "title": "Extreme URL Length Indicator",
            "description": "Very long URL schemas are typically registered by phishers to push actual redirect fields far outside browser viewport boundaries.",
            "evidence": f"Length: {len(original_url)} characters",
            "scoreImpact": 15
        })
        score += 15
    elif len(original_url) > 75:
        indicators.append({
            "id": "len_medium",
            "category": "structure",
            "severity": "medium",
            "title": "Elevated URL Length",
            "description": "Elongated URL structure typical in nested tracker loops.",
            "evidence": f"Length: {len(original_url)} characters",
            "scoreImpact": 8
        })
        score += 8
        
    # Rule 2: Subdomain density
    primary_domain, subdomains = parse_domain_structure(host)
    if len(subdomains) >= 4:
        indicators.append({
            "id": "sub_high",
            "category": "domain",
            "severity": "high",
            "title": "Unusually Dense Subdomain Nesting",
            "description": "Multi-layer nesting is highly indicative of spoof networks pretending to be valid services (e.g., secure.update.bank.com-login-portal.ru).",
            "evidence": f"Subdomains ({len(subdomains)}): {'.'.join(subdomains)}",
            "scoreImpact": 18
        })
        score += 18
    elif len(subdomains) >= 2:
         score += 6
         
    # Rule 3: Numeric IP bypass check
    has_ip = re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$", host) or host.isdigit() or ":" in host
    if has_ip:
        indicators.append({
            "id": "ip_host",
            "category": "domain",
            "severity": "high",
            "title": "Direct IP-Address Host Bypass",
            "description": "Direct numerical IPs are loaded in place of DNS entries to prevent domains from resolving with reputational threat scanners.",
            "evidence": f"Host name: {host}",
            "scoreImpact": 35
        })
        score += 35
        
    # Rule 4: International Punycode homograph checks
    is_puny = any(part.lower().startswith("xn--") for part in host.split("."))
    if is_puny:
         indicators.append({
            "id": "puny_host",
            "category": "domain",
            "severity": "high",
            "title": "IDN Punycode Homograph Detected",
            "description": "Homoglyph spoofing matches localized letters (like Cyrillic) to display characters visually key-compatible with standard letters.",
            "evidence": f"Encoded Punycode: {host}",
            "scoreImpact": 30
         })
         score += 30
         
    # Rule 5: Multi-pass url encoding
    if decode_depth > 1:
        indicators.append({
            "id": "double_encoding",
            "category": "obfuscation",
            "severity": "high",
            "title": "Double Percent-Encoding Evasion",
            "description": "Attacker coded symbols twice. Standard middle-boxes query decode only once and yield clean signals, while target browser fully interprets the hidden link.",
            "evidence": f"Multi-layered decode loops: {decode_depth}",
            "scoreImpact": 20
        })
        score += 20
        
    # Rule 6: Brand Spoofs heuristics
    lowercase_host = host.lower()
    brand_spoofed = None
    for brand, auth_domain in BRAND_DB.items():
        if brand in lowercase_host:
            is_auth = (lowercase_host == auth_domain) or lowercase_host.endswith("." + auth_domain)
            if not is_auth:
                brand_spoofed = brand.upper()
                indicators.append({
                    "id": f"brand_spoof_{brand}",
                    "category": "domain",
                    "severity": "high",
                    "title": f"Active Brand Impersonation: {brand_spoofed}",
                    "description": f"Domain references trusted group '{brand}', but authenticates on distinct primary node '{primary_domain}'. This is a premier indicator of phishing spoofing.",
                    "evidence": f"Host matches '{host}' instead of legitimate '{auth_domain}'",
                    "scoreImpact": 35
                })
                score += 35
                break
                
    # Rule 7: Phishing lexical cue keywords
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in decoded.lower():
            suspicious_keywords_found.append(keyword)
            
    if suspicious_keywords_found:
        mult = len(suspicious_keywords_found) >= 3
        indicators.append({
            "id": "phish_keywords",
            "category": "keywords",
            "severity": "high" if mult else "medium",
            "title": "Suspicious Authentication Keywords Found",
            "description": "Domain or directory structure matches lexical indicators for authorization portals and invoice systems.",
            "evidence": f"Matches: {', '.join(suspicious_keywords_found)}",
            "scoreImpact": 18 if mult else (6 * len(suspicious_keywords_found))
        })
        score += 18 if mult else (6 * len(suspicious_keywords_found))

    # Rule 8: Base24 Obfuscation Scanning
    detected_tokens = extract_base24_tokens(original_url)
    has_base24 = False
    
    for meta in detected_tokens:
        is_payload, decoded_str, payload_type = verify_base24_payload(meta["token"])
        if is_payload:
            has_base24 = True
            
            # Recursive check of nested Base24 paths
            nested_results = None
            if ("//" in decoded_str or "." in decoded_str) and recursive_depth < 2:
                nested_results = perform_deep_analysis(decoded_str, recursive_depth + 1)
                
            decoded_payloads.append({
                "source": meta["source"],
                "encoded": meta["token"],
                "decoded": decoded_str,
                "isUrl": "://" in decoded_str or "." in decoded_str,
                "type": payload_type,
                "recursiveResult": nested_results
            })
            
            indicators.append({
                "id": f"b24_found_{meta['token'][:4]}",
                "category": "obfuscation",
                "severity": "high",
                "title": f"Decoded Base24 obfuscated resource",
                "description": f"Extracted hidden material from {meta['source']}. Decoding revealed functional threat components: '{decoded_str}'.",
                "evidence": f"Token: '{meta['token']}' => Plaintext: '{decoded_str}' ({payload_type})",
                "scoreImpact": 45
            })
            score += 45

    # Clamp aggregate risk calculations
    risk_score = min(100, max(0, score))
    
    # Establish overall classifications verdict
    if risk_score >= 60:
         verdict = "HIGH_RISK"
    elif risk_score >= 25:
         verdict = "SUSPICIOUS"
    else:
         verdict = "SAFE"
         
    return {
        "originalUrl": original_url,
        "normalizedUrl": normalized,
        "isValid": len(original_url) > 0,
        "length": len(original_url),
        "subdomainCount": len(subdomains),
        "hasIpAddress": has_ip,
        "isPunycode": is_puny,
        "entropy": compute_shannon_entropy(original_url),
        "hasBase24": has_base24,
        "decodedPayloads": decoded_payloads,
        "suspiciousKeywordsFound": suspicious_keywords_found,
        "brandImpersonation": brand_spoofed,
        "riskScore": risk_score,
        "verdict": verdict,
        "indicators": indicators
    }

@app.route("/")
def index():
    """Renders the central Web Client Interface"""
    return render_template("index.html")

@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """REST API endpoint accepting POST request payload with suspect URL"""
    data = request.get_json() or {}
    url = data.get("url", "").strip()
    
    if not url:
        return jsonify({"error": "No scan target provided", "isValid": False}), 400
        
    analysis = perform_deep_analysis(url)
    return jsonify(analysis)

if __name__ == "__main__":
    import os
    port = int(os.environ.get("PORT", 3000))
    print(f"[*] Starting Nexra URL Analyzer on Port {port}...")
    app.run(host="0.0.0.0", port=port, debug=True)
