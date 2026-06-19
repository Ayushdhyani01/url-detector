/**
 * Portfolio documentation data, Flask code skeletons, and Cybersecurity justifications 
 * for the "Nexra Deep URL Analyzer" academic CSE internship.
 */

export interface DocCategory {
  id: string;
  title: string;
  icon: string;
  description: string;
  markdownContent: string;
}

export const ARCHITECTURE_TEXT = `
## 1. Complete System Architecture
The "Nexra Deep URL Analyzer" is split into a streamlined, high-efficiency decoupled architecture. 

\`\`\`
  +-------------------------------------------------------------+
  |                        FRONTEND UI                          |
  |  - Modern Dark Dashboard (React / Tailwind UI Components)   |
  |  - Interactive Base24 Obfuscator & Attack Payload Generator |
  |  - Visual Gauge Risk Score Charts & Detailed Indicators     |
  +------------------------------+------------------------------+
                                 |
                                 v [Interactive REST Client Request]
  +-------------------------------------------------------------+
  |               NEXRA CORE ENGINE (FLASK BACKEND)             |
  |                                                             |
  |  STAGE 1: Normalizer & Heuristics                           |
  |           - Collapses duplicate path delimiters             |
  |           - Rectifies backslash characters (\\)              |
  |                                                             |
  |  STAGE 2: Multi-Pass Encoder Unescaper                      |
  |           - Peels recursive Percent('%') sequences          |
  |                                                             |
  |  STAGE 3: Base24 Scanner Engine                             |
  |           - Extracts queries, paths, domains, and hashes     |
  |           - Performs Base24 Alphabet matching               |
  |           - Cryptographic Decode to readable strings        |
  |                                                             |
  |  STAGE 4: Recursive Trace Scanner                           |
  |           - Analyzes the decoded interior strings           |
  |                                                             |
  |  STAGE 5: Threat Heuristics                                 |
  |           - Brand impersonation, punycode spoof markers    |
  |           - Shannon entropy and subdomain count metrics     |
  |                                                             |
  |  STAGE 6: Weighted Risk Orchestrator & Verdict Producer      |
  |           - Safe (0-24) | Suspicious (25-59) | Threat (60+) |
  +-------------------------------------------------------------+
\`\`\`

---

## 2. Recommended Directory Tree (Flask Backend)
For your CSE submission, here is the clean, modular directory structure that you should use in your native Python workspace:

\`\`\`text
nexra-url-analyzer/
│
├── app.py                     # Main Flask Application & Endpoint Router
├── requirements.txt           # Python dependency files
├── README.md                  # Project installation and operational setup instructions
│
├── core/
│   ├── __init__.py
│   ├── base24_codec.py        # Custom Base24 encoding & decoding algorithms
│   ├── url_normalizer.py      # Cleans, strips, and pre-processes malformed strings
│   ├── entropy_calculator.py  # Computes Shannon character entropy values
│   └── threat_heuristics.py   # Analyzes domains, brands, and punycode markers
│
└── templates/
    └── index.html             # Unified cyber dashboard interface (HTML/JS/Tailwind)
\`\`\`
`;

export const WHY_SCANNERS_FAIL = `
## Why Traditional URL Scanners Fail on Obfuscation
Legacy threat scanning gateways, network proxies, and firewall parsers generally fail to protect endpoints against encoded url attacks for three distinct reasons:

1. **Passive Single-Pass Evaluation**: Most security middle-boxes parse a URL once using a simple regex pattern. If an attacker embeds a phishing link as a secondary layer (e.g., in a query parameter inside a legitimite portal like \`https://google.com/url?q=...\`), standard filters will declare the URL "Safe" because the primary domain is Google. The scanner fails to unpack the inner parameters.
2. **Layered Obfuscation (Double-URL Encoding)**: Legacy parsers only decode percent encodings once. Attackers exploit this behavior by performing multi-stage encoding (encoding the percent character itself as \`%25\`). To a standard scanner's regex, \`%25%33%32%25%36%66%25%36%37%25%36%39%25%36%65\` appears as a junk string of hashes. To the target browser, it is evaluated as "login". Nexra solves this by running a **recursive decompression unescaper loop** until the string fully stabilizes.
3. **Encoding Schemes Out of Standard Range (Base24 Proximity)**: Firewalls often look for generic patterns like Base64 (which contains typical \`=\` padding or specific character frequencies). Custom alphabets like **Base24** use a restricted 24-character subset of consonants and digits, rendering traditional base-decoders completely blind. Because the payload looks like a normal random tracking key or ticket token (e.g., \`?tx=KJH49WQT\`), it bypasses list filters with zero alerts.
`;

export const FLASK_APP_PY = `\`\`\`python
# File: app.py
# Nexra Deep URL Analyzer - Core Flask Server
# Author: B.Tech CSE Intern

import math
import urllib.parse
from flask import Flask, render_code, render_template, request, jsonify
from core.base24_codec import decode_base24, is_base24_candidate, verify_base24_payload
from core.url_normalizer import normalize_url_heuristic, recursive_url_decode
from core.entropy_calculator import compute_shannon_entropy
from core.threat_heuristics import analyze_threat_vectors

app = Flask(__name__)

@app.route("/", methods=["GET"])
def home():
    # Renders the main dashboard interface
    return render_template("index.html")

@app.route("/api/analyze", methods=["POST"])
def analyze_endpoint():
    data = request.get_json() or {}
    url_input = data.get("url", "").strip()
    
    if not url_input:
        return jsonify({"error": "Empty URL provided", "isValid": False}), 400
        
    try:
        results = perform_deep_analysis(url_input)
        return jsonify(results)
    except Exception as e:
        return jsonify({"error": str(e), "isValid": False}), 500

def perform_deep_analysis(url, recursive_depth=0):
    # Step 1: Normalization
    normalized = normalize_url_heuristic(url)
    
    # Step 2: Multi-pass url decoding
    decoded_percent, layers = recursive_url_decode(normalized)
    
    # Step 3: Parse components
    parsed_url = urllib.parse.urlparse(
        decoded_percent if "://" in decoded_percent else "https://" + decoded_percent
    )
    host = parsed_url.netloc or decoded_percent.split("/")[0]
    
    # Step 4: Extract base24 tokens
    base24_findings = []
    
    # Scan query parameters
    query_params = urllib.parse.parse_qs(parsed_url.query)
    for param_name, param_values in query_params.items():
        for value in param_values:
            if len(value) >= 6 and is_base24_candidate(value):
                is_valid, decoded_str, payload_type = verify_base24_payload(value)
                if is_valid:
                    # Recursive analysis of nested URLs
                    nested_analysis = None
                    if ("://" in decoded_str or "." in decoded_str) and recursive_depth < 2:
                        nested_analysis = perform_deep_analysis(decoded_str, recursive_depth + 1)
                        
                    base24_findings.append({
                        "source": f"query ({param_name})",
                        "encoded": value,
                        "decoded": decoded_str,
                        "type": payload_type,
                        "recursive": nested_analysis
                    })
                    
    # Scan path components
    path_segments = parsed_url.path.split("/")
    for seq in path_segments:
        if len(seq) >= 8 and is_base24_candidate(seq):
            is_valid, decoded_str, payload_type = verify_base24_payload(seq)
            if is_valid:
                nested_analysis = None
                if ("://" in decoded_str or "." in decoded_str) and recursive_depth < 2:
                    nested_analysis = perform_deep_analysis(decoded_str, recursive_depth + 1)
                base24_findings.append({
                    "source": "path segment",
                    "encoded": seq,
                    "decoded": decoded_str,
                    "type": payload_type,
                    "recursive": nested_analysis
                })
                
    # Step 5: Heuristic threat vectors
    indicators, base_score = analyze_threat_vectors(host, url, layers, len(base24_findings) > 0)
    
    # Add Base24 scoring impacts
    for finding in base24_findings:
        indicators.append({
            "id": "base24_found",
            "category": "obfuscation",
            "severity": "high",
            "title": "Decoded Base24 obfuscated payload",
            "description": f"Found embedded Base24 material encoded inside {finding['source']}.",
            "evidence": f"Payload: {finding['decoded']}",
            "scoreImpact": 45
        })
        base_score += 45

    # Cap score at 100
    risk_score = min(100, max(0, base_score))
    
    # Determine the strict threat category
    if risk_score >= 60:
        verdict = "HIGH_RISK"
    elif risk_score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"
        
    return {
        "originalUrl": url,
        "normalizedUrl": normalized,
        "isValid": True,
        "length": len(url),
        "entropy": compute_shannon_entropy(url),
        "hasBase24": len(base24_findings) > 0,
        "decodedPayloads": base24_findings,
        "indicators": indicators,
        "riskScore": risk_score,
        "verdict": verdict
    }

if __name__ == "__main__":
    print("Initializing Nexra Deep URL Analyzer Prototype...")
    app.run(host="0.0.0.0", port=3000, debug=True)
\`\`\`
`;

export const FLASK_UTILS_PY = `\`\`\`python
# File: core/base24_codec.py
# Custom Base24 cryptographic translation tools for Nexra Deep URL Analyzer

import re

# Consonants & digits. Missing characters: I, O, L, S, Z, 0, 1, 5
BASE24_ALPHABET = "BCDFGHJKMPQRTVWXY2346789"

def encode_base24(text: str) -> str:
    """Mathematical base conversion of string to Base24."""
    if not text:
        return ""
    
    # Convert string to huge integer value (Big Endian)
    bytes_arr = text.encode("utf-8")
    num = 0
    for byte in bytes_arr:
        num = (num << 8) + byte
        
    if num == 0:
        return BASE24_ALPHABET[0]
        
    result = ""
    temp = num
    while temp > 0:
        remainder = temp % 24
        result = BASE24_ALPHABET[remainder] + result
        temp = temp // 24
        
    return result

def decode_base24(b24_str: str) -> str:
    """Reverse base conversion of Base24 string to UTF-8 text."""
    if not b24_str:
        return ""
        
    cleaned = re.sub(f"[^{BASE24_ALPHABET}]", "", b24_str.upper())
    if not cleaned:
        return ""
        
    num = 0
    for char in cleaned:
        val = BASE24_ALPHABET.index(char)
        num = (num * 24) + val
        
    # Convert integer back to bytes
    byte_list = []
    temp = num
    while temp > 0:
        byte_list.insert(0, temp & 0xFF)
        temp = temp >> 8
        
    try:
        return bytes(byte_list).decode("utf-8")
    except Exception:
        return ""

def is_base24_candidate(token: str) -> bool:
    """Returns True if the string is consisting solely of Base24 characters."""
    if len(token) < 5:
        return False
    pattern = f"^[^{BASE24_ALPHABET}]+$"
    # Checks if any non-alphabet letter exists
    return bool(re.match(f"^[^{BASE24_ALPHABET}]*$", token, re.IGNORECASE) is None)

def verify_base24_payload(token: str):
    """Verifies if the decrypted token features coherent text, directories or domains."""
    if not re.match(f"^[{BASE24_ALPHABET}]+$", token, re.IGNORECASE):
        return False, "", ""
        
    decoded = decode_base24(token)
    if len(decoded) < 5:
        return False, "", ""
        
    # Heuristic matching indicators
    has_scheme = "://" in decoded
    has_domain = "." in decoded and "/" in decoded
    suspicious_words = any(w in decoded.lower() for w in ["login", "secure", "verify", "paypal", "bank"])
    is_printable = all(32 <= ord(c) < 127 for c in decoded)
    
    if is_printable:
        if has_scheme:
            return True, decoded, "Nested URL Redirect"
        elif has_domain:
            return True, decoded, "Nested Host/Domain"
        elif suspicious_words:
            return True, decoded, "Obfuscated Phishing Threat Vector"
            
    return False, "", ""
\`\`\`
`;

export const FLASK_THEURISTICS_PY = `\`\`\`python
# File: core/threat_heuristics.py
# Core Phishing Heuristic Vector Weights Evaluation

import math

SUSPICIOUS_KEYWORD_LIST = [
    "login", "signin", "update", "secure", "verify", "verification", 
    "account", "billing", "bank", "paypal", "credential", "password"
]

BRAND_DIRECTORY = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "netflix": "netflix.com",
    "amazon": "amazon.com"
}

def analyze_threat_vectors(host: str, full_url: str, url_decode_depth: int, has_base24: bool):
    """Computes basic risk flags and compiles heuristic impacts."""
    indicators = []
    score = 0
    
    # 1. URL Length Checks
    if len(full_url) > 100:
        indicators.append({
            "id": "len_high",
            "category": "structure",
            "title": "Extreme URL length",
            "description": "Elongated characters help obscure actual domain fields.",
            "evidence": f"{len(full_url)} characters",
            "scoreImpact": 15
        })
        score += 15
        
    # 2. Subdomain Nested Level
    sub_parts = host.split(".")
    sub_count = len(sub_parts) - 2 # excluding domain + tld
    if sub_count >= 3:
        indicators.append({
            "id": "sub_nested",
            "category": "domain",
            "title": "Unusually dense subdomain nesting",
            "description": "Multi-layered systems point toward redirection hijacking decoy campaigns.",
            "evidence": f"{sub_count} layers",
            "scoreImpact": 18
        })
        score += 18
        
    # 3. IP Verification
    if any(char.isdigit() for char in host.replace(".", "")) and host.replace(".", "").isdigit():
         indicators.append({
            "id": "ip_host",
            "category": "domain",
            "title": "IP address hostname bypass",
            "description": "Phishers bypass DNS blacklisting by referencing hosting servers directly.",
            "evidence": f"Host IP: {host}",
            "scoreImpact": 35
         })
         score += 35
         
    # 4. Brand Impersonation Rules
    for brand, real_tld in BRAND_DIRECTORY.items():
        if brand in host.lower():
            is_valid = host.lower() == real_tld or host.lower().endswith("." + real_tld)
            if not is_valid:
                indicators.append({
                    "id": f"brand_imperson_{brand}",
                    "category": "domain",
                    "title": f"Impersonation threat: {brand.upper()}",
                    "description": f"Contains brand name '{brand}', but authenticates on unregistered TLD.",
                    "evidence": f"Keyword found in unverified domain: {host}",
                    "scoreImpact": 35
                })
                score += 35
                break
                
    # 5. Double percent encoding
    if url_decode_depth >= 2:
        indicators.append({
            "id": "double_percent",
            "category": "obfuscation",
            "title": "Multi-layer percent encodings",
            "description": "Bypasses intrusion detection monitors using secondary unescape stacks.",
            "evidence": f"{url_decode_depth} encoding layers",
            "scoreImpact": 20
        })
        score += 20
        
    return indicators, score
\`\`\`
`;

export const FLASK_INDEX_HTML = `\`\`\`html
<!-- File: templates/index.html -->
<!-- Dynamic Internship Dashboard for Nexra Deep URL Analyzer -->
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Nexra Deep URL Analyzer - Core Prototype</title>
    <!-- Tailwind CSS CDN -->
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans">
    <header class="border-b border-slate-800 bg-slate-900/50 py-4 px-6">
        <div class="max-w-7xl mx-auto flex justify-between items-center">
            <h1 class="text-xl font-bold tracking-tight text-emerald-400">Nexra Deep URL Analyzer</h1>
            <span class="text-xs bg-emerald-950 text-emerald-400 border border-emerald-800 px-3 py-1 rounded-full font-mono">
                B.Tech CSE Internship Prototype
            </span>
        </div>
    </header>
    
    <main class="max-w-4xl mx-auto px-4 py-10">
        <!-- Dashboard Container -->
        <div class="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-xl mb-8">
            <h2 class="text-lg font-semibold mb-2">Deep Phishing Scanner</h2>
            <p class="text-xs text-slate-400 mb-6">Enter a URL to perform normalisation, unescaping, Base24 decryption, and heuristic risk profiling.</p>
            
            <div class="flex gap-3">
                <input type="text" id="urlInput" placeholder="http://secure-verify.com/login?token=BFFHTKWWP..." 
                       class="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-4 py-3 text-sm focus:outline-none focus:border-emerald-500 font-mono text-emerald-100 placeholder:text-slate-600">
                <button onclick="runAnalysis()" id="btnText" class="bg-emerald-600 hover:bg-emerald-500 font-medium text-sm text-slate-950 px-6 py-3 rounded-lg cursor-pointer transition">
                    Analyze URL
                </button>
            </div>
        </div>

        <!-- Progress/Result Display Cards -->
        <div id="resultsArea" class="hidden space-y-6">
            <!-- Summary Header Card -->
            <div class="bg-slate-900 border border-slate-800 rounded-xl p-6 flex justify-between items-center">
                <div>
                    <h3 class="text-sm font-semibold text-slate-400 uppercase tracking-wider">Analysis Verdict</h3>
                    <p id="verdictLabel" class="text-2xl font-bold mt-1 text-emerald-400">SAFE</p>
                    <p id="scannedUrl" class="text-xs font-mono text-slate-400 mt-2 truncate w-[400px]">http://example.com</p>
                </div>
                <div class="text-right">
                    <span class="text-sm text-slate-400 uppercase tracking-wider block">Risk Score</span>
                    <span id="riskScoreLabel" class="text-5xl font-extrabold font-mono text-emerald-400">0</span>
                    <span class="text-slate-500 font-mono">/100</span>
                </div>
            </div>

            <!-- Base24 Extracted Information Container -->
            <div id="base24Panel" class="hidden bg-slate-900 border border-slate-800 rounded-xl p-6">
                <h3 class="text-md font-semibold text-amber-400 flex items-center gap-2 mb-4">
                     Base24 Obfuscation Found!
                </h3>
                <div id="base24PayloadsContainer" class="space-y-4">
                    <!-- Javascript populates payloads inside-->
                </div>
            </div>

            <!-- Risk Indicators -->
            <div class="bg-slate-900 border border-slate-800 rounded-xl p-6">
                <h3 class="text-md font-semibold mb-4">Risk Flags & Heuristic Reports</h3>
                <div id="indicatorsList" class="space-y-3">
                    <!-- Javascript compiles indicator components here -->
                </div>
            </div>
        </div>
    </main>

    <script>
        async function runAnalysis() {
            const url = document.getElementById("urlInput").value.trim();
            if (!url) return alert("Please supply a scanning target!");
            
            const btn = document.getElementById("btnText");
            btn.innerText = "Scanning...";
            btn.disabled = true;
            
            try {
                const response = await fetch("/api/analyze", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ url: url })
                });
                const data = await response.json();
                
                // Show results segment
                document.getElementById("resultsArea").classList.remove("hidden");
                
                // Update Text Labels
                document.getElementById("scannedUrl").innerText = data.originalUrl;
                document.getElementById("riskScoreLabel").innerText = data.riskScore;
                
                const verdictEl = document.getElementById("verdictLabel");
                verdictEl.innerText = data.verdict;
                
                // Set color schemes
                if (data.verdict === 'HIGH_RISK') {
                    verdictEl.className = "text-2xl font-bold mt-1 text-red-500";
                    document.getElementById("riskScoreLabel").className = "text-5xl font-extrabold font-mono text-red-500";
                } else if (data.verdict === 'SUSPICIOUS') {
                    verdictEl.className = "text-2xl font-bold mt-1 text-amber-500";
                    document.getElementById("riskScoreLabel").className = "text-5xl font-extrabold font-mono text-amber-500";
                } else {
                    verdictEl.className = "text-2xl font-bold mt-1 text-emerald-400";
                    document.getElementById("riskScoreLabel").className = "text-5xl font-extrabold font-mono text-emerald-400";
                }
                
                // Update Base24 payloads Panel
                const b24Panel = document.getElementById("base24Panel");
                const b24Container = document.getElementById("base24PayloadsContainer");
                b24Container.innerHTML = "";
                
                if (data.hasBase24 && data.decodedPayloads.length > 0) {
                    b24Panel.classList.remove("hidden");
                    data.decodedPayloads.forEach(p => {
                        const div = document.createElement("div");
                        div.className = "bg-slate-950 border border-slate-800 rounded-lg p-4 font-mono text-xs";
                        div.innerHTML = \`
                            <div class="flex justify-between font-bold text-amber-400 mb-1">
                                <span>Source: \${p.source}</span>
                            </div>
                            <div class="grid grid-cols-2 gap-4 mt-2">
                                <div>
                                    <span class="text-slate-500 text-[10px] block font-sans">ENCODED PAYLOAD</span>
                                    <span class="text-amber-500 break-all">\${p.encoded}</span>
                                </div>
                                <div class="border-l border-slate-800 pl-4">
                                    <span class="text-slate-500 text-[10px] block font-sans">DECODED CLEARTEXT</span>
                                    <span class="text-emerald-400 break-all font-bold">\${p.decoded}</span>
                                </div>
                            </div>
                        \`;
                        b24Container.appendChild(div);
                    });
                } else {
                    b24Panel.classList.add("hidden");
                }
                
                // Update Indicators Area
                const indList = document.getElementById("indicatorsList");
                indList.innerHTML = "";
                
                if (data.indicators.length === 0) {
                    indList.innerHTML = \`<div class="text-slate-400 text-sm py-4 text-center">No anomalies detected. Target URL matches normal safe parameters.</div>\`;
                } else {
                    data.indicators.forEach(ind => {
                        const sevColor = ind.severity === 'high' ? 'bg-red-500/10 border-red-500/20 text-red-500' : 
                                         ind.severity === 'medium' ? 'bg-amber-500/10 border-amber-500/20 text-amber-500' : 
                                         'bg-blue-500/10 border-blue-500/20 text-blue-400';
                        const item = document.createElement("div");
                        item.className = \`\${sevColor} border rounded-lg p-4 text-xs\`;
                        item.innerHTML = \`
                            <h4 class="font-bold text-sm mb-1 flex justify-between items-center">
                                <span>\${ind.title}</span>
                                <span class="text-[10px] uppercase font-mono px-2 py-0.5 rounded-full border border-current font-medium">+\${ind.scoreImpact} Impact</span>
                            </h4>
                            <p class="text-slate-300 leading-relaxed font-sans mt-2 opacity-90">\${ind.description}</p>
                            <p class="text-slate-400 font-mono mt-2 pt-2 border-t border-slate-800/40 text-[10px]"><span class="font-sans font-medium">Evidence:</span> \${ind.evidence}</p>
                        \`;
                        indList.appendChild(item);
                    });
                }
                
            } catch (err) {
                alert("Scan failed to trigger. Verify network connectivity.");
            } finally {
                btn.innerText = "Analyze URL";
                btn.disabled = false;
            }
        }
    </script>
</body>
</html>
\`\`\`
`;

export const DOCUMENTATION_CATEGORIES: DocCategory[] = [
  {
    id: "architecture",
    title: "System Architecture",
    icon: "Network",
    description: "Component layout, pipeline analysis sequences, and local directory map.",
    markdownContent: ARCHITECTURE_TEXT
  },
  {
    id: "flask_app",
    title: "Flask Controller (app.py)",
    icon: "Cpu",
    description: "Main python route coordinator, content unescaper, and orchestrator script.",
    markdownContent: FLASK_APP_PY
  },
  {
    id: "base24_code",
    title: "Base24 Codec Component",
    icon: "KeyRound",
    description: "Mathematical base reduction codec, binary translation, and key validation metrics.",
    markdownContent: FLASK_UTILS_PY
  },
  {
    id: "threat_heuristics",
    title: "Threat Heuristics Library",
    icon: "ShieldAlert",
    description: "Evaluator routines, brand match lists, IP lookups, and score weighting arrays.",
    markdownContent: FLASK_THEURISTICS_PY
  },
  {
    id: "flask_ui",
    title: "Frontend Template Source",
    icon: "Layers",
    description: "Unified web client written in HTML with responsive CSS and analyzer script.",
    markdownContent: FLASK_INDEX_HTML
  },
  {
    id: "why_scanners_fail",
    title: "Cybersecurity Diagnosis",
    icon: "Binary",
    description: "Deep dive explaining where traditional signature based anti-phishing gateways collapse.",
    markdownContent: WHY_SCANNERS_FAIL
  }
];
