# Nexra Deep URL Analyzer — Cybersecurity Portfolio Project

Nexra Deep URL Analyzer is a complete, production-ready **URL Analysis Platform** designed with a modern dark security-operations theme. Engineered strictly as a professional portfolio submission for B.Tech CS / Cybersecurity Internships, this system traces, decrypts, and scores advanced bypass payloads used by sophisticated threat campaigns.

## Key Technical Specifications & Architectural Flow

The application processes untrusted URL targets through a sequence of algorithmic heuristic checks:

```
[Target URL Input]
       │
       ▼
 16-Pass Nested Unquotes (Evasion Bypass Tracing)
       │
       ▼
 Base24 Encoder/Decoder Matching & Extraction
       │
       ├─► (Entropy Character Estimation)
       ├─► (IDN Homograph Domain Spoof Parsing)
       ├─► (Direct IP Host bypass scans)
       └─► (Lexical Query Keyword analysis)
       │
       ▼
 Heuristic Score Aggregation & Severity Classification Indicator Cards
```

1. **Shannon Entropy Estimator**: Computes density distribution scoring to flag custom base encoding protocols or high randomness indicative of remote shell payloads or hidden tracking parameters.
2. **Double Percent-Decode Pipeline**: Recursively trace-unescapes double-percent encoded payloads (e.g. `%25%33%32` translating to bypass rules) up to 16 cycles deep.
3. **Punycode (IDN) Checker**: Identifies Homograph bypass schemes (Cyrillic characters masquerading as standard ASCII).
4. **Base24 Decoder**: Employs mathematical reduction algorithms to extract hidden targets hidden via the customized B24 alphabet: `BCDFGHJKMPQRTVWXY2346789`, completely bypassing static keywords matching tools.

---

## File Architecture Directory Structure

```
.
├── app.py                  # Core Flask backend containing Heuristic engines and custom math decoders
├── templates/
│   └── index.html          # Modern dark-cyber themed Tailwind console GUI (Single Page App)
├── static/
│   ├── style.css           # Premium glow aesthetics, custom animations, and radial dialect rules
│   └── script.js           # Client-side form controllers, live Base24 encoders, and AJAX fetch links
├── requirements.txt         # Minimalist Python dependency mappings
└── README.md               # Extensive project instructions
```

---

## Quickstart Instructions — Running the application locally

Ensure Python 3.9+ is installed on your operating terminal. Follow the simple commands to initialize your environment:

### 1. Install Required Libraries
```bash
pip install -r requirements.txt
```

### 2. Launch the Web Application
```bash
python app.py
```

### 3. Open local dashboard
The default listener will bind immediately to `http://127.0.0.1:3000`. Navigate your local internet browser to test the live platform.

---

## Technical Disclaimer & Policy Usage Information

This tooling is compiled strictly as an defensive security platform for educational training, penetration testing, and student academic review. Ensure to analyze links exclusively under authorized configurations and sandboxed networks.
