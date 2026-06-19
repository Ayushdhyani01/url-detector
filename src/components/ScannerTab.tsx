import React, { useState, useEffect } from "react";
import { 
  Search, ShieldCheck, ShieldAlert, AlertTriangle, Cpu, Globe, 
  Activity, ArrowRight, HelpCircle, Check, Copy, History, Trash2
} from "lucide-react";
import { analyzeUrl } from "../utils/analyzer";
import { URLAnalysis, DecodedPayload } from "../types";

// Quick Preset Malicious & Safe Links for testing and demonstrating
const SCAN_PRESETS = [
  {
    name: "Base24 Decoy Redirect (Recursive Phish)",
    url: "https://dhl-express-portal.info/verify?token=G6MT3Y4R7W9Q2KVHXT9T7WY82W1B",
    notes: "Attacker hides a fake PayPal login portal inside a Base24 parameter ('token'). Necra decrypts this back to 'http://paypal-verification.com/login' and triggers a nested threat assessment."
  },
  {
    name: "Double Encoded Route Redirect",
    url: "http://chasebank-sec-routes.org/dispatch.jsp?to=%25%36%38%25%37%34%25%37%34%25%37%30%25%37%33%25%33%61%25%32%66%25%32%66%25%37%30%25%36%31%25%37%39%25%37%30%25%36%31%25%36%63%25%32%64%25%37%33%25%36%35%25%36%33%25%37%35%25%37%32%25%36%35%25%32%65%25%36%35%25%37%35%25%32%66",
    notes: "Demonstrates multi-pass percentage unescaping. Legacy filters miss %25%36%38, while Nexra extracts the full nested URL: 'http://paypal-secure.eu/'."
  },
  {
    name: "IDN Homograph Domain Spoof",
    url: "https://xn--mcrosoft-yxb.com-security.update-billing.net/office365/",
    notes: "Flags Punycode unicode homoglyphs, extreme subdomain count architectures, and brand impersonation of Microsoft on an unregistered external host."
  },
  {
    name: "Decimal IP Host Bypass",
    url: "http://2130706433/login/paypal/verify.html",
    notes: "Uses the decimal representation (2130706433) of local IP '127.0.0.1'. Overrides general TLD and DNS-filtering models completely."
  },
  {
    name: "Safe High-Authority Portal",
    url: "https://www.google.com/search?q=cybersecurity+defense+algorithms",
    notes: "Standard clean research query. Returns safe flags, zero phishing keywords, and a low baseline risk score."
  }
];

interface ScannerTabProps {
  preloadedUrl: string;
  clearPreloadedUrl: () => void;
}

export default function ScannerTab({ preloadedUrl, clearPreloadedUrl }: ScannerTabProps) {
  const [urlInput, setUrlInput] = useState("");
  const [analysisResult, setAnalysisResult] = useState<URLAnalysis | null>(null);
  const [scanHistory, setScanHistory] = useState<URLAnalysis[]>([]);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);
  const [isCopiedMain, setIsCopiedMain] = useState(false);
  
  const handleAnalyze = (targetUrl: string) => {
    if (!targetUrl.trim()) return;
    const result = analyzeUrl(targetUrl);
    setAnalysisResult(result);
    setUrlInput(targetUrl);
    
    // Add to history (avoid exact duplicate adjacent values)
    setScanHistory(prev => {
      const filtered = prev.filter(h => h.originalUrl !== result.originalUrl);
      return [result, ...filtered].slice(0, 8);
    });
  };

  useEffect(() => {
    if (preloadedUrl) {
      setUrlInput(preloadedUrl);
      handleAnalyze(preloadedUrl);
      clearPreloadedUrl();
    }
  }, [preloadedUrl]);

  const copyToClipboard = (text: string, index: number | null = null) => {
    navigator.clipboard.writeText(text);
    if (index !== null) {
      setCopiedIndex(index);
      setTimeout(() => setCopiedIndex(null), 1500);
    } else {
      setIsCopiedMain(true);
      setTimeout(() => setIsCopiedMain(false), 1500);
    }
  };

  // Helper colors based on score
  const getScoreColor = (score: number) => {
    if (score >= 60) return "text-red-500 border-red-500 bg-red-950/20";
    if (score >= 25) return "text-amber-500 border-amber-500 bg-amber-950/20";
    return "text-emerald-400 border-emerald-500 bg-emerald-950/20";
  };

  const getVerdictBadge = (verdict: string) => {
    if (verdict === "HIGH_RISK") {
      return (
        <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-red-950 text-red-400 border border-red-800 animate-pulse">
          <ShieldAlert size={12} /> High Risk Phishing Vector
        </span>
      );
    }
    if (verdict === "SUSPICIOUS") {
      return (
        <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-amber-950 text-amber-400 border border-amber-800">
          <AlertTriangle size={12} /> Suspicious Anomaly Flags
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-950 text-emerald-400 border border-emerald-800">
        <ShieldCheck size={12} /> Safe / Non-Suspicious
      </span>
    );
  };

  // Renders nested recursive analysis chains
  const renderRecursiveResult = (payload: DecodedPayload, index: number) => {
    if (!payload.recursiveResult) return null;
    const subResult = payload.recursiveResult;
    return (
      <div key={`nested-${index}`} className="mt-4 border border-slate-700/60 bg-slate-900/40 rounded-lg p-4 ml-4">
        <div className="flex items-center justify-between border-b border-slate-800 pb-2 mb-3">
          <div className="flex items-center gap-2">
            <Cpu size={14} className="text-emerald-400 animate-pulse" />
            <span className="text-xs font-mono font-semibold text-emerald-400 uppercase tracking-widest text-[10px]">
              Recursive Execution Layer 1
            </span>
          </div>
          <span className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
            subResult.riskScore >= 60 ? "border-red-800 text-red-400 bg-red-950/50" :
            subResult.riskScore >= 25 ? "border-amber-800 text-amber-400 bg-amber-950/50" :
            "border-emerald-800 text-emerald-400 bg-emerald-950/50"
          }`}>
            Risk Score: {subResult.riskScore}/100
          </span>
        </div>
        <p className="text-[11px] text-slate-400 font-mono break-all mb-2">
          <span className="text-slate-500 font-sans font-medium">Decoded Target URL:</span> {subResult.originalUrl}
        </p>

        {subResult.indicators.length > 0 ? (
          <div className="space-y-1.5 mt-2">
            <span className="text-[9px] text-slate-500 uppercase tracking-wider font-semibold font-sans block mb-1">
              Indicators in obfuscated target:
            </span>
            {subResult.indicators.map((ind, i) => (
              <div key={i} className="flex gap-2 items-start text-[10px] bg-slate-950/60 p-2 rounded border border-slate-800/40">
                <span className={`w-1.5 h-1.5 rounded-full mt-1.5 flex-shrink-0 ${
                  ind.severity === "high" ? "bg-red-500" : ind.severity === "medium" ? "bg-amber-500" : "bg-blue-400"
                }`} />
                <div className="flex-1">
                  <span className="font-mono text-slate-200 font-semibold">{ind.title}</span>
                  <span className="text-slate-400 block mt-0.5 leading-normal font-sans">{ind.description}</span>
                </div>
                <span className="text-slate-500 font-mono text-[9px]">+{ind.scoreImpact}</span>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-[10px] text-slate-500 italic py-1">No separate anomalies inside decoded scope.</div>
        )}
      </div>
    );
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
      {/* Target Scanning & Options Section */}
      <div className="lg:col-span-7 space-y-6">
        
        {/* Core Scanner Input Box */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md shadow-slate-950/40 relative overflow-hidden">
          <div className="absolute top-0 left-0 w-2 h-full bg-emerald-500" />
          <h2 className="text-base font-semibold font-display text-slate-100 mb-1 flex items-center gap-2">
            <Activity size={16} className="text-emerald-400" />
            Core Analytics Parser
          </h2>
          <p className="text-xs text-slate-400 mb-5">
            Submit a suspect link. The pipeline normalizes strings, unescapes double percent values, decodes Base24 arrays, and recursive-scans inside hidden content.
          </p>

          <form onSubmit={(e) => { e.preventDefault(); handleAnalyze(urlInput); }} className="space-y-4">
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <input
                  type="text"
                  placeholder="https://secure.paypal.com-verify.ru/token=GFKW9..."
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  className="w-full text-xs font-mono text-slate-100 placeholder:text-slate-600 bg-slate-950 border border-slate-850 rounded-lg pl-9 pr-4 py-3.5 focus:outline-none focus:ring-1 focus:ring-emerald-500"
                />
                <Search size={14} className="absolute left-3.5 top-4 text-slate-500" />
              </div>
              <button
                type="submit"
                className="w-full sm:w-auto bg-emerald-600 hover:bg-emerald-500 font-sans font-medium text-xs text-slate-950 px-6 py-3.5 rounded-lg border-b-2 border-emerald-850 transition hover:-translate-y-0.5 cursor-pointer flex items-center justify-center gap-1.5"
              >
                Assemble & Analyze
              </button>
            </div>
          </form>
        </div>

        {/* Real Phishing Attack Demos & Presets */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md">
          <h3 className="text-xs font-bold font-display uppercase tracking-wider text-slate-300 mb-3 flex items-center gap-2">
            🔬 Attack Demonstration Templates
          </h3>
          <p className="text-[11px] text-slate-400 mb-4 leading-relaxed">
            Click any signature sample below to pre-load and test specific evasion tactics (and watch Nexra dissect them):
          </p>
          <div className="space-y-3">
            {SCAN_PRESETS.map((p, index) => (
              <button
                key={index}
                onClick={() => handleAnalyze(p.url)}
                className="w-full text-left bg-slate-950/60 hover:bg-slate-950 hover:border-slate-700 transition p-3.5 rounded-lg border border-slate-850/80 group flex flex-col justify-between"
              >
                <div className="flex justify-between items-center w-full mb-1">
                  <span className="text-xs font-semibold text-emerald-400 group-hover:text-emerald-300 font-sans">
                    {p.name}
                  </span>
                  <span className="text-[9px] text-slate-500 font-mono">Preset {index + 1}</span>
                </div>
                <p className="text-[10px] text-slate-300 font-mono truncate w-full mb-2 bg-slate-900/50 py-1 px-2 rounded-md border border-slate-800">
                  {p.url}
                </p>
                <p className="text-[10px] text-slate-400 italic leading-normal">
                  <span className="text-slate-500 font-sans font-semibold">Tactic:</span> {p.notes}
                </p>
              </button>
            ))}
          </div>
        </div>

        {/* Recent Scan History */}
        {scanHistory.length > 0 && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
            <div className="flex justify-between items-center mb-4">
              <h3 className="text-xs font-bold uppercase text-slate-300 tracking-wider flex items-center gap-2">
                <History size={13} /> Session Scanning Log
              </h3>
              <button 
                onClick={() => { setScanHistory([]); setAnalysisResult(null); }}
                className="text-[10px] text-slate-400 hover:text-red-400 transition flex items-center gap-1"
              >
                <Trash2 size={11} /> Clear Log
              </button>
            </div>
            
            <div className="space-y-2">
              {scanHistory.map((item, index) => (
                <div 
                  key={index}
                  className="flex items-center justify-between p-2.5 rounded-md text-xs font-mono bg-slate-950 border border-slate-850"
                >
                  <span className="truncate w-1/2 text-slate-300">{item.originalUrl}</span>
                  <div className="flex items-center gap-3">
                    <span className={`text-[10px] px-1.5 py-0.5 rounded border ${
                      item.riskScore >= 60 ? "border-red-900 text-red-400 bg-red-950/30" : 
                      item.riskScore >= 25 ? "border-amber-900 text-amber-400 bg-amber-950/30" : 
                      "border-emerald-900 text-emerald-400 bg-emerald-950/30"
                    }`}>
                      {item.riskScore} / 100
                    </span>
                    <button 
                      onClick={() => setAnalysisResult(item)}
                      className="text-[10px] text-emerald-400 hover:underline font-sans cursor-pointer"
                    >
                      View Report
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Realtime Results & Interactive Dashboard Gauges */}
      <div className="lg:col-span-5 space-y-6">
        {analysisResult ? (
          <>
            {/* Visual Gauge Metric Summary */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 flex flex-col items-center justify-center text-center shadow-md relative overflow-hidden">
              <span className="absolute top-3 right-3 text-[9px] bg-slate-950 px-2 py-0.5 border border-slate-800 rounded-full font-mono text-slate-500">
                VERDICT GAUGING
              </span>
              
              <h3 className="text-xs uppercase text-slate-400 tracking-widest font-mono font-semibold mb-6 w-full text-left border-b border-slate-800 pb-2">
                Scanning Telemetry
              </h3>

              {/* Glowing Interactive Circle Score Dial */}
              <div className="relative flex items-center justify-center w-40 h-40 mb-6">
                <svg className="w-full h-full transform -rotate-90">
                  {/* Outer Background ring */}
                  <circle
                    cx="80"
                    cy="80"
                    r="68"
                    className="stroke-slate-800"
                    strokeWidth="8"
                    fill="transparent"
                  />
                  {/* Main score ring */}
                  <circle
                    cx="80"
                    cy="80"
                    r="68"
                    className={`transition-all duration-1000 ${
                      analysisResult.riskScore >= 60 ? "stroke-red-500" :
                      analysisResult.riskScore >= 25 ? "stroke-amber-500" :
                      "stroke-emerald-400"
                    }`}
                    strokeWidth="10"
                    fill="transparent"
                    strokeDasharray={2 * Math.PI * 68}
                    strokeDashoffset={2 * Math.PI * 68 * (1 - analysisResult.riskScore / 100)}
                    strokeLinecap="round"
                    style={{ filter: "drop-shadow(0px 0px 8px currentColor)" }}
                  />
                </svg>
                
                {/* Center score labels */}
                <div className="absolute flex flex-col items-center">
                  <span className="text-4xl font-extrabold font-mono text-slate-150 tracking-tighter">
                    {analysisResult.riskScore}
                  </span>
                  <span className="text-[10px] text-slate-500 font-semibold font-mono tracking-wider">
                    RISK VALUE
                  </span>
                </div>
              </div>

              {/* Classification state */}
              <div className="mb-4">{getVerdictBadge(analysisResult.verdict)}</div>
              
              <div className="border-t border-slate-800 w-full pt-4 mt-2">
                <span className="text-[10px] text-slate-500 uppercase tracking-widest block font-sans mb-1.5 font-semibold text-left">
                  Extracted Path Context:
                </span>
                <p className="text-slate-300 font-mono text-[11px] bg-slate-950 p-2.5 rounded-lg text-left break-all border border-slate-850 select-text relative group">
                  {analysisResult.originalUrl}
                  <button 
                    onClick={() => copyToClipboard(analysisResult.originalUrl)}
                    className="absolute right-2 top-2 opacity-0 group-hover:opacity-100 transition bg-slate-900 border border-slate-800 p-1 rounded-md text-slate-400 hover:text-emerald-400"
                    title="Copy URL"
                  >
                    {isCopiedMain ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />}
                  </button>
                </p>
              </div>

              {/* Core URL Metadata Stats */}
              <div className="grid grid-cols-2 gap-3 w-full mt-4 border-t border-slate-800 pt-4">
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-850/60 text-left font-mono">
                  <span className="text-[9px] text-slate-500 block uppercase font-sans">Entropy</span>
                  <span className="text-xs font-bold text-slate-200">{analysisResult.entropy} bits</span>
                </div>
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-850/60 text-left font-mono">
                  <span className="text-[9px] text-slate-500 block uppercase font-sans">URL Length</span>
                  <span className="text-xs font-bold text-slate-200">{analysisResult.length} chars</span>
                </div>
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-850/60 text-left font-mono">
                  <span className="text-[9px] text-slate-500 block uppercase font-sans">Subdomains</span>
                  <span className="text-xs font-bold text-slate-200">{analysisResult.subdomainCount} layers</span>
                </div>
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-850/60 text-left font-mono">
                  <span className="text-[9px] text-slate-500 block uppercase font-sans">By-pass IP</span>
                  <span className={`text-xs font-bold ${analysisResult.hasIpAddress ? "text-red-400" : "text-emerald-400"}`}>
                    {analysisResult.hasIpAddress ? "DETECTED" : "NONE"}
                  </span>
                </div>
              </div>
            </div>

            {/* Base24 Payload Deobfuscation segment */}
            {analysisResult.hasBase24 && analysisResult.decodedPayloads.length > 0 && (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md border-l-4 border-l-amber-500 animate-fade-in">
                <h3 className="text-xs font-bold font-display uppercase tracking-widest text-amber-400 mb-4 flex items-center gap-1.5">
                   Deobfuscated Base24 Payload Trace
                </h3>
                
                <div className="space-y-4">
                  {analysisResult.decodedPayloads.map((payload, i) => (
                    <div key={i} className="border-b border-slate-800 pb-4 last:border-b-0 last:pb-0">
                      <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-850 font-mono text-[11px] relative">
                        <div className="flex justify-between text-[10px] text-slate-400 mb-2 border-b border-slate-900 pb-1.5 italic">
                          <span>Payload Source: {payload.source} {payload.paramName ? `('${payload.paramName}')` : ''}</span>
                        </div>
                        
                        <div className="space-y-2.5">
                          <div>
                            <span className="text-[9px] font-sans font-semibold text-slate-500 block uppercase">Base24 Raw String</span>
                            <span className="text-amber-500 break-all select-all font-semibold">{payload.encoded}</span>
                          </div>
                          <div>
                            <span className="text-[9px] font-sans font-semibold text-slate-500 block uppercase">Decrypted Text</span>
                            <span className="text-emerald-400 break-all select-all font-semibold block bg-emerald-950/20 px-2 py-1 rounded border border-emerald-900/30">
                              {payload.decoded}
                            </span>
                          </div>
                        </div>

                        {/* Copy Decoded Button */}
                        <button 
                          onClick={() => copyToClipboard(payload.decoded, i)}
                          className="absolute right-3 bottom-3 bg-slate-900 border border-slate-800 hover:text-emerald-400 text-slate-400 p-1.5 rounded-md transition transition-all"
                          title="Copy cleartext"
                        >
                          {copiedIndex === i ? <Check size={11} className="text-emerald-400" /> : <Copy size={11} />}
                        </button>
                      </div>

                      {/* Nest recursive analysis inside */}
                      {renderRecursiveResult(payload, i)}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Heuristic indicators & Flags listings */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md">
              <h3 className="text-xs font-bold uppercase tracking-widest text-slate-300 border-b border-slate-810 pb-2 mb-4">
                Heuristic Analysis Report
              </h3>
              
              {analysisResult.indicators.length === 0 ? (
                <div className="text-center py-6 text-xs text-slate-500 italic">
                  No suspicious characteristics identified. Safe baseline metric is validated.
                </div>
              ) : (
                <div className="space-y-3.5">
                  {analysisResult.indicators.map((ind, i) => (
                    <div 
                      key={i} 
                      className={`p-3.5 rounded-lg border text-xs relative ${
                        ind.severity === "high" ? "bg-red-505/10 border-red-500/10 text-red-100" :
                        ind.severity === "medium" ? "bg-amber-505/10 border-amber-500/10 text-amber-100" :
                        "bg-slate-905/20 border-slate-800 text-slate-200"
                      }`}
                    >
                      <div className="flex justify-between items-center mb-1 border-b border-slate-800/40 pb-1.5">
                        <span className="font-semibold text-slate-200 font-sans tracking-tight">
                          {ind.title}
                        </span>
                        <span className={`text-[9px] font-mono font-semibold px-2 py-0.5 rounded-full border ${
                          ind.severity === "high" ? "border-red-900 bg-red-950/40 text-red-400" :
                          ind.severity === "medium" ? "border-amber-900 bg-amber-950/40 text-amber-400" :
                          "border-slate-800 bg-slate-900 text-slate-400"
                        }`}>
                          +{ind.scoreImpact} Risk Impact
                        </span>
                      </div>
                      
                      <p className="text-[11px] text-slate-400 leading-relaxed font-sans mb-2">
                        {ind.description}
                      </p>
                      
                      <div className="bg-slate-950/75 p-2 rounded border border-slate-850/50 font-mono text-[9px] text-slate-400 break-all">
                        <span className="text-[8px] uppercase tracking-wider text-slate-500 font-semibold block font-sans mb-0.5">
                          Fitted Evidence:
                        </span>
                        {ind.evidence}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        ) : (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-400 flex flex-col items-center justify-center min-h-[300px]">
            <div className="w-12 h-12 rounded-full bg-slate-950 flex items-center justify-center text-slate-600 border border-slate-800/80 mb-4 animate-pulse">
              <Cpu size={20} />
            </div>
            <h3 className="text-sm font-semibold text-slate-200 mb-1">Awaiting URL Submission</h3>
            <p className="text-xs text-slate-500 max-w-xs leading-normal">
              Pre-load one of the attack templates or enter an arbitrary custom URL on the left to initialize the scanning telemetry pipeline.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
