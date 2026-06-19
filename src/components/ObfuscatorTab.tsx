import React, { useState } from "react";
import { 
  KeyRound, Cpu, ArrowRight, Copy, Check, ShieldAlert, Sparkles, AlertCircle
} from "lucide-react";
import { encodeBase24, decodeBase24 } from "../utils/base24";

interface ObfuscatorTabProps {
  onSendToScanner: (url: string) => void;
}

const DECOY_TEMPLATES = [
  {
    name: "DHL Carrier Notification Redirect",
    host: "https://dhl-express-track.net/dispatch/receipt.php",
    paramName: "token",
    example: "https://paypaI-security-accounts.ru/confirm/webscr"
  },
  {
    name: "Google Doc Shared Invitation Link",
    host: "https://docs.google.com.safelist-routing.net/shared/auth.jsp",
    paramName: "payload",
    example: "https://microsoft-login-update.com/invoice/secure"
  },
  {
    name: "Generic Corporate Login Gateway",
    host: "http://legit-gateway-portal.com/index.aspx",
    paramName: "verify",
    example: "https://chase-bill-verification.com/login"
  }
];

export default function ObfuscatorTab({ onSendToScanner }: ObfuscatorTabProps) {
  const [targetUrl, setTargetUrl] = useState("http://paypal-verification-scam.ru/account-login/");
  const [selectedTemplate, setSelectedTemplate] = useState(DECOY_TEMPLATES[0]);
  const [customParam, setCustomParam] = useState("");
  
  const [b24Output, setB24Output] = useState("");
  const [syntheticUrl, setSyntheticUrl] = useState("");
  const [copiedB24, setCopiedB24] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  const handleGenerate = () => {
    if (!targetUrl.trim()) return;
    
    // Encode to Base24 mathematically
    const encoded = encodeBase24(targetUrl);
    setB24Output(encoded);

    // Build the fully constructed url string
    const param = customParam.trim() || selectedTemplate.paramName;
    const finalUrl = `${selectedTemplate.host}?${param}=${encoded}`;
    setSyntheticUrl(finalUrl);
  };

  const handleDirectDemo = (desc: string, targetValue: string, templateIdx: number) => {
    setTargetUrl(targetValue);
    setSelectedTemplate(DECOY_TEMPLATES[templateIdx]);
    setCustomParam("");
    
    const encoded = encodeBase24(targetValue);
    setB24Output(encoded);
    const param = DECOY_TEMPLATES[templateIdx].paramName;
    const finalUrl = `${DECOY_TEMPLATES[templateIdx].host}?${param}=${encoded}`;
    setSyntheticUrl(finalUrl);
  };

  const copyText = (text: string, type: 'b24' | 'link') => {
    navigator.clipboard.writeText(text);
    if (type === 'b24') {
      setCopiedB24(true);
      setTimeout(() => setCopiedB24(false), 1500);
    } else {
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 1500);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-8">
      {/* Configuration & Inputs panel */}
      <div className="lg:col-span-6 space-y-6">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md relative overflow-hidden">
          <div className="absolute top-0 left-0 w-2 h-full bg-amber-500" />
          
          <h2 className="text-base font-semibold font-display text-slate-100 mb-1.5 flex items-center gap-2">
            <KeyRound size={16} className="text-amber-500" />
            Base24 Encoding Sandbox
          </h2>
          <p className="text-xs text-slate-400 mb-6">
            Input a raw suspicious URL, select a decoy host template, and generate mathematical Base24 obfuscated string sequences to bypass simplistic firewall monitors.
          </p>

          <div className="space-y-4">
            {/* Input target url */}
            <div>
              <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono block mb-1.5">
                Target Payload URL (The disguised phishing link)
              </label>
              <input
                type="text"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="http://malicious-scam-site.ru/"
                className="w-full text-xs font-mono bg-slate-950 border border-slate-850 rounded-lg p-3 text-slate-100 focus:outline-none focus:ring-1 focus:ring-amber-500 placeholder:text-slate-700"
              />
            </div>

            {/* Template selector */}
            <div>
              <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono block mb-2">
                Decoy Gateway Template (Primary Legitimate-facing layer)
              </label>
              <div className="space-y-2">
                {DECOY_TEMPLATES.map((t, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => {
                      setSelectedTemplate(t);
                      if (b24Output) {
                        const param = customParam.trim() || t.paramName;
                        setSyntheticUrl(`${t.host}?${param}=${b24Output}`);
                      }
                    }}
                    className={`w-full text-left p-2.5 rounded-lg border text-xs transition relative flex justify-between items-center cursor-pointer ${
                      selectedTemplate.name === t.name 
                        ? "border-amber-500 bg-amber-950/20 text-slate-100" 
                        : "border-slate-850 bg-slate-950/40 text-slate-400 hover:text-slate-300"
                    }`}
                  >
                    <div>
                      <span className="font-semibold block">{t.name}</span>
                      <span className="font-mono text-[9px] text-slate-500">{t.host}</span>
                    </div>
                    {selectedTemplate.name === t.name && (
                      <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
                    )}
                  </button>
                ))}
              </div>
            </div>

            {/* Custom parameters option */}
            <div>
              <label className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono block mb-1.5">
                Query Parameter Key name <span className="text-slate-550 lowercase italic">(optional)</span>
              </label>
              <input
                type="text"
                value={customParam}
                onChange={(e) => setCustomParam(e.target.value)}
                placeholder={`Default is: "${selectedTemplate.paramName}"`}
                className="w-full text-xs font-mono bg-slate-950 border border-slate-850 rounded-lg p-3 text-slate-100 focus:outline-none focus:ring-1 focus:ring-amber-500 placeholder:text-slate-700"
              />
            </div>

            <button
              type="button"
              onClick={handleGenerate}
              className="w-full bg-amber-600 hover:bg-amber-500 transition font-sans font-semibold text-xs text-slate-950 py-3.5 rounded-lg mt-2 cursor-pointer flex items-center justify-center gap-1.5"
            >
              <Sparkles size={13} /> Encode payload & Compile Decoy
            </button>
          </div>
        </div>

        {/* Informative advice */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 text-xs text-slate-400 leading-relaxed flex gap-3.5">
          <AlertCircle className="text-amber-500 flex-shrink-0" size={16} />
          <div>
            <span className="font-bold text-slate-300 block mb-1">How base conversion obscures data</span>
            Base24 strips away characters that firewalls typically watch (like alphabetical vowels, slashes, or special symbols). The encoded payload resembles a normal serial number or transactional tracking key, deceiving traditional string-matching network filters completely.
          </div>
        </div>
      </div>

      {/* Synthetic Output Results pane */}
      <div className="lg:col-span-6 space-y-6">
        {syntheticUrl ? (
          <>
            {/* Realtime Outputs */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md space-y-5 animate-fade-in">
              <h3 className="text-xs uppercase text-slate-300 tracking-wider font-mono font-bold border-b border-slate-800 pb-2 flex items-center gap-2">
                <Cpu size={14} className="text-amber-500" />
                Obfuscator Compilation
              </h3>

              {/* Mathematical Base24 string */}
              <div className="space-y-1.5">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono block">
                  Isolated Base24 Representation:
                </span>
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-850 flex items-center justify-between font-mono text-xs relative group">
                  <span className="text-amber-500 font-bold break-all select-all pr-8">
                    {b24Output}
                  </span>
                  <button 
                    onClick={() => copyText(b24Output, 'b24')}
                    className="absolute right-2 top-2 bg-slate-900 border border-slate-800 hover:text-amber-400 text-slate-400 p-1.5 rounded-md transition"
                    title="Copy string"
                  >
                    {copiedB24 ? <Check size={12} className="text-green-400" /> : <Copy size={12} />}
                  </button>
                </div>
              </div>

              {/* Custom Synthesized Decoy URL */}
              <div className="space-y-1.5">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono block">
                  Fully Synthesized Decoy Link:
                </span>
                <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-850 flex flex-col justify-between font-mono text-xs relative group">
                  <span className="text-slate-300 break-all select-all pb-1 mb-2 border-b border-slate-900">
                    {syntheticUrl}
                  </span>
                  <div className="flex gap-2.5 justify-end">
                    <button 
                      onClick={() => copyText(syntheticUrl, 'link')}
                      className="bg-slate-900 border border-slate-800 hover:text-amber-400 text-slate-400 px-2.5 py-1.5 rounded-md transition flex items-center gap-1.5 cursor-pointer text-[10px] font-sans font-medium"
                    >
                      {copiedLink ? <Check size={11} className="text-green-400" /> : <Copy size={11} />}
                      Copy URL Link
                    </button>
                  </div>
                </div>
              </div>

              {/* Directly Send to Scanner button */}
              <div className="bg-amber-950/10 border border-amber-900/30 p-4 rounded-lg space-y-3.5">
                <div className="flex gap-2">
                  <ShieldAlert className="text-amber-500 flex-shrink-0 mt-0.5" size={14} />
                  <p className="text-[11px] text-slate-400 leading-normal">
                    This generated URL acts as a real evasion vector. Click the direct routing button below to feed this compiled decoy into our <strong>Deep URL Analyzer</strong> and watch the pipeline unmask the hidden threat in real time.
                  </p>
                </div>
                
                <button
                  onClick={() => onSendToScanner(syntheticUrl)}
                  className="w-full bg-emerald-600 hover:bg-emerald-500 font-sans text-xs text-slate-950 font-bold py-3.5 rounded-lg flex items-center justify-center gap-2 transition hover:-translate-y-0.5 cursor-pointer"
                >
                  Forward to Deep Security Scanner <ArrowRight size={13} />
                </button>
              </div>

            </div>

            {/* Quick Presets for Demo */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md">
              <h3 className="text-xs uppercase text-slate-400 tracking-widest font-mono font-bold mb-4">
                Alternate Attack Sandbox Targets
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <button
                  onClick={() => handleDirectDemo("Paypal Spoof", "https://paypal-security-update-center-billing.net/sign-in", 1)}
                  className="p-3 text-left bg-slate-950 rounded-lg border border-slate-850 hover:border-slate-700 transition cursor-pointer text-xs"
                >
                  <span className="font-semibold block text-slate-300">PayPal Spoofing Payload</span>
                  <span className="text-[10px] text-slate-500 font-mono truncate block mt-0.5">https://paypal-security-update...</span>
                </button>
                <button
                  onClick={() => handleDirectDemo("Office365 Spoof", "https://microsoft-office365-login.com/auth/identity", 0)}
                  className="p-3 text-left bg-slate-950 rounded-lg border border-slate-850 hover:border-slate-700 transition cursor-pointer text-xs"
                >
                  <span className="font-semibold block text-slate-300">Office365 Spoofing Payload</span>
                  <span className="text-[10px] text-slate-500 font-mono truncate block mt-0.5">https://microsoft-office365-login...</span>
                </button>
              </div>
            </div>
          </>
        ) : (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-slate-500 flex flex-col items-center justify-center min-h-[300px]">
            <div className="w-12 h-12 rounded-full bg-slate-950 flex items-center justify-center text-slate-600 border border-slate-800/80 mb-4 animate-pulse">
              <KeyRound size={20} />
            </div>
            <h3 className="text-sm font-semibold text-slate-200 mb-1">Encrypter Idle</h3>
            <p className="text-xs text-slate-500 max-w-xs leading-normal">
              Enter a hidden phishing target URL and select a template. Once compiled, your Base24 representation and synthesized decoy URL will materialize here.
            </p>
          </div>
        )}
      </div>

    </div>
  );
}
