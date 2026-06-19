import React, { useState } from "react";
import { 
  Activity, KeyRound, FileText, ShieldAlert, Cpu, Sparkles, Terminal, BookOpen, Layers
} from "lucide-react";
import ScannerTab from "./components/ScannerTab";
import ObfuscatorTab from "./components/ObfuscatorTab";
import DocsTab from "./components/DocsTab";

type TabID = "scanner" | "obfuscator" | "docs";

export default function App() {
  const [activeTab, setActiveTab] = useState<TabID>("scanner");
  const [preloadedUrl, setPreloadedUrl] = useState<string>("");

  const handleForwardToScanner = (url: string) => {
    setPreloadedUrl(url);
    setActiveTab("scanner");
  };

  const clearPreloadedUrl = () => {
    setPreloadedUrl("");
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-emerald-500/20 selection:text-emerald-300">
      
      {/* Visual Workspace Nav Bar Header */}
      <header className="border-b border-slate-900 bg-slate-950/80 backdrop-blur-md sticky top-0 z-50 py-4 px-6">
        <div className="max-w-7xl mx-auto flex flex-col md:flex-row justify-between items-center gap-4">
          
          {/* Brand/Product identification elements */}
          <div className="flex items-center gap-3">
            <div className="bg-emerald-500 text-slate-950 p-2.5 rounded-xl font-mono shadow-[0_0_15px_rgba(16,185,129,0.25)] flex items-center justify-center">
              <ShieldAlert size={20} />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold font-display tracking-tight text-slate-100 uppercase">
                  Nexra Deep URL Analyzer
                </h1>
                <span className="text-[10px] bg-slate-900 text-emerald-400 border border-slate-800 px-2.5 py-0.5 rounded-full font-mono uppercase font-semibold">
                  PROTOTYPE V1.0
                </span>
              </div>
              <p className="text-[11px] text-zinc-500 tracking-wide font-mono">
                Advanced Phishing Obfuscation Evasion Screening Framework
              </p>
            </div>
          </div>

          {/* Academic CSE Student Tag */}
          <div className="flex items-center gap-3 bg-slate-900/50 border border-slate-850 px-4 py-2 rounded-xl">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
            <div className="text-left">
              <span className="text-[9px] text-slate-500 uppercase font-mono tracking-widest font-semibold block">
                DELIVERABLE VERIFICATION
              </span>
              <span className="text-xs font-semibold text-slate-200">
                B.Tech CSE Internship Thesis
              </span>
            </div>
          </div>

        </div>
      </header>

      {/* Main Container Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 md:px-8 py-8 space-y-8">
        
        {/* Applet Navigatonal Tab Row */}
        <div className="flex border-b border-slate-900 gap-1 overflow-x-auto pb-px">
          <button
            onClick={() => setActiveTab("scanner")}
            className={`px-5 py-3.5 text-xs font-semibold transition border-b-2 flex items-center gap-2.5 whitespace-nowrap cursor-pointer -mb-px ${
              activeTab === "scanner"
                ? "border-emerald-500 bg-slate-900/20 text-emerald-400 font-bold"
                : "border-transparent text-slate-400 hover:text-slate-200 hover:border-slate-800"
            }`}
          >
            <Activity size={14} />
            Deep URL Scanner Pipeline
          </button>
          
          <button
            onClick={() => setActiveTab("obfuscator")}
            className={`px-5 py-3.5 text-xs font-semibold transition border-b-2 flex items-center gap-2.5 whitespace-nowrap cursor-pointer -mb-px ${
              activeTab === "obfuscator"
                ? "border-amber-500 bg-slate-900/20 text-amber-400 font-bold"
                : "border-transparent text-slate-400 hover:text-slate-200 hover:border-slate-800"
            }`}
          >
            <KeyRound size={14} />
            Evasion Payload Generator (Base24)
          </button>

          <button
            onClick={() => setActiveTab("docs")}
            className={`px-5 py-3.5 text-xs font-semibold transition border-b-2 flex items-center gap-2.5 whitespace-nowrap cursor-pointer -mb-px ${
              activeTab === "docs"
                ? "border-emerald-500 bg-slate-900/20 text-emerald-105 text-emerald-400 font-bold"
                : "border-transparent text-slate-400 hover:text-slate-200 hover:border-slate-800"
            }`}
          >
            <BookOpen size={14} />
            Academic Thesis & Flask Code Skeletons
          </button>
        </div>

        {/* Selected Tab Frame Content rendering */}
        <div className="min-h-[500px]">
          {activeTab === "scanner" && (
            <ScannerTab 
              preloadedUrl={preloadedUrl} 
              clearPreloadedUrl={clearPreloadedUrl} 
            />
          )}
          {activeTab === "obfuscator" && (
            <ObfuscatorTab 
              onSendToScanner={handleForwardToScanner} 
            />
          )}
          {activeTab === "docs" && (
            <DocsTab />
          )}
        </div>

      </main>

      {/* Corporate/University Styled Footer */}
      <footer className="border-t border-slate-900 bg-slate-950 py-6 px-6 text-center text-slate-600 text-xs mt-12">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row justify-between items-center gap-4">
          <p className="text-[11px] font-mono leading-relaxed text-left max-w-lg">
            Nexra Cybershield Platform &bull; Academic internship project demonstrating recursive deobfuscation, custom Base24 encoding parsing, and multi-vector cybersecurity analysis.
          </p>
          <div className="flex gap-4 font-mono text-[10px] text-slate-500">
            <span>STRICTLY OFFLINE DETECTIONS</span>
            <span>&bull;</span>
            <span>ZERO OUTSIDE CALLS</span>
          </div>
        </div>
      </footer>

    </div>
  );
}
