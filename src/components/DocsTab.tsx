import React, { useState } from "react";
import { 
  Network, Cpu, KeyRound, ShieldAlert, Layers, Binary, Copy, Check, Terminal, FileCode, CheckCircle
} from "lucide-react";
import { DOCUMENTATION_CATEGORIES, DocCategory } from "../data/documentation";

const iconMap: Record<string, React.ReactNode> = {
  Network: <Network size={16} className="text-emerald-400" />,
  Cpu: <Cpu size={16} className="text-blue-400" />,
  KeyRound: <KeyRound size={16} className="text-amber-400" />,
  ShieldAlert: <ShieldAlert size={16} className="text-red-400" />,
  Layers: <Layers size={16} className="text-violet-400" />,
  Binary: <Binary size={16} className="text-cyan-400" />
};

export default function DocsTab() {
  const [activeCategory, setActiveCategory] = useState<DocCategory>(DOCUMENTATION_CATEGORIES[0]);
  const [copiedStates, setCopiedStates] = useState<Record<string, boolean>>({});

  const handleCopyCode = (text: string, blockId: string) => {
    // Strip markdown formatting if copying a code string
    const cleanText = text.replace(/```python\n|```python|```html\n|```html|```text\n|```text|```/g, "").trim();
    navigator.clipboard.writeText(cleanText);
    
    setCopiedStates(prev => ({ ...prev, [blockId]: true }));
    setTimeout(() => {
      setCopiedStates(prev => ({ ...prev, [blockId]: false }));
    }, 1500);
  };

  // Safe manual markdown code-block parser for beautiful syntax display
  const renderFormattedContent = (content: string) => {
    // Split on markdown headers or code-blocks to format nicely
    const parts = content.split(/(```[\s\S]*?```)/g);

    return parts.map((part, index) => {
      if (part.startsWith("```")) {
        // This is a code blocks
        const matches = part.match(/```(\w+)?\n([\s\S]*?)```/);
        const language = matches ? matches[1] || 'text' : 'text';
        const code = matches ? matches[2] : part.replace(/```/g, "");
        const uuid = `code-block-${index}`;

        return (
          <div key={index} className="my-4 rounded-lg bg-slate-950 border border-slate-850 overflow-hidden font-mono shadow-inner">
            <div className="flex justify-between items-center bg-slate-900 px-4 py-2 border-b border-slate-850">
              <span className="text-[10px] text-slate-400 tracking-wider font-semibold uppercase flex items-center gap-1.5">
                <Terminal size={12} className="text-slate-500" />
                {language === "py" || language === "python" ? "Python Script (Flask)" : 
                 language === "html" ? "HTML Dashboard Template" : "Directory Map / Diagram"}
              </span>
              <button
                onClick={() => handleCopyCode(part, uuid)}
                className="text-[10px] bg-slate-950 hover:bg-slate-850 hover:text-emerald-400 transition text-slate-400 px-2 py-1 rounded border border-slate-800 flex items-center gap-1 cursor-pointer"
              >
                {copiedStates[uuid] ? (
                  <>
                    <Check size={11} className="text-emerald-400" />
                    Copied Code
                  </>
                ) : (
                  <>
                    <Copy size={11} />
                    Copy Code
                  </>
                )}
              </button>
            </div>
            <pre className="p-4 text-[11px] leading-relaxed text-slate-300 overflow-x-auto select-all max-h-[450px]">
              <code>{code.trim()}</code>
            </pre>
          </div>
        );
      }

      // This is general markdown text. Split on headers to add typography styles
      const textLines = part.split("\n");
      return (
        <div key={index} className="space-y-3 font-sans text-xs text-slate-300 leading-relaxed md:text-sm">
          {textLines.map((line, lineIdx) => {
            if (line.startsWith("## ")) {
              return (
                <h3 key={lineIdx} className="text-sm font-semibold font-display text-slate-100 border-b border-slate-800 pb-1 mt-6 first:mt-2">
                  {line.replace("## ", "")}
                </h3>
              );
            }
            if (line.startsWith("### ")) {
              return (
                <h4 key={lineIdx} className="text-xs font-bold text-slate-200 mt-4">
                  {line.replace("### ", "")}
                </h4>
              );
            }
            if (line.startsWith("- ")) {
              return (
                <ul key={lineIdx} className="list-disc list-inside pl-2 space-y-1 my-1">
                  <li>
                    <strong className="text-slate-200">{line.replace("- ", "").split(":")[0]}:</strong>
                    {line.replace("- ", "").split(":").slice(1).join(":")}
                  </li>
                </ul>
              );
            }
            if (line.startsWith("1. ") || line.startsWith("2. ") || line.startsWith("3. ")) {
              return (
                <ol key={lineIdx} className="list-decimal list-inside pl-2 space-y-1 my-1">
                  <li>{line.substring(3)}</li>
                </ol>
              );
            }
            if (line.trim() === "") return null;
            return <p key={lineIdx} className="opacity-90 leading-normal mb-2">{line}</p>;
          })}
        </div>
      );
    });
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-12 gap-8 items-start">
      
      {/* Left Navigation Tree */}
      <div className="md:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-md space-y-2">
        <span className="text-[10px] font-bold text-slate-500 uppercase tracking-widest font-mono block px-2 mb-3">
          Syllabus Deliverables
        </span>
        <div className="space-y-1.5">
          {DOCUMENTATION_CATEGORIES.map((cat) => (
            <button
              key={cat.id}
              onClick={() => setActiveCategory(cat)}
              className={`w-full text-left p-3 rounded-lg border text-xs transition flex gap-3 cursor-pointer ${
                activeCategory.id === cat.id 
                  ? "border-emerald-500 bg-emerald-950/10 text-slate-100" 
                  : "border-transparent bg-transparent text-slate-400 hover:text-slate-250 hover:bg-slate-950/40"
              }`}
            >
              <div className="mt-0.5">{iconMap[cat.icon]}</div>
              <div className="flex-1">
                <span className="font-semibold block">{cat.title}</span>
                <span className="text-[10px] text-slate-500 block leading-snug mt-0.5">{cat.description}</span>
              </div>
            </button>
          ))}
        </div>

        {/* Academic Internship Quick Check */}
        <div className="mt-4 pt-4 border-t border-slate-850 p-2.5 bg-slate-950 rounded-lg border border-slate-850">
          <span className="text-[10px] font-mono text-emerald-400 uppercase font-semibold flex items-center gap-1.5">
            <CheckCircle size={11} /> Project Milestone
          </span>
          <p className="text-[10px] text-slate-400 mt-1 leading-normal font-sans">
            This module provides the complete copyable Flask architecture required for your CSE course review.
          </p>
        </div>
      </div>

      {/* Main Document Content Panel */}
      <div className="md:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-md min-h-[500px]">
        {/* Header summary of selected document */}
        <div className="flex items-center gap-3 border-b border-slate-800 pb-4 mb-6">
          <div className="bg-slate-950 p-2 rounded-lg border border-slate-850 shadow-inner">
            {iconMap[activeCategory.icon]}
          </div>
          <div>
            <h2 className="text-base font-bold font-display text-slate-100">
              {activeCategory.title}
            </h2>
            <p className="text-xs text-slate-400 tracking-wide font-sans">
              Internship Thesis Resource File &bull; Course Module
            </p>
          </div>
        </div>

        {/* Formatted body contents */}
        <div className="space-y-2 select-text">
          {renderFormattedContent(activeCategory.markdownContent)}
        </div>
      </div>

    </div>
  );
}
