/**
 * Client-Side Application Driver for Nexra Deep URL Analyzer
 * Manages responsive tab swaps, interactive Base24 math-encoders, and pipeline REST queries.
 */

// Global constant matching Python math engine
const BASE24_ALPHABET = "BCDFGHJKMPQRTVWXY2346789";

// Presets mapping exact attack evasion concepts
const SCAN_PRESETS = [
    {
        name: "Base24 Decoy Redirect (Recursive Phish)",
        url: "https://dhl-express-portal.info/verify?token=G6MT3Y4R7W9Q2KVHXT9T7WY82W1B"
    },
    {
        name: "Double Encoded Route Redirect",
        url: "http://chasebank-sec-routes.org/dispatch.jsp?to=%25%36%38%25%37%34%25%37%34%25%37%30%25%37%33%25%33%61%25%32%66%25%32%66%25%37%30%25%36%31%25%37%39%25%37%30%25%36%31%25%36%63%25%32%64%25%37%33%25%36%35%25%36%33%25%37%35%25%37%32%25%36%35%25%32%65%25%36%35%25%37%35%25%32%66"
    },
    {
        name: "IDN Homograph Domain Spoof",
        url: "https://xn--mcrosoft-yxb.com-security.update-billing.net/office365/"
    },
    {
        name: "Decimal IP Host Bypass",
        url: "http://2130706433/login/paypal/verify.html"
    },
    {
        name: "Safe High-Authority Portal",
        url: "https://www.google.com/search?q=cybersecurity+defense+algorithms"
    }
];

// Mathematical Base24 conversion helper (encodes raw text strings to Base24 format)
function encodeBase24(input) {
    if (!input) return "";
    
    // Convert string to byte arrays
    const bytes = new TextEncoder().encode(input);
    if (bytes.length === 0) return "";
    
    // Base convert utilizing BigInt equations
    let num = 0n;
    for (let i = 0; i < bytes.length; i++) {
        num = (num << 8n) + BigInt(bytes[i]);
    }
    
    if (num === 0n) return BASE24_ALPHABET[0];
    
    let result = "";
    while (num > 0n) {
        let remainder = Number(num % 24n);
        result = BASE24_ALPHABET[remainder] + result;
        num = num / 24n;
    }
    return result;
}

// Global active scan logs state
let scanHistory = [];

document.addEventListener("DOMContentLoaded", () => {
    initTabs();
    initPresets();
    registerFormHandlers();
    
    // Seed initial demo link output values
    document.getElementById("obfuscatorTarget").value = "http://paypal-verification-scam.ru/account-login/";
    generateObfuscatorLink();
});

/**
 * Initializes and switches between structural Workspace navigation tabs
 */
function initTabs() {
    const tabs = document.querySelectorAll("[data-tab-trigger]");
    tabs.forEach(tab => {
        tab.addEventListener("click", () => {
            const target = tab.getAttribute("data-tab-trigger");
            
            // Swap active button visual styling
            tabs.forEach(t => {
                t.classList.remove("border-emerald-500", "text-emerald-400", "font-bold", "border-amber-500", "text-amber-400");
                t.classList.add("border-transparent", "text-slate-400");
            });
            
            if (target === "obfuscator") {
                tab.classList.add("border-amber-500", "text-amber-400", "font-bold");
            } else {
                tab.classList.add("border-emerald-500", "text-emerald-400", "font-bold");
            }
            tab.classList.remove("border-transparent", "text-slate-400");
            
            // Swap display content panels
            document.querySelectorAll("[data-tab-panel]").forEach(panel => {
                panel.classList.add("hidden");
            });
            document.getElementById(`panel-${target}`).classList.remove("hidden");
        });
    });
}

/**
 * Maps presets dynamic buttons
 */
function initPresets() {
    const list = document.getElementById("presetList");
    if (!list) return;
    
    list.innerHTML = "";
    SCAN_PRESETS.forEach((preset, idx) => {
        const item = document.createElement("button");
        item.className = "w-full text-left bg-slate-950/60 hover:bg-slate-950 hover:border-slate-700 transition p-3.5 rounded-lg border border-slate-800/80 group flex flex-col justify-between cursor-pointer";
        item.innerHTML = `
            <div class="flex justify-between items-center w-full mb-1">
                <span class="text-xs font-semibold text-emerald-400 group-hover:text-emerald-300">
                    ${preset.name}
                </span>
                <span class="text-[9px] text-zinc-500 font-mono">Preset ${idx + 1}</span>
            </div>
            <p class="text-[10px] text-slate-300 font-mono truncate w-full mb-1 bg-slate-900/50 py-1 px-2 rounded border border-slate-800">
                ${preset.url}
            </p>
        `;
        item.addEventListener("click", () => {
            document.getElementById("urlInput").value = preset.url;
            runUrlAnalysis(preset.url);
        });
        list.appendChild(item);
    });
}

/**
 * Submits forms and registers live generator listeners
 */
function registerFormHandlers() {
    // Analyzer Form
    const scannerForm = document.getElementById("scannerForm");
    scannerForm.addEventListener("submit", (e) => {
        e.preventDefault();
        const url = document.getElementById("urlInput").value.trim();
        if (url) {
            runUrlAnalysis(url);
        }
    });
    
    // Obfuscator Targets generate real-time callbacks
    document.getElementById("obfuscatorTarget").addEventListener("input", generateObfuscatorLink);
    document.getElementById("customParam").addEventListener("input", generateObfuscatorLink);
    
    const gatewayRadioOptions = document.querySelectorAll('input[name="gatewayTemplate"]');
    gatewayRadioOptions.forEach(opt => {
        opt.addEventListener("change", generateObfuscatorLink);
    });
    
    // Submit Sandbox Compile trigger
    document.getElementById("btnSandboxCompile").addEventListener("click", (e) => {
        e.preventDefault();
        generateObfuscatorLink();
    });
    
    // Click Forwarding linkage to scanner
    document.getElementById("btnForwardToScanner").addEventListener("click", () => {
        const generatedLinkValue = document.getElementById("generatedSyntheticUri").innerText;
        if (generatedLinkValue) {
            // Fill scanner domain and swap tab
            document.getElementById("urlInput").value = generatedLinkValue;
            
            // Programmatically trigger scan click
            const scannerTrigger = document.querySelector('[data-tab-trigger="scanner"]');
            if (scannerTrigger) {
                scannerTrigger.click();
            }
            runUrlAnalysis(generatedLinkValue);
        }
    });

    // Copy handlers
    setupClipboardTrigger("btnCopyB24", "generatedB24Str");
    setupClipboardTrigger("btnCopySyntheticRaw", "generatedSyntheticUri");
}

function setupClipboardTrigger(btnId, targetId) {
    const btn = document.getElementById(btnId);
    if (!btn) return;
    btn.addEventListener("click", () => {
        const txt = document.getElementById(targetId).innerText;
        navigator.clipboard.writeText(txt).then(() => {
            const originalHTML = btn.innerHTML;
            btn.innerHTML = `<svg class="w-3.5 h-3.5 text-emerald-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg> Copied`;
            setTimeout(() => {
                btn.innerHTML = originalHTML;
            }, 1500);
        });
    });
}

/**
 * Handles REST pipelines
 */
async function runUrlAnalysis(url) {
    const btnSubmit = document.getElementById("btnSubmitScanner");
    const originalText = btnSubmit.innerHTML;
    
    btnSubmit.disabled = true;
    btnSubmit.innerHTML = `
        <svg class="animate-spin -ml-1 mr-2 h-4 w-4 text-emerald" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
            <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
            <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
        </svg> Scanning...
    `;
    
    try {
        const response = await fetch("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: url })
        });
        
        if (!response.ok) throw new Error("Threat Engine returned error");
        
        const data = await response.json();
        
        // Render panels and dials
        renderAnalysisTelemetry(data);
        updateHistoryLog(data);
        
    } catch (err) {
        console.error(err);
        alert("Failed to analyze target. Verify routing values.");
    } finally {
        btnSubmit.disabled = false;
        btnSubmit.innerHTML = originalText;
    }
}

/**
 * Graphing and indicator builders
 */
function renderAnalysisTelemetry(data) {
    document.getElementById("waitingStateMask").classList.add("hidden");
    const container = document.getElementById("telemetryResultsFrame");
    container.classList.remove("hidden");
    container.classList.add("animate-fade-in");
    
    // Set text details
    document.getElementById("scannedUrlDisplay").innerText = data.originalUrl;
    document.getElementById("scannedUrlDisplay").setAttribute("title", data.originalUrl);
    document.getElementById("telemetryEntropy").innerText = `${data.entropy} bits`;
    document.getElementById("telemetryLength").innerText = `${data.length} chars`;
    document.getElementById("telemetrySubdomains").innerText = `${data.subdomainCount} layers`;
    document.getElementById("telemetryIpHarness").innerText = data.hasIpAddress ? "DETECTED" : "NONE";
    
    const ipField = document.getElementById("telemetryIpHarness");
    if (data.hasIpAddress) {
        ipField.className = "text-xs font-bold text-red-500 font-mono";
    } else {
        ipField.className = "text-xs font-bold text-emerald-400 font-mono";
    }
    
    // 1. Math Dial Calculations (Radial ring offset calculation)
    const ringCircle = document.getElementById("progressRingCircle");
    const radius = ringCircle.r.baseVal.value;
    const circumference = 2 * Math.PI * radius;
    ringCircle.style.strokeDasharray = `${circumference} ${circumference}`;
    
    const offset = circumference - (data.riskScore / 100) * circumference;
    ringCircle.style.strokeDashoffset = offset;
    
    const scoreVal = document.getElementById("telemetryScoreVal");
    scoreVal.innerText = data.riskScore;
    
    // Custom Dial coloring based on risk level
    if (data.riskScore >= 60) {
        ringCircle.style.stroke = "var(--text-red-500)";
        scoreVal.style.color = "var(--text-red-500)";
        scoreVal.style.textShadow = "0 0 10px rgba(239, 68, 68, 0.4)";
    } else if (data.riskScore >= 25) {
        ringCircle.style.stroke = "var(--text-amber-500)";
        scoreVal.style.color = "var(--text-amber-500)";
        scoreVal.style.textShadow = "0 0 10px rgba(245, 158, 11, 0.4)";
    } else {
        ringCircle.style.stroke = "var(--text-emerald-400)";
        scoreVal.style.color = "var(--text-emerald-400)";
        scoreVal.style.textShadow = "0 0 10px rgba(52, 211, 153, 0.4)";
    }
    
    // Verdict badges
    const badge = document.getElementById("telemetryVerdictBadge");
    if (data.verdict === "HIGH_RISK") {
        badge.className = "inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-red-950 text-red-400 border border-red-800 animate-pulse";
        badge.innerHTML = `<svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/></svg> High Risk Phishing Vector`;
    } else if (data.verdict === "SUSPICIOUS") {
        badge.className = "inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-amber-950 text-amber-400 border border-amber-800";
        badge.innerHTML = `<svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/></svg> Suspicious Anomaly Flags`;
    } else {
        badge.className = "inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-900/40 text-emerald-400 border border-emerald-800/80";
        badge.innerHTML = `<svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/></svg> Safe / Non-Suspicious`;
    }
    
    // 2. Base24 Payload trace outputs
    const b24Frame = document.getElementById("traceBase24Panel");
    if (data.hasBase24 && data.decodedPayloads.length > 0) {
        b24Frame.classList.remove("hidden");
        const container = document.getElementById("traceBase24Container");
        container.innerHTML = "";
        
        data.decodedPayloads.forEach((payload, idx) => {
            const block = document.createElement("div");
            block.className = "border-b border-slate-800 pb-4 last:border-b-0 last:pb-0";
            
            // Build Recursive sub-analysis markup
            let recursiveHtml = "";
            if (payload.recursiveResult) {
                const sub = payload.recursiveResult;
                let indHtml = "";
                if (sub.indicators.length > 0) {
                    sub.indicators.forEach(ind => {
                        const sevColor = ind.severity === 'high' ? 'bg-red-500' : ind.severity === 'medium' ? 'bg-amber-500' : 'bg-blue-400';
                        indHtml += `
                            <div class="flex gap-2 items-start text-[10px] bg-slate-950/60 p-2 rounded border border-slate-900">
                                <span class="w-1.5 h-1.5 rounded-full mt-1.5 flex-shrink-0 ${sevColor}"></span>
                                <div class="flex-1">
                                    <span class="font-mono text-slate-200 font-semibold">${ind.title}</span>
                                    <span class="text-slate-400 block mt-0.5 leading-normal">${ind.description}</span>
                                </div>
                                <span class="text-slate-500 font-mono text-[9px]">+${ind.scoreImpact}</span>
                            </div>
                        `;
                    });
                } else {
                    indHtml = `<div class="text-[10px] text-slate-500 italic py-1">No anomalies detected inside recursive target.</div>`;
                }
                
                recursiveHtml = `
                    <div class="mt-4 border border-slate-800 bg-slate-950/40 rounded-lg p-4 ml-4">
                        <div class="flex items-center justify-between border-b border-slate-900 pb-2 mb-3">
                            <span class="text-[10px] font-mono font-semibold text-emerald-400 uppercase tracking-widest">
                                Recursive Engine Traced Scope
                            </span>
                            <span class="text-[9px] font-mono px-2 py-0.5 rounded border border-slate-800 text-slate-400">
                                Internal Score: ${sub.riskScore}/100
                            </span>
                        </div>
                        <p class="text-[11px] text-slate-400 font-mono break-all mb-3"><span class="text-slate-500 font-sans">Inside URL:</span> ${sub.originalUrl}</p>
                        <div class="space-y-1.5">${indHtml}</div>
                    </div>
                `;
            }
            
            block.innerHTML = `
                <div class="bg-slate-950 p-4 rounded-lg border border-slate-800 font-mono text-xs relative">
                    <p class="text-[10px] text-slate-500 mb-2 italic border-b border-slate-900 pb-1.5">
                        Payload Source: ${payload.source} ${payload.type ? `(${payload.type})` : ''}
                    </p>
                    <div class="space-y-2.5">
                        <div>
                            <span class="text-[9px] text-slate-500 font-sans block uppercase">Base24 Raw String</span>
                            <span class="text-amber-500 break-all select-all font-semibold">${payload.encoded}</span>
                        </div>
                        <div>
                            <span class="text-[9px] text-slate-500 font-sans block uppercase">Decrypted Text</span>
                            <span class="text-emerald-400 break-all select-all font-semibold block bg-emerald-950/20 px-2.5 py-1.5 rounded border border-emerald-900/30">
                                ${payload.decoded}
                            </span>
                        </div>
                    </div>
                </div>
                ${recursiveHtml}
            `;
            container.appendChild(block);
        });
    } else {
        b24Frame.classList.add("hidden");
    }
    
    // 3. Risk flags compiler listings
    const repList = document.getElementById("reportIndicatorList");
    repList.innerHTML = "";
    
    if (data.indicators.length === 0) {
        repList.innerHTML = `
            <div class="text-center py-6 text-xs text-slate-500 italic">
                No threat markers detected. All signature structures clean.
            </div>
        `;
    } else {
        data.indicators.forEach(ind => {
            const element = document.createElement("div");
            
            // Adjust card base classes
            let borderClass = "border-slate-850 bg-slate-950/40 text-slate-200";
            let tagClass = "border-slate-800 text-slate-400";
            if (ind.severity === "high") {
                borderClass = "border-red-950 bg-red-955/10 text-red-105";
                tagClass = "border-red-900 text-red-400 bg-red-950/40";
            } else if (ind.severity === "medium") {
                borderClass = "border-amber-955 bg-amber-955/10 text-amber-105";
                tagClass = "border-amber-900 text-amber-400 bg-amber-950/40";
            }
            
            element.className = `p-4 rounded-lg border text-xs relative ${borderClass}`;
            element.innerHTML = `
                <div class="flex justify-between items-center mb-2 border-b border-slate-900/40 pb-2">
                    <span class="font-semibold text-slate-100">${ind.title}</span>
                    <span class="text-[9px] font-mono font-semibold px-2 py-0.5 rounded-full border ${tagClass}">
                        +${ind.scoreImpact} Impact
                    </span>
                </div>
                <p class="text-[11px] text-slate-400 leading-relaxed mb-3">${ind.description}</p>
                <div class="bg-slate-950/60 p-2.5 rounded border border-slate-900 font-mono text-[9px] text-slate-400 break-all">
                    <span class="text-[8px] uppercase tracking-wider text-slate-500 font-semibold block mb-1">
                        Compiled Evidence:
                    </span>
                    ${ind.evidence}
                </div>
            `;
            repList.appendChild(element);
        });
    }
}

/**
 * Appends standard logs history records
 */
function updateHistoryLog(data) {
    scanHistory = [data, ...scanHistory.filter(h => h.originalUrl !== data.originalUrl)].slice(0, 8);
    const box = document.getElementById("scanHistoryPanel");
    const container = document.getElementById("scanHistoryContainer");
    
    box.classList.remove("hidden");
    container.innerHTML = "";
    
    scanHistory.forEach(item => {
        let scColor = "border-emerald-900 text-emerald-400 bg-emerald-950/20";
        if (item.riskScore >= 60) {
            scColor = "border-red-900 text-red-400 bg-red-950/20";
        } else if (item.riskScore >= 25) {
            scColor = "border-amber-900 text-amber-400 bg-amber-950/20";
        }
        
        const row = document.createElement("div");
        row.className = "flex items-center justify-between p-2.5 rounded text-xs font-mono bg-slate-950 border border-slate-800";
        row.innerHTML = `
            <span class="truncate w-1/2 text-slate-300" title="${item.originalUrl}">${item.originalUrl}</span>
            <div class="flex items-center gap-3">
                <span class="text-[10px] px-1.5 py-0.5 rounded border ${scColor}">
                    ${item.riskScore} / 100
                </span>
                <button class="text-[10px] text-emerald-400 hover:underline cursor-pointer">
                    View
                </button>
            </div>
        `;
        row.querySelector("button").addEventListener("click", () => {
            renderAnalysisTelemetry(item);
        });
        container.appendChild(row);
    });
}

/**
 * Live updates Obfuscator links on parameters adjust
 */
function generateObfuscatorLink() {
    const target = document.getElementById("obfuscatorTarget").value.trim();
    if (!target) return;
    
    const b24 = encodeBase24(target);
    document.getElementById("generatedB24Str").innerText = b24;
    
    // Locate selected Host Template radio option
    const activeRadio = document.querySelector('input[name="gatewayTemplate"]:checked');
    const host = activeRadio.value;
    const defaultParam = activeRadio.getAttribute("data-param");
    
    // Custom parameter override
    const valParam = document.getElementById("customParam").value.trim() || defaultParam;
    
    const finalLink = `${host}?${valParam}=${b24}`;
    document.getElementById("generatedSyntheticUri").innerText = finalLink;
    document.getElementById("btnForwardToScanner").removeAttribute("disabled");
}
