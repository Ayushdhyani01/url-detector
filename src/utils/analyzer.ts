import { URLAnalysis, DecodedPayload, RiskIndicator } from "../types";
import { verifyBase24Payload, isBase24Candidate, decodeBase24 } from "./base24";

// Constants for analysis
const SUSPICIOUS_KEYWORDS = [
  "login", "signin", "update", "secure", "verification", "account", "billing", 
  "banking", "authenticate", "credential", "password", "support", "disputed", 
  "recovery", "portal", "webscr", "confirm", "admin", "oauth", "wallet", "invoice"
];

const BRAND_DB: Record<string, string> = {
  paypal: "paypal.com",
  google: "google.com",
  microsoft: "microsoft.com",
  apple: "apple.com",
  netflix: "netflix.com",
  amazon: "amazon.com",
  chase: "chase.com",
  wellsfargo: "wellsfargo.com",
  bankofamerica: "bankofamerica.com",
  facebook: "facebook.com",
  instagram: "instagram.com",
  linkedin: "linkedin.com",
  twitter: "twitter.com",
  stripe: "stripe.com",
  adobe: "adobe.com",
  walmart: "walmart.com",
  binance: "binance.com",
  coinbase: "coinbase.com",
  metamask: "metamask.io",
  steam: "steampowered.com",
  chasebank: "chase.com"
};

/**
 * Computes Shannon Entropy of a string. 
 * High entropy indicates probable encoding, compression, or randomized obfuscation keys.
 */
export function computeShannonEntropy(str: string): number {
  if (!str) return 0;
  const len = str.length;
  const freqs: Record<string, number> = {};
  for (let i = 0; i < len; i++) {
    const char = str[i];
    freqs[char] = (freqs[char] || 0) + 1;
  }
  let entropy = 0;
  for (const char in freqs) {
    const p = freqs[char] / len;
    entropy -= p * Math.log2(p);
  }
  return parseFloat(entropy.toFixed(3));
}

/**
 * Performs recursive URL decoding to peel away layers of percentage-obfuscation (e.g. %25%33%32).
 */
export function recursiveUrlDecode(url: string, limit = 4): { result: string; depth: number } {
  let decoded = url;
  let remainingIterations = limit;
  let depth = 0;
  
  while (remainingIterations > 0) {
    try {
      const nextDecoded = decodeURIComponent(decoded);
      if (nextDecoded === decoded) {
        break; // Reached baseline
      }
      decoded = nextDecoded;
      depth++;
    } catch {
      break; // Safe exit on broken URI sequences
    }
    remainingIterations--;
  }
  return { result: decoded, depth };
}

/**
 * Heuristically normalizes standard browser URLs.
 * Replaces backslashes, collapses double-slashes, standardizes protocols to lowercase.
 */
export function normalizeUrlHeuristic(urlInput: string): string {
  let cleaned = urlInput.trim();
  
  // Attackers sometimes mix backslashes into host relative path sections
  // e.g. http://site.com\secure. Standard browsers convert this to normal slash
  cleaned = cleaned.replace(/\\/g, '/');
  
  // Collapse duplicate slashes in path (excluding protocol)
  cleaned = cleaned.replace(/([^:]\/)\/+/g, '$1');
  
  return cleaned;
}

/**
 * Extract root primary registered domain and subdomain array.
 */
export function parseDomainStructure(host: string): { primaryDomain: string; subdomains: string[] } {
  const parts = host.split('.');
  if (parts.length < 2) {
    return { primaryDomain: host, subdomains: [] };
  }
  
  // Simple extraction: handles common TLDs like .com, .org, .net, etc.
  // For standard 2-part domains (yahoo.com)
  const isCoUk = parts.length >= 3 && parts[parts.length - 2] === 'co' && parts[parts.length - 1] === 'uk';
  const domainPartsCount = isCoUk ? 3 : 2;
  
  const primaryDomain = parts.slice(-domainPartsCount).join('.');
  const subdomains = parts.slice(0, -domainPartsCount);
  
  return { primaryDomain, subdomains };
}

/**
 * Scans a given URL and flags potential Base24 tokens.
 */
export function extractBase24Tokens(url: string): { token: string; source: 'query' | 'path' | 'hash'; paramName?: string }[] {
  const tokens: { token: string; source: 'query' | 'path' | 'hash'; paramName?: string }[] = [];
  
  try {
    // Treat as URL or parse segment fragments manually if standard parser fails
    let urlObj: URL;
    try {
      urlObj = new URL(url);
    } catch {
      // If no protocol is set, try prepending scheme
      urlObj = new URL('https://' + url);
    }
    
    // 1. Scan query parameters
    urlObj.searchParams.forEach((val, key) => {
      // Split on potential delimiter if attacker chained them
      const items = val.split(/[&,_|/]/);
      items.forEach(item => {
        if (item.length >= 6 && isBase24Candidate(item)) {
          tokens.push({ token: item, source: 'query', paramName: key });
        }
      });
    });
    
    // 2. Scan path segments
    const pathParts = urlObj.pathname.split('/');
    pathParts.forEach(part => {
      if (part.length >= 8 && isBase24Candidate(part)) {
        tokens.push({ token: part, source: 'path' });
      }
    });
    
    // 3. Scan hash parameters
    if (urlObj.hash) {
      const hashContent = urlObj.hash.substring(1);
      // Split on common dividers
      const hashParts = hashContent.split(/[&=?/]/);
      hashParts.forEach(part => {
        if (part.length >= 8 && isBase24Candidate(part)) {
          tokens.push({ token: part, source: 'hash' });
        }
      });
    }
    
  } catch (e) {
    // Fallback regex parsing if URL parsing completely fails
    const tokensRegex = /[a-zA-Z0-9]{8,}/g;
    let match;
    while ((match = tokensRegex.exec(url)) !== null) {
      const candidate = match[0];
      if (isBase24Candidate(candidate)) {
        tokens.push({ token: candidate, source: 'path' });
      }
    }
  }
  
  return tokens;
}

/**
 * Deep Heuristic URL Analysis and Risk Scoring Engine
 */
export function analyzeUrl(urlInput: string, recursiveDepth = 0): URLAnalysis {
  const originalUrl = urlInput.trim();
  const normalized = normalizeUrlHeuristic(originalUrl);
  
  // Percent Decoding Check
  const { result: decodedFromPercent, depth: decodeDepth } = recursiveUrlDecode(normalized);
  
  let host = "";
  let protocol = "";
  let pathAndQuery = "";
  
  try {
    const urlObj = new URL(decodedFromPercent.includes('://') ? decodedFromPercent : 'https://' + decodedFromPercent);
    host = urlObj.hostname;
    protocol = urlObj.protocol;
    pathAndQuery = urlObj.pathname + urlObj.search + urlObj.hash;
  } catch {
    // Guess parser for malformed text
    const hostSplit = decodedFromPercent.split('/');
    host = hostSplit[0] || decodedFromPercent;
    pathAndQuery = decodedFromPercent.substring(host.length);
  }
  
  const indicatorList: RiskIndicator[] = [];
  const decodedPayloads: DecodedPayload[] = [];
  const suspiciousKeywordsFound: string[] = [];
  
  // 1. URL Length Indicators
  if (originalUrl.length > 120) {
    indicatorList.push({
      id: 'len_high',
      category: 'structure',
      severity: 'high',
      title: 'Extreme URL length',
      description: 'The URL length is unusually long (>120 chars), commonly used by phishers to push actual target domains out of address-bar view bounds.',
      evidence: `Length: ${originalUrl.length} characters`,
      scoreImpact: 15
    });
  } else if (originalUrl.length > 70) {
    indicatorList.push({
      id: 'len_medium',
      category: 'structure',
      severity: 'medium',
      title: 'Elevated URL length',
      description: 'The URL is elongated (>70 chars), typical in tracking links or nested redirection masks.',
      evidence: `Length: ${originalUrl.length} characters`,
      scoreImpact: 8
    });
  }
  
  // 2. Subdomains & TLD Heuristics
  const { primaryDomain, subdomains } = parseDomainStructure(host);
  if (subdomains.length >= 4) {
    indicatorList.push({
      id: 'subdomain_count',
      category: 'domain',
      severity: 'high',
      title: 'Highly nested subdomains',
      description: 'Features a large density of subdomains, standard in impersonation cascades (e.g. secure.bank.com-login.net.attacker.ru).',
      evidence: `${subdomains.length} layers: ${subdomains.join('.')}`,
      scoreImpact: 18
    });
  } else if (subdomains.length >= 2) {
    indicatorList.push({
      id: 'subdomain_warn',
      category: 'domain',
      severity: 'low',
      title: 'Nested subdomain architecture',
      description: 'Multi-layer subdomains found. May be valid or designed to spoof trusted services.',
      evidence: `${subdomains.length} layers: ${subdomains.join('.')}`,
      scoreImpact: 6
    });
  }
  
  // 3. IP Host Detection
  const hasIpAddress = /(^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$)|(^[0-9]+$)/.test(host) || host.includes(':');
  if (hasIpAddress) {
    indicatorList.push({
      id: 'ip_address_host',
      category: 'domain',
      severity: 'high',
      title: 'IP Address as Hostname',
      description: 'A numeric IP address (or integer representation) replaces traditional DNS domain names, allowing phishers to bypass domain reputation blocklists.',
      evidence: `Host: "${host}"`,
      scoreImpact: 35
    });
  }
  
  // 4. Punycode Detection (Homograph Spoofing)
  const isPunycode = host.split('.').some(part => part.toLowerCase().startsWith('xn--'));
  if (isPunycode) {
    indicatorList.push({
      id: 'punycode_host',
      category: 'domain',
      severity: 'high',
      title: 'IDN Punycode Host (Phishing Homograph)',
      description: 'The domain prefix xn-- was detected. This designates an Internationalized Domain Name (IDN) used to display cyrillic/special characters that look identical to visual latin letters (e.g. paypаl.com with a foreign character alpha).',
      evidence: `Host: "${host}"`,
      scoreImpact: 30
    });
  }
  
  // 5. Percent Obfuscation
  if (decodeDepth > 1) {
    indicatorList.push({
      id: 'double_encoding',
      category: 'obfuscation',
      severity: 'high',
      title: 'Multi-layered URL Percent-Encoding',
      description: 'The URL was encoded multiple times in succession. Legacy security proxies fail to parse the underlying path after a single pass, whereas web browsers automatically decode deeper layers, rendering active phishing code.',
      evidence: `Cycles decoded: ${decodeDepth}`,
      scoreImpact: 20
    });
  } else if (decodeDepth === 1 && /%[0-9a-fA-F]{2}/.test(originalUrl)) {
    // Simple encoding exists
    const percentage = ((originalUrl.match(/%/g) || []).length / originalUrl.length) * 100;
    if (percentage > 25) {
      indicatorList.push({
        id: 'high_encoding_ratio',
        category: 'obfuscation',
        severity: 'medium',
        title: 'High Percent-Encoding density',
        description: 'More than 25% of this URL contains percent escapes, aiming to make path words illegible to quick sight inspection.',
        evidence: `${percentage.toFixed(1)}% of string is percent-escaped`,
        scoreImpact: 10
      });
    }
  }
  
  // 6. Shannon Entropy of Host & Entire URL
  const hostEntropy = computeShannonEntropy(host);
  const fullEntropy = computeShannonEntropy(originalUrl);
  if (hostEntropy > 4.2) {
    indicatorList.push({
      id: 'high_host_entropy',
      category: 'metadata',
      severity: 'medium',
      title: 'High Domain Character Entropy',
      description: 'The hostname displays highly randomized char distribution, pointing toward algorithmic random-domain registration (DGA) or arbitrary sub-nodes rather than readable text names.',
      evidence: `Host Shannon Entropy: ${hostEntropy} (Threshold > 4.2)`,
      scoreImpact: 12
    });
  }
  
  // 7. Brand Impersonation Algorithms
  let brandImpersonation: string | null = null;
  const lowercaseHost = host.toLowerCase();
  
  for (const brand in BRAND_DB) {
    const genuineSuffix = BRAND_DB[brand];
    // Check if the brand name exists as a substring in the host name
    if (lowercaseHost.includes(brand)) {
      // Is this actual official domain or legitimate subdomain?
      // Checks if the host ends with genuineSuffix or is exactly genuineSuffix (e.g. .paypal.com or paypal.com)
      const isGenuine = lowercaseHost === genuineSuffix || lowercaseHost.endsWith('.' + genuineSuffix);
      if (!isGenuine) {
        brandImpersonation = brand.toUpperCase();
        indicatorList.push({
          id: `brand_spoof_${brand}`,
          category: 'domain',
          severity: 'high',
          title: `Brand Impersonation: ${brandImpersonation}`,
          description: `The URL contains the brand keyword "${brand}" inside its node, but DNS routing points to a distinct primary registry ("${primaryDomain}"). This is a premier indicator of active phishing targeting trust.`,
          evidence: `Keyword "${brand}" is hosted on "${primaryDomain}" instead of genuine "${genuineSuffix}"`,
          scoreImpact: 35
        });
        break; // Return first match
      }
    }
  }
  
  // 8. Keyword Analysis
  SUSPICIOUS_KEYWORDS.forEach(keyword => {
    const rx = new RegExp(`[\\b_.-]${keyword}[\\b_.-]`, 'i');
    if (rx.test(decodedFromPercent) || decodedFromPercent.toLowerCase().includes(keyword)) {
      suspiciousKeywordsFound.push(keyword);
    }
  });
  
  if (suspiciousKeywordsFound.length > 0) {
    const isMultiple = suspiciousKeywordsFound.length >= 3;
    indicatorList.push({
      id: 'phish_keywords',
      category: 'keywords',
      severity: isMultiple ? 'high' : 'medium',
      title: `Phishing Keywords Match`,
      description: `Contains lexical keyword cues representing auth prompts, user account services, and billing updates, signaling potential credential harvesting context.`,
      evidence: `Matched: ${suspiciousKeywordsFound.join(', ')}`,
      scoreImpact: isMultiple ? 18 : 6 * suspiciousKeywordsFound.length
    });
  }
  
  // 9. Base24 Obfuscated Component Extraction and Deep Scan
  const base24Tokens = extractBase24Tokens(originalUrl);
  let hasBase24 = false;
  
  base24Tokens.forEach(tokenMeta => {
    const verifyResult = verifyBase24Payload(tokenMeta.token);
    if (verifyResult.isPayload) {
      hasBase24 = true;
      
      // Perform recursive analysis up to 2 sub-levels to avoid stack overflows
      let recursiveResult: URLAnalysis | undefined;
      const startsLikeUrl = /^https?:\/\//i.test(verifyResult.decoded) || /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(verifyResult.decoded);
      
      if (startsLikeUrl && recursiveDepth < 2) {
        const targetUrl = verifyResult.decoded.startsWith('http') ? verifyResult.decoded : 'https://' + verifyResult.decoded;
        recursiveResult = analyzeUrl(targetUrl, recursiveDepth + 1);
      }
      
      decodedPayloads.push({
        source: tokenMeta.source,
        paramName: tokenMeta.paramName,
        encoded: tokenMeta.token,
        decoded: verifyResult.decoded,
        isUrl: startsLikeUrl,
        recursiveResult
      });
      
      indicatorList.push({
        id: `base24_payload_${tokenMeta.source}_${tokenMeta.token.substring(0, 4)}`,
        category: 'obfuscation',
        severity: 'high',
        title: `Base24-Encoded Payload Decoded`,
        description: `Discovered a confirmed Base24-encoded obfuscation cargo in URL location: ${tokenMeta.source}${tokenMeta.paramName ? ' (' + tokenMeta.paramName + ')' : ''}. Decoding yielded a sub-channel structural item: "${verifyResult.decoded}".`,
        evidence: `Token: "${tokenMeta.token}" => Decoded: "${verifyResult.decoded}" (${verifyResult.type})`,
        scoreImpact: 45
      });
    }
  });
  
  // Calculate total integrated risk score
  // Uses safe aggregation: Summing factors but restricting threshold to a range limit of 100
  let rawScore = 0;
  indicatorList.forEach(ind => {
    rawScore += ind.scoreImpact;
  });
  
  // Cap at 100 max
  const riskScore = Math.min(100, Math.max(0, rawScore));
  
  // Determine verdict based on threshold metrics
  let verdict: 'SAFE' | 'SUSPICIOUS' | 'HIGH_RISK' = 'SAFE';
  if (riskScore >= 60) {
    verdict = 'HIGH_RISK';
  } else if (riskScore >= 25) {
    verdict = 'SUSPICIOUS';
  }
  
  return {
    originalUrl,
    normalizedUrl: normalized,
    isValid: originalUrl.length > 0,
    length: originalUrl.length,
    subdomainCount: subdomains.length,
    hasIpAddress,
    isPunycode,
    entropy: fullEntropy,
    hasBase24,
    decodedPayloads,
    suspiciousKeywordsFound,
    brandImpersonation,
    rawScore,
    riskScore,
    verdict,
    indicators: indicatorList
  };
}
