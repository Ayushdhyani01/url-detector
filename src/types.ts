/**
 * Types & Interfaces for Nexra Deep URL Analyzer
 */

export interface DecodedPayload {
  source: 'query' | 'path' | 'hash' | 'subdomain';
  paramName?: string;
  encoded: string;
  decoded: string;
  isUrl: boolean;
  recursiveResult?: URLAnalysis;
}

export interface RiskIndicator {
  id: string;
  category: 'obfuscation' | 'domain' | 'structure' | 'keywords' | 'metadata';
  severity: 'low' | 'medium' | 'high';
  title: string;
  description: string;
  evidence: string;
  scoreImpact: number;
}

export interface URLAnalysis {
  originalUrl: string;
  normalizedUrl: string;
  isValid: boolean;
  
  // Basic metrics
  length: number;
  subdomainCount: number;
  hasIpAddress: boolean;
  isPunycode: boolean;
  entropy: number;
  
  // Obfuscation detection
  hasBase24: boolean;
  decodedPayloads: DecodedPayload[];
  
  // Content risk flags
  suspiciousKeywordsFound: string[];
  brandImpersonation: string | null;
  
  // Scoring
  rawScore: number;
  riskScore: number; // Max 100
  verdict: 'SAFE' | 'SUSPICIOUS' | 'HIGH_RISK';
  
  // Detailed lists
  indicators: RiskIndicator[];
}

export interface ObfuscationTemplate {
  name: string;
  description: string;
  templateUrl: string;
  redirectParam: string;
}
