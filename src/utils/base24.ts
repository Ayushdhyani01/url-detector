/**
 * Base24 Encoding and Decoding Algorithms 
 * Standard Alphabet: "BCDFGHJKMPQRTVWXY2346789"
 * (Excludes O, I, L, S, Z, 0, 1, 5 to avoid visual transcription errors)
 */

export const BASE24_ALPHABET = "BCDFGHJKMPQRTVWXY2346789";

/**
 * Encodes a standard string value to Base24 using mathematical base conversion.
 */
export function encodeBase24(input: string): string {
  if (!input) return "";
  
  // Convert string to bytes
  const encoder = new TextEncoder();
  const bytes = encoder.encode(input);
  
  if (bytes.length === 0) return "";
  
  // Convert byte array to BigInt
  let num = 0n;
  for (let i = 0; i < bytes.length; i++) {
    num = (num << 8n) + BigInt(bytes[i]);
  }
  
  // Convert BigInt to Base24 string
  let result = "";
  if (num === 0n) {
    return BASE24_ALPHABET[0];
  }
  
  let temp = num;
  while (temp > 0n) {
    const remainder = Number(temp % 24n);
    result = BASE24_ALPHABET[remainder] + result;
    temp = temp / 24n;
  }
  
  return result;
}

/**
 * Decodes a Base24 string back to its original UTF-8 string.
 */
export function decodeBase24(input: string): string {
  if (!input) return "";
  
  // Clean input - uppercase and remove non-alphabet characters
  const cleaned = input.toUpperCase().replace(new RegExp(`[^${BASE24_ALPHABET}]`, 'g'), '');
  if (!cleaned) return "";
  
  // Convert Base24 string characters to BigInt
  let num = 0n;
  for (let i = 0; i < cleaned.length; i++) {
    const char = cleaned[i];
    const val = BASE24_ALPHABET.indexOf(char);
    if (val === -1) continue;
    num = (num * 24n) + BigInt(val);
  }
  
  // Convert BigInt back to byte array
  const bytes: number[] = [];
  let temp = num;
  while (temp > 0n) {
    bytes.unshift(Number(temp & 0xFFn));
    temp = temp >> 8n;
  }
  
  // If bytes array is empty but we had non-zero input, handle zero encoding
  if (bytes.length === 0 && cleaned === BASE24_ALPHABET[0]) {
    return "\0";
  }
  
  // Decode bytes to string
  try {
    const decoder = new TextDecoder();
    return decoder.decode(new Uint8Array(bytes));
  } catch (error) {
    console.error("Failed to decode Base24 UTF-8 bytes:", error);
    return "";
  }
}

/**
 * Heuristically checks if a string is a candidate for being Base24 encoded.
 * Critically, English vowels (A, E, I, O, U) are absent in the Base24 alphabet (except Y).
 * S, Z, L are also missing, making natural English words extremely unlikely to bypass.
 */
export function isBase24Candidate(token: string): boolean {
  if (!token || token.length < 5) return false;
  
  // Must consist only of Base24 alphabet letters and numbers (case-insensitive)
  const regex = new RegExp(`^[${BASE24_ALPHABET}]+$`, 'i');
  return regex.test(token);
}

/**
 * Decodes a token and verifies if the decoded output resembles a target URL structure,
 * sub-path, IP, or contains phishing keywords. This eliminates false-positive reports.
 */
export function verifyBase24Payload(token: string): { isPayload: boolean; decoded: string; type: string } {
  if (!isBase24Candidate(token)) {
    return { isPayload: false, decoded: "", type: "" };
  }
  
  const decoded = decodeBase24(token);
  if (!decoded || decoded.length < 5) {
    return { isPayload: false, decoded: "", type: "" };
  }
  
  // Heuristic rules for identifying if decoded content is malicious/URL-related
  const hasUrlScheme = /^https?:\/\//i.test(decoded);
  const hasDomainStructure = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:\/|$)/i.test(decoded);
  const containsSuspiciousKeywords = /(?:login|secure|signin|paypal|chase|bank|verify|account|billing|update|password|credential)/i.test(decoded);
  const isPrintable = /^[\x20-\x7E\s]+$/.test(decoded); // Pure readable printable ASCII
  
  if (hasUrlScheme) {
    return { isPayload: true, decoded, type: "Nested URL Redirect" };
  }
  if (hasDomainStructure) {
    return { isPayload: true, decoded, type: "Nested Host/Domain" };
  }
  if (containsSuspiciousKeywords && isPrintable) {
    return { isPayload: true, decoded, type: "Obfuscated Phishing Threat Vector" };
  }
  if (isPrintable && decoded.length > 8 && (decoded.includes('/') || decoded.includes('?') || decoded.includes('='))) {
    return { isPayload: true, decoded, type: "Obfuscated Path Query" };
  }
  
  return { isPayload: false, decoded: "", type: "" };
}
