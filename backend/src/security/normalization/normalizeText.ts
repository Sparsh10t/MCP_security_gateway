import { sha256Hex } from "../../audit/hashChain.js";
import type { NormalizedTextResult } from "../types/security.types.js";

// Zero-width, directional override, and invisible formatting code points
const INVISIBLE_UNICODE_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

// Suspicious Base64 or hex-like encoded blocks (min 24 chars for b64, 32 for hex)
const BASE64_CANDIDATE_REGEX = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;
const HEX_CANDIDATE_REGEX = /\b(?:0x)?[0-9a-fA-F]{32,}\b/g;

const NAMED_HTML_ENTITIES: Record<string, string> = {
  "&lt;": "<",
  "&gt;": ">",
  "&amp;": "&",
  "&quot;": '"',
  "&#39;": "'",
  "&apos;": "'",
  "&nbsp;": " ",
};

/**
 * Safely decodes common HTML entities for inspection only (never executed).
 */
export function decodeHtmlEntitiesForInspection(input: string): string {
  return input
    .replace(/&(lt|gt|amp|quot|apos|nbsp|#39);/gi, (m) => {
      return NAMED_HTML_ENTITIES[m.toLowerCase()] ?? m;
    })
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const code = Number(dec);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : " ";
    })
    .replace(/&#x([0-9a-fA-F]+);/g, (_m, hex: string) => {
      const code = parseInt(hex, 16);
      return code >= 32 && code <= 126 ? String.fromCharCode(code) : " ";
    });
}

/**
 * Layer 1: Non-destructive text normalization for security inspection.
 * Preserves `originalText` untouched for safe output handling.
 */
export function normalizeText(text: string): NormalizedTextResult {
  const invisibleMatches = text.match(INVISIBLE_UNICODE_REGEX) ?? [];
  const invisibleCharCodePoints = Array.from(
    new Set(invisibleMatches.map((ch) => `U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`))
  );

  // NFKC collapses fullwidth/compatibility forms; strip invisible chars for matching
  const nfkc = text.normalize("NFKC").replace(INVISIBLE_UNICODE_REGEX, "");
  const decodedForInspection = decodeHtmlEntitiesForInspection(nfkc);

  const normalizedForMatching = decodedForInspection
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();

  const base64Candidates = (nfkc.match(BASE64_CANDIDATE_REGEX) ?? []).slice(0, 10);
  const hexCandidates = (nfkc.match(HEX_CANDIDATE_REGEX) ?? []).slice(0, 10);

  return {
    originalText: text,
    normalizedForMatching,
    decodedForInspection,
    invisibleCharsCount: invisibleMatches.length,
    invisibleCharCodePoints,
    base64Candidates,
    hexCandidates,
    normalizedHash: sha256Hex(normalizedForMatching),
  };
}
