// Fastest Log Secret Redactor: mask PII & keys.
//
// Reads the single case from /input/<id>.in and writes /output/<id>.out
// (stdin/stdout fallback for local runs). Replacements happen in the exact
// order the brief specifies, because the order is observable:
//   1. API tokens  /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g        -> [KEY]
//   2. emails      /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. cards       /\b(?:\d{4}[- ]?){3}\d{4}\b/g             -> [CARD]
//
// The naive email regex is the bottleneck: on long alphanumeric tokens
// (hashes, ids) it backtracks quadratically. Step 2 therefore uses a
// hand-written scanner that is exactly equivalent to that regex:
//   - a match's local part is the maximal run of local-class characters
//     before its '@' (a shorter local part shares the same '@' and domain,
//     so it succeeds or fails together with the maximal one);
//   - the domain part is greedy, so the split dot is the rightmost dot in
//     the maximal domain run that has a character before it and at least
//     two letters after it, and the TLD then takes every following letter.
// Everything else is left byte-for-byte untouched.
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

const KEY_RE = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARD_RE = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// Character-class tables (ASCII; every class in the brief is ASCII-only).
const LOCAL = new Uint8Array(128); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(128); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(128); // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1;
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1;
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1;
for (const ch of '._%+-') LOCAL[ch.charCodeAt(0)] = 1;
for (const ch of '.-') DOMAIN[ch.charCodeAt(0)] = 1;

function redactEmails(s) {
  let at = s.indexOf('@');
  if (at === -1) return s;
  const parts = [];
  const len = s.length;
  let pos = 0; // output cursor: everything before pos is already emitted
  while (at !== -1) {
    // Local part: maximal local-class run ending at the '@', not reaching
    // back before the previous match (the regex search resumes there).
    // Class checks are inlined: this loop is the hot path.
    let start = at;
    while (start > pos) {
      const c = s.charCodeAt(start - 1);
      if (c >= 128 || LOCAL[c] === 0) break;
      start--;
    }
    if (start === at) {
      at = s.indexOf('@', at + 1);
      continue;
    }
    // Domain run: maximal domain-class run after the '@'.
    let end = at + 1;
    while (end < len) {
      const c = s.charCodeAt(end);
      if (c >= 128 || DOMAIN[c] === 0) break;
      end++;
    }
    // Rightmost viable split dot: >=1 domain char before it, >=2 letters after.
    let matchEnd = -1;
    for (let dot = end - 1; dot >= at + 2; dot--) {
      if (s.charCodeAt(dot) !== 46) continue; // '.'
      if (dot + 2 < end) {
        const c1 = s.charCodeAt(dot + 1);
        const c2 = s.charCodeAt(dot + 2);
        if (c1 < 128 && LETTER[c1] === 1 && c2 < 128 && LETTER[c2] === 1) {
          matchEnd = dot + 3;
          while (matchEnd < end) {
            const c = s.charCodeAt(matchEnd);
            if (c >= 128 || LETTER[c] === 0) break;
            matchEnd++;
          }
          break;
        }
      }
    }
    if (matchEnd === -1) {
      // No match at this '@'; the next '@' cannot lie inside the domain
      // run ('@' is not a domain character), so resume from its end.
      at = s.indexOf('@', end);
      continue;
    }
    parts.push(s.slice(pos, start), '[EMAIL]');
    pos = matchEnd;
    at = s.indexOf('@', pos);
  }
  if (parts.length === 0) return s;
  parts.push(s.slice(pos));
  return parts.join('');
}

function redact(s) {
  if (s.includes('sk_') || s.includes('pk_') || s.includes('mfk_')) {
    s = s.replace(KEY_RE, '[KEY]');
  }
  s = redactEmails(s);
  return s.replace(CARD_RE, '[CARD]');
}

let inputName = null;
try {
  for (const name of readdirSync('/input')) {
    if (name.endsWith('.in')) {
      inputName = name;
      break;
    }
  }
} catch {
  inputName = null;
}

if (inputName === null) {
  process.stdout.write(redact(readFileSync(0, 'utf8')));
} else {
  const out = redact(readFileSync('/input/' + inputName, 'utf8'));
  const outPath = '/output/' + inputName.slice(0, -3) + '.out';
  try {
    writeFileSync(outPath, out);
  } catch {
    mkdirSync('/output', { recursive: true });
    writeFileSync(outPath, out);
  }
}
