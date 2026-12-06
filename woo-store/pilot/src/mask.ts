// Redaction for pilot evidence. The first three rules are copied from
// backend/src/mask.ts on the daniel branch (IC numbers, emails, phone numbers)
// so both code paths redact the same way; the rest cover what WordPress
// evidence adds: nonces in backup filenames, cookies and long secrets.
// One change from the original: the phone rule also accepts a space or dash
// after +60 ("+60 12-345 6789"), which the daniel-branch version misses.
export function mask(s: string): string {
  return s
    .replace(/\b(\d{2})(\d{4})-?(\d{2})-?(\d{2})(\d{2})\b/g, "$1****-**-**$5")
    .replace(/([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g, "$1***@$2")
    .replace(/(?<!\d)(\+?60[- ]?|0)1\d[- ]?\d{3,4}[- ]?\d{4}(?!\d)/g, "[phone]")
    .replace(/_([0-9a-f]{12})-(db|plugins|themes|uploads|others)/g, "_[nonce]-$2")
    .replace(/\blog\.[0-9a-f]{12}\.txt/g, "log.[nonce].txt")
    .replace(/(wordpress_(?:logged_in|sec)?_?[0-9a-f]*=)[^;\s]+/gi, "$1[redacted]")
    .replace(/\b((?:password|passwd|pwd|secret|token|nonce|key)[A-Za-z_]*\s*[=:]\s*)[^\s;&,]+/gi, "$1[redacted]")
    .replace(/\b[A-Za-z0-9]{24,}\b/g, "[redacted-token]");
}
