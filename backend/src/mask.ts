// Masks Malaysian IC numbers, emails and phone numbers before evidence is stored or sent to an LLM.
export function mask(s: string): string {
  return s
    .replace(/\b(\d{2})(\d{4})-?(\d{2})-?(\d{2})(\d{2})\b/g, "$1****-**-**$5")
    .replace(/([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/g, "$1***@$2")
    .replace(/(?<!\d)(\+?60[- ]?|0)1\d[- ]?\d{3,4}[- ]?\d{4}(?!\d)/g, "[phone]");
}
