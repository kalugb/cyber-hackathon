# rules-extractor

Converts a policy PDF into reviewable compliance rules. The LLM runs only here, at build time. It is never used at scan time.

```
pip install -e ".[dev]"
rules-extractor ../pdpa_code_of_practice.pdf --source-doc "PDPA 2010 (as amended 2024)"
rules-extractor file.pdf --dry-run   # pages and chunks only, no LLM call
```

Option: `--out rules`.
The LLM is the one the backend uses: Groq, then NVIDIA NIM if Groq fails. Keys and models come from the repo-root `.env`
(`GROQ_API_KEY`, `GROQ_LLM_MODEL`, `NVIDIA_NIM_API_KEY`, `NVIDIA_NIM_LLM_MODEL`).
The prompt is `prompts/extract.txt`.

Output in `--out`:
- `<slug>.yaml`: accepted records, all with `needs_review: true`.
- `<slug>.rejected.yaml`: dropped records, each with a `reason`.

Text is read with `pdftotext -layout` (poppler), falling back to `pypdf`.

## Validation
Every record needs the required typed fields, a unique id matching `^[A-Z]+-[A-Z0-9-]+$`, a valid `check_type` and `severity`.
`source_quote` must appear verbatim (whitespace-normalised) on `source_page`.

## Known limits
- A quote that spans a page break is rejected.
- Overlapping chunks can produce the same id twice. The second is rejected as a duplicate.
- Scanned PDFs (no text layer) are not supported.

## For the scanner (not implemented here)
Rules from company policy documents are identified by `source_doc`. The scanner should flag their violations only for
targets the user owns. The scanner schema in `backend/src/rules.ts` differs from this one, so a mapping step is needed.
