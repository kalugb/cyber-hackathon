import re

ID_RE = re.compile(r"^[A-Z]+-[A-Z0-9-]+$")
STR_FIELDS = ("id", "title", "source_quote", "check", "check_type", "severity")


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def validate(records, pages: list[str], seen_ids: set[str]):
    """Return (accepted, rejected). rejected items are {record, reason}. Mutates seen_ids."""
    normed = {}  # normalised page text, computed lazily
    accepted, rejected = [], []
    for r in records:
        reason = _check(r, pages, seen_ids, normed)
        if reason:
            rejected.append({"record": r, "reason": reason})
        else:
            seen_ids.add(r["id"])
            accepted.append({k: r[k] for k in ("id", "title", "source_page", "source_quote",
                                               "check_type", "check", "severity")})
    return accepted, rejected


def _check(r, pages, seen_ids, normed) -> str | None:
    if not isinstance(r, dict):
        return "record is not an object"
    for f in STR_FIELDS:
        if not isinstance(r.get(f), str) or not r[f].strip():
            return f"missing or non-string field: {f}"
    p = r.get("source_page")
    if isinstance(p, bool) or not isinstance(p, int):
        return "missing or non-integer field: source_page"
    if not ID_RE.match(r["id"]):
        return f"id does not match ^[A-Z]+-[A-Z0-9-]+$: {r['id']}"
    if r["id"] in seen_ids:
        return f"duplicate id: {r['id']}"
    if r["check_type"] not in ("automated", "manual"):
        return f"invalid check_type: {r['check_type']}"
    if r["severity"] not in ("high", "medium", "low"):
        return f"invalid severity: {r['severity']}"
    if not 1 <= p <= len(pages):
        return f"source_page out of range: {p}"
    if p not in normed:
        normed[p] = norm(pages[p - 1])
    if norm(r["source_quote"]) not in normed[p]:
        return f"source_quote not found verbatim on page {p}"
    return None
