import argparse
import re
import sys
from pathlib import Path

import yaml

from .chunk import chunk_pages
from .llm import extract, load_dotenv, make_call
from .pdf import extract_pages
from .validate import validate

PROMPT = Path(__file__).resolve().parent.parent / "prompts" / "extract.txt"


def slugify(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "document"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rules-extractor", description=__doc__)
    ap.add_argument("pdf")
    ap.add_argument("--source-doc", help="document name written to each rule (default: file name)")
    ap.add_argument("--out", default="rules")
    ap.add_argument("--dry-run", action="store_true", help="extract and chunk only, no LLM call")
    a = ap.parse_args(argv)

    try:
        pages = extract_pages(a.pdf)
    except (OSError, ValueError) as e:
        sys.exit(f"error: {e}")
    chunks = chunk_pages(pages)
    if a.dry_run:
        print(f"pages: {len(pages)}\nchunks: {len(chunks)}")
        for c in chunks:
            print(f"  pages {c.page_start}-{c.page_end}")
        return

    load_dotenv(Path(__file__).resolve().parents[2] / ".env")  # repo-root .env shared with the backend
    call = make_call()
    prompt = PROMPT.read_text(encoding="utf-8")
    doc = a.source_doc or Path(a.pdf).stem
    seen, ok, bad, failed = set(), [], [], 0
    for i, c in enumerate(chunks, 1):
        try:
            recs = extract(call, prompt, c.text)
        except ValueError as e:
            failed += 1
            print(f"chunk {i} (pages {c.page_start}-{c.page_end}) skipped: {e}", file=sys.stderr)
            continue
        acc, rej = validate(recs, pages, seen)
        ok += acc
        bad += rej

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    slug = slugify(doc)
    accepted = [
        {"id": r["id"], "title": r["title"], "source_doc": doc, **{k: r[k] for k in list(r)[2:]}, "needs_review": True}
        for r in ok
    ]
    dump = lambda p, d: p.write_text(yaml.safe_dump(d, sort_keys=False, allow_unicode=True), encoding="utf-8")
    dump(out / f"{slug}.yaml", accepted)
    dump(out / f"{slug}.rejected.yaml", bad)
    print(f"pages processed: {len(pages)}\nchunks: {len(chunks)} ({failed} failed)")
    print(f"records accepted: {len(ok)}\nrecords rejected: {len(bad)}")
    print(f"wrote {out / (slug + '.yaml')} and {out / (slug + '.rejected.yaml')}")


if __name__ == "__main__":
    main()
