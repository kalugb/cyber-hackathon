import re
from dataclasses import dataclass

# shortcut: ~4 chars per token estimate, swap for a real tokenizer if chunks overflow the model.
CHARS_PER_TOKEN = 4
# shortcut: headings are detected per page, so a heading starts a new chunk at its page, not mid-page.
HEADING = re.compile(
    r"^\s*(?:(?:PART|SECTION|CHAPTER|ARTICLE)\b.*|\d+(?:\.\d+)*[.)]?\s+[A-Z].{0,100})$", re.M
)


@dataclass
class Chunk:
    text: str  # page-tagged: "[[PAGE n]]" precedes each page
    page_start: int
    page_end: int


def _make(pages: list[str], idx: list[int]) -> Chunk:
    text = "\n".join(f"[[PAGE {i + 1}]]\n{pages[i]}" for i in idx)
    return Chunk(text, idx[0] + 1, idx[-1] + 1)


def _by_size(pages: list[str], lo: int, hi: int, max_tokens: int, overlap: int) -> list[Chunk]:
    limit = max_tokens * CHARS_PER_TOKEN
    out, cur, size = [], [], 0
    for i in range(lo, hi):
        n = len(pages[i]) + 12
        if cur and size + n > limit:
            out.append(_make(pages, cur))
            cur = cur[-overlap:] if overlap else []  # overlap: repeat the last page(s)
            size = sum(len(pages[j]) + 12 for j in cur)
        cur.append(i)
        size += n
    if cur:
        out.append(_make(pages, cur))
    return out


def chunk_pages(pages: list[str], max_tokens: int = 1500) -> list[Chunk]:
    starts = [i for i, p in enumerate(pages) if HEADING.search(p)]
    if len(starts) < 2:
        return _by_size(pages, 0, len(pages), max_tokens, overlap=1)
    if starts[0] != 0:
        starts.insert(0, 0)
    out, a0, size = [], None, 0
    for a, b in zip(starts, starts[1:] + [len(pages)]):
        n = sum(len(p) for p in pages[a:b])
        if a0 is not None and size + n > max_tokens * CHARS_PER_TOKEN:
            out += _by_size(pages, a0, a, max_tokens, overlap=0)
            a0, size = None, 0
        a0 = a if a0 is None else a0  # merge small sections so we don't make one LLM call per page
        size += n
    return out + _by_size(pages, a0, len(pages), max_tokens, overlap=0)
