import pytest
import yaml

from rules_extractor import cli
from rules_extractor.chunk import chunk_pages
from rules_extractor.llm import extract, parse_json_array
from rules_extractor.validate import validate

PAGES = ["Intro text", "Operators   must publish\na privacy notice in two languages."]


def rec(**kw):
    base = dict(id="PDPA-NOTICE-01", title="t", source_page=2, check_type="automated",
                check="c", severity="high", source_quote="must publish a privacy notice")
    return {**base, **kw}


def test_accepts_whitespace_normalised_quote():
    acc, rej = validate([rec()], PAGES, set())
    assert len(acc) == 1 and not rej


@pytest.mark.parametrize("kw,word", [
    (dict(source_quote="made up"), "verbatim"),
    (dict(source_page=1), "verbatim"),
    (dict(source_page=9), "range"),
    (dict(id="pdpa-1"), "match"),
    (dict(check_type="auto"), "check_type"),
    (dict(severity="critical"), "severity"),
    (dict(title=5), "title"),
    (dict(source_page="2"), "source_page"),
])
def test_rejects(kw, word):
    acc, rej = validate([rec(**kw)], PAGES, set())
    assert not acc and word in rej[0]["reason"]


def test_duplicate_id_across_calls():
    seen = set()
    validate([rec()], PAGES, seen)
    acc, rej = validate([rec()], PAGES, seen)
    assert not acc and "duplicate" in rej[0]["reason"]


def test_chunk_by_size_keeps_page_ranges():
    pages = ["x" * 4000] * 5  # 1000 tokens each
    cs = chunk_pages(pages, max_tokens=1500)
    assert cs[0].page_start == 1 and cs[-1].page_end == 5 and len(cs) > 1


def test_chunk_by_heading():
    pages = ["1. Notice\n" + "b" * 2000, "b" * 2000, "2. Security\n" + "b" * 2000, "b" * 2000]
    assert [(c.page_start, c.page_end) for c in chunk_pages(pages)] == [(1, 2), (3, 4)]


def test_retry_once_then_fail():
    replies = iter(["nope", '```json\n[{"a":1}]\n```'])
    assert extract(lambda s, u: next(replies), "p", "t") == [{"a": 1}]
    with pytest.raises(ValueError):
        extract(lambda s, u: "nope", "p", "t")
    with pytest.raises(ValueError):
        parse_json_array('{"a":1}')


def test_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "extract_pages", lambda p: PAGES)
    good, bad = rec(), rec(id="PDPA-BAD-01", source_quote="invented")
    monkeypatch.setattr(cli, "make_call", lambda: (lambda s, u: __import__("json").dumps([good, bad])))
    cli.main(["x.pdf", "--source-doc", "PDPA 2010", "--out", str(tmp_path)])
    acc = yaml.safe_load((tmp_path / "pdpa-2010.yaml").read_text())
    rej = yaml.safe_load((tmp_path / "pdpa-2010.rejected.yaml").read_text())
    assert acc[0]["needs_review"] is True and acc[0]["source_doc"] == "PDPA 2010"
    assert list(acc[0])[:3] == ["id", "title", "source_doc"]
    assert len(acc) == 1 and "verbatim" in rej[0]["reason"]
