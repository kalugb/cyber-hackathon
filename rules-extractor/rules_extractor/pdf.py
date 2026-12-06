import shutil
import subprocess


def _pdftotext(path: str) -> list[str]:
    out = subprocess.run(
        ["pdftotext", "-layout", path, "-"], capture_output=True, check=True, timeout=300
    ).stdout.decode("utf-8", errors="replace")
    pages = out.split("\f")
    if pages and not pages[-1].strip():
        pages.pop()  # pdftotext ends output with a form feed
    return pages


def _pypdf(path: str) -> list[str]:
    from pypdf import PdfReader

    return [p.extract_text() or "" for p in PdfReader(path).pages]


def extract_pages(path: str) -> list[str]:
    """Page texts; index 0 is page 1."""
    pages = []
    if shutil.which("pdftotext"):
        try:
            pages = _pdftotext(path)
        except (subprocess.SubprocessError, OSError):
            pages = []
    if not any(p.strip() for p in pages):
        pages = _pypdf(path)
    if not any(p.strip() for p in pages):
        raise ValueError(f"no extractable text in {path} (scanned PDF? OCR is not supported)")
    return pages
