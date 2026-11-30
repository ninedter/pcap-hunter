"""Validate relative file links and heading anchors across Markdown documentation."""

from __future__ import annotations

import argparse
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT_FILES = ("README.md", "CHANGELOG.md")

_FENCE_RE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_HEADING_RE = re.compile(r"^[ \t]{0,3}(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
_HTML_ANCHOR_RE = re.compile(r"""<[^>]+?\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_REF_DEF_RE = re.compile(r"""^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(?:\n[ \t]*)?(<[^>]+>|[^\s]+)""", re.MULTILINE)
_MD_LINK_IN_HEADING_RE = re.compile(r"!?\[([^\]]*)\]\([^)]*\)")
_HTML_TAG_RE = re.compile(r"<[^>]+>")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


@dataclass(frozen=True)
class BrokenLink:
    """A broken relative Markdown link or anchor."""

    source: Path
    line: int
    target: str
    reason: str


def _blank_preserving_newlines(text: str) -> str:
    """Replace every non-newline character with a space so line numbers remain exact."""
    return "".join("\n" if ch == "\n" else " " for ch in text)


def _strip_heading_markup(heading: str) -> str:
    """Remove Markdown formatting wrappers from heading text before slugifying."""
    text = _MD_LINK_IN_HEADING_RE.sub(r"\1", heading)
    text = _HTML_TAG_RE.sub("", text)
    text = text.replace("`", "")
    text = re.sub(r"(?<!\w)[*_~]+|[*_~]+(?!\w)", "", text)
    return text.strip()


def github_slugify(heading: str) -> str:
    """Convert a Markdown heading to its GitHub-compatible anchor slug."""
    cleaned = _strip_heading_markup(heading).lower()
    out: list[str] = []
    for ch in cleaned:
        if ch == " ":
            out.append("-")
        elif ch in {"-", "_"}:
            out.append(ch)
        else:
            cat = unicodedata.category(ch)
            if cat[0] in {"L", "N", "M"}:
                out.append(ch)
    return "".join(out)


def _mask_fenced_blocks(markdown: str) -> str:
    """Mask fenced code blocks with spaces while preserving line structure."""
    in_fence = False
    fence_char = ""
    fence_len = 0
    out_lines: list[str] = []

    for line in markdown.splitlines(keepends=True):
        stripped_end = line.rstrip("\r\n")
        match = _FENCE_RE.match(stripped_end)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                out_lines.append(_blank_preserving_newlines(line))
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and stripped_end[match.end() :].strip() == "":
                in_fence = False
                fence_char = ""
                fence_len = 0
                out_lines.append(_blank_preserving_newlines(line))
                continue
        if in_fence:
            out_lines.append(_blank_preserving_newlines(line))
        else:
            out_lines.append(line)

    return "".join(out_lines)


def _mask_inline_code_spans(text: str) -> str:
    """Mask Markdown backtick code spans with spaces while preserving newlines."""
    chars = list(text)
    n = len(chars)
    i = 0
    while i < n:
        if chars[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if chars[i] == "`":
            run_start = i
            while i < n and chars[i] == "`":
                i += 1
            tick_len = i - run_start
            # Find matching closing run of exact length tick_len
            j = i
            close_end = -1
            while j < n:
                if chars[j] == "`":
                    c_start = j
                    while j < n and chars[j] == "`":
                        j += 1
                    if j - c_start == tick_len:
                        close_end = j
                        break
                else:
                    j += 1
            if close_end != -1:
                for k in range(run_start, close_end):
                    if chars[k] != "\n":
                        chars[k] = " "
                i = close_end
            continue
        i += 1
    return "".join(chars)


def _mask_non_prose(markdown: str) -> str:
    """Mask fenced blocks, inline code spans, and HTML comments while preserving newlines."""
    masked = _mask_fenced_blocks(markdown)
    masked = _mask_inline_code_spans(masked)
    masked = _HTML_COMMENT_RE.sub(lambda m: _blank_preserving_newlines(m.group(0)), masked)
    return masked


def extract_anchors(markdown: str) -> set[str]:
    """Extract GitHub heading slugs and explicit HTML id/name anchors outside code and comments."""
    anchors: set[str] = set()
    counts: dict[str, int] = {}

    # Headings keep inline code text (e.g. ### `POST /api/v1/pcaps`), so scan after
    # masking fenced blocks and HTML comments only.
    no_fences = _HTML_COMMENT_RE.sub(lambda m: _blank_preserving_newlines(m.group(0)), _mask_fenced_blocks(markdown))
    for line in no_fences.splitlines():
        heading_match = _HEADING_RE.match(line)
        if heading_match:
            base = github_slugify(heading_match.group(2))
            if base:
                seen = counts.get(base, 0)
                slug = base if seen == 0 else f"{base}-{seen}"
                counts[base] = seen + 1
                anchors.add(slug)

    # HTML anchors must NOT come from inline code, fenced blocks, or HTML comments.
    prose_only = _mask_non_prose(markdown)
    for html_match in _HTML_ANCHOR_RE.finditer(prose_only):
        anchors.add(html_match.group(1).strip())

    return anchors


def _parse_link_destination(text: str, open_paren_idx: int) -> tuple[str, int] | None:
    """Parse a Markdown inline link destination starting at '(' (including across newlines)."""
    n = len(text)
    i = open_paren_idx + 1
    while i < n and text[i] in " \t\r\n":
        i += 1
    if i >= n:
        return None

    if text[i] == "<":
        end_angle = text.find(">", i + 1)
        if end_angle == -1 or "\n" in text[i + 1 : end_angle]:
            return None
        target = text[i + 1 : end_angle].strip()
        j = end_angle + 1
    else:
        start = i
        depth = 0
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            elif ch in " \t\r\n":
                break
            i += 1
        target = text[start:i].strip()
        j = i

    while j < n and text[j] in " \t\r\n":
        j += 1

    # Skip an optional quoted title ("..." or '...') before the closing ')'
    if j < n and text[j] in {'"', "'"}:
        quote = text[j]
        j += 1
        while j < n:
            if text[j] == "\\" and j + 1 < n:
                j += 2
                continue
            if text[j] == quote:
                j += 1
                break
            j += 1
        while j < n and text[j] in " \t\r\n":
            j += 1

    if j < n and text[j] == ")" and target:
        return target, j
    return None


def _extract_inline_links(text: str) -> list[tuple[int, str]]:
    """Extract all inline Markdown link/image destinations with 1-based line numbers."""
    links: list[tuple[int, str]] = []
    bracket_stack: list[int] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        # A blank line ends a paragraph, so unclosed '[' brackets never cross paragraphs.
        if ch == "\n" and i + 1 < n and text[i + 1] == "\n":
            bracket_stack.clear()
            i += 2
            continue
        if ch == "[":
            bracket_stack.append(i)
            i += 1
            continue
        if ch == "]" and bracket_stack:
            bracket_stack.pop()
            if i + 1 < n and text[i + 1] == "(":
                parsed = _parse_link_destination(text, i + 1)
                if parsed is not None:
                    target, close_idx = parsed
                    line_no = text.count("\n", 0, i) + 1
                    links.append((line_no, target))
                    i = close_idx + 1
                    continue
        i += 1
    return links


def extract_links(markdown: str) -> list[tuple[int, str]]:
    """Extract (line_no, raw_target) pairs for inline and reference Markdown links."""
    prose = _mask_non_prose(markdown)
    links: list[tuple[int, str]] = []

    for ref_match in _REF_DEF_RE.finditer(prose):
        target = ref_match.group(2).strip()
        if target.startswith("<") and target.endswith(">"):
            target = target[1:-1].strip()
        line_no = prose.count("\n", 0, ref_match.start()) + 1
        links.append((line_no, target))

    links.extend(_extract_inline_links(prose))
    links.sort(key=lambda item: item[0])
    return links


def _is_external(target: str) -> bool:
    """Return True if target uses an external URI scheme or protocol-relative URL."""
    return bool(_SCHEME_RE.match(target)) or target.startswith("//")


def collect_doc_files(repo_root: Path, *, include_reviews: bool = False) -> list[Path]:
    """Return all Markdown files checked for relative links under repo_root."""
    root = repo_root.resolve()
    files: list[Path] = []
    for name in DEFAULT_ROOT_FILES:
        candidate = root / name
        if candidate.is_file():
            files.append(candidate)

    docs_dir = root / "docs"
    if docs_dir.is_dir():
        excluded = [(docs_dir / "superpowers").resolve()]
        if not include_reviews:
            excluded.append((docs_dir / "reviews").resolve())
        for path in sorted(docs_dir.rglob("*.md")):
            resolved = path.resolve()
            if any(resolved == ex or ex in resolved.parents for ex in excluded):
                continue
            files.append(resolved)

    return files


def check_repository(repo_root: Path = REPO_ROOT, *, include_reviews: bool = False) -> list[BrokenLink]:
    """Verify every relative file link and Markdown anchor in repository docs."""
    root = repo_root.resolve()
    doc_files = collect_doc_files(root, include_reviews=include_reviews)
    anchor_cache: dict[Path, set[str]] = {}

    def _anchors_for(md_path: Path) -> set[str]:
        if md_path not in anchor_cache:
            anchor_cache[md_path] = extract_anchors(md_path.read_text(encoding="utf-8"))
        return anchor_cache[md_path]

    broken: list[BrokenLink] = []
    for source in doc_files:
        text = source.read_text(encoding="utf-8")
        anchor_cache[source] = extract_anchors(text)

        for line_no, raw_target in extract_links(text):
            if not raw_target or _is_external(raw_target):
                continue

            path_part, _, fragment = raw_target.partition("#")
            path_part = unquote(path_part.split("?", 1)[0]).strip()
            anchor = unquote(fragment).strip()

            if not path_part:
                if anchor and anchor not in _anchors_for(source):
                    broken.append(BrokenLink(source, line_no, raw_target, f"missing anchor #{anchor}"))
                continue

            if path_part.startswith("/"):
                resolved_target = (root / path_part.lstrip("/")).resolve()
            else:
                resolved_target = (source.parent / path_part).resolve()

            try:
                resolved_target.relative_to(root)
            except ValueError:
                broken.append(BrokenLink(source, line_no, raw_target, "target escapes repository root"))
                continue

            if not resolved_target.exists():
                broken.append(BrokenLink(source, line_no, raw_target, "target path does not exist"))
                continue

            if (
                anchor
                and resolved_target.is_file()
                and resolved_target.suffix.lower() == ".md"
                and anchor not in _anchors_for(resolved_target)
            ):
                broken.append(
                    BrokenLink(
                        source,
                        line_no,
                        raw_target,
                        f"missing anchor #{anchor} in {resolved_target.relative_to(root)}",
                    )
                )

    return broken


def format_broken_link(item: BrokenLink, repo_root: Path = REPO_ROOT) -> str:
    """Format a BrokenLink for terminal/CI output."""
    root = repo_root.resolve()
    try:
        rel = item.source.resolve().relative_to(root)
    except ValueError:
        rel = item.source
    return f"{rel}:{item.line}: [{item.target}] — {item.reason}"


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; exits 1 if no docs are found or any relative link is broken."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root directory")
    parser.add_argument("--include-reviews", action="store_true", help="also check docs/reviews/")
    args = parser.parse_args(argv)

    doc_files = collect_doc_files(args.root, include_reviews=args.include_reviews)
    if not doc_files:
        sys.stderr.write(f"error: no Markdown documentation files found under {args.root}\n")
        return 1

    broken = check_repository(args.root, include_reviews=args.include_reviews)
    if broken:
        for item in broken:
            sys.stderr.write(format_broken_link(item, args.root) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
