"""Tests for the Markdown relative-link and anchor checker."""

from __future__ import annotations

from pathlib import Path

from scripts import check_doc_links as checker


def test_github_slugify_matches_english_punctuation_and_cjk():
    assert checker.github_slugify("Getting Started") == "getting-started"
    assert checker.github_slugify("Admin & Key Management") == "admin--key-management"
    assert checker.github_slugify("MITRE ATT&CK Analysis") == "mitre-attck-analysis"
    assert checker.github_slugify("Option A — Docker (recommended)") == "option-a--docker-recommended"
    assert checker.github_slugify("[3.1.0] - 2026-10-31") == "310---2026-10-31"
    assert checker.github_slugify("安裝") == "安裝"
    assert checker.github_slugify("LLM 訂閱模式") == "llm-訂閱模式"
    assert checker.github_slugify("`GET /healthz` — Health Check") == "get-healthz--health-check"


def test_extract_anchors_tracks_duplicate_headings_and_html_ids():
    markdown = (
        "# Title\n\n"
        "## Overview\n\n"
        "## Overview\n\n"
        "```markdown\n"
        "## Ignored Inside Fence\n"
        "```\n\n"
        '<a id="custom-anchor"></a>\n'
        '<a name="legacy-anchor"></a>\n'
        "### `POST /api/v1/pcaps`\n"
    )
    anchors = checker.extract_anchors(markdown)

    assert "title" in anchors
    assert "overview" in anchors
    assert "overview-1" in anchors
    assert "ignored-inside-fence" not in anchors
    assert "custom-anchor" in anchors
    assert "legacy-anchor" in anchors
    assert "post-apiv1pcaps" in anchors


def test_check_repository_accepts_valid_links_and_ignores_code_and_external(tmp_path: Path):
    (tmp_path / "docs" / "images").mkdir(parents=True)
    (tmp_path / "docs" / "images" / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (tmp_path / "docs" / "guide.md").write_text(
        "# Guide\n\n"
        "## 安裝\n\n"
        "### LLM 訂閱模式\n\n"
        "See [README](../README.md#overview) and ![shot](images/shot.png).\n"
        "Reference: [ref-link]\n\n"
        "[ref-link]: ../README.md#overview\n",
        encoding="utf-8",
    )
    (tmp_path / "README.md").write_text(
        "# Project\n\n"
        "## Overview\n\n"
        '- [Guide](docs/guide.md#安裝 "Install guide")\n'
        "- [Sub](docs/guide.md#llm-訂閱模式)\n"
        "- [External](https://example.com/nope)\n"
        "- [Mail](mailto:sec@example.com)\n"
        "- Inline code `[missing](does-not-exist.md)` ignored\n\n"
        "```md\n"
        "[fenced](also-missing.md#nope)\n"
        "```\n\n"
        "~~~\n"
        "[tilde-fenced](still-missing.md)\n"
        "~~~\n",
        encoding="utf-8",
    )

    broken = checker.check_repository(tmp_path)
    assert broken == []


def test_check_repository_reports_missing_file_missing_anchor_and_repo_escape(tmp_path: Path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "target.md").write_text("# Target\n\n## Present\n", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "# Home\n\n"
        "[![Badge](https://img.shields.io/badge/v-1-blue.svg)](docs/missing-badge.md)\n"
        "- [Missing file](docs/nope.md)\n"
        "- [Missing anchor](docs/target.md#missing-section)\n"
        "- [Same file bad](#nonexistent)\n"
        "- [Escape](../../etc/passwd)\n"
        "- [Ref bad][badref]\n\n"
        "[badref]: docs/missing-ref.md\n",
        encoding="utf-8",
    )

    broken = checker.check_repository(tmp_path)
    targets = {item.target for item in broken}

    assert targets == {
        "docs/missing-badge.md",
        "docs/nope.md",
        "docs/target.md#missing-section",
        "#nonexistent",
        "../../etc/passwd",
        "docs/missing-ref.md",
    }
    assert all(isinstance(item, checker.BrokenLink) for item in broken)
    assert all(item.line > 0 for item in broken)


def test_cli_main_returns_nonzero_on_broken_links(tmp_path: Path, capsys):
    (tmp_path / "README.md").write_text("# Good\n\nSee [self](#good).\n", encoding="utf-8")
    assert checker.main(["--root", str(tmp_path)]) == 0

    (tmp_path / "README.md").write_text("# Broken\n\nSee [missing](missing.md).\n", encoding="utf-8")
    assert checker.main(["--root", str(tmp_path)]) == 1
    assert "missing.md" in capsys.readouterr().err


def test_empty_repository_fails_instead_of_passing_vacuously(tmp_path: Path, capsys):
    assert checker.collect_doc_files(tmp_path) == []
    assert checker.main(["--root", str(tmp_path)]) == 1
    assert "no markdown" in capsys.readouterr().err.lower()


def test_multiline_destinations_and_nested_badges_are_checked(tmp_path: Path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "target.md").write_text("# Target\n\n## Present\n", encoding="utf-8")
    (tmp_path / "README.md").write_text(
        "# Home\n\n"
        "[Missing](\nmissing.md)\n\n"
        "[![Badge](https://img.shields.io/badge/v-1-blue.svg)](\ndocs/missing-badge.md)\n\n"
        "[Multi-line\nlabel](docs/missing-label.md)\n\n"
        "[Valid](\ndocs/target.md#present)\n",
        encoding="utf-8",
    )

    broken = checker.check_repository(tmp_path)
    targets = {item.target for item in broken}

    assert targets == {
        "missing.md",
        "docs/missing-badge.md",
        "docs/missing-label.md",
    }


def test_html_anchors_inside_inline_code_fences_and_comments_are_ignored(tmp_path: Path):
    (tmp_path / "README.md").write_text(
        "# Home\n\n"
        'Inline code example: `<a id="安裝"></a>` and `<a name="inline-name"></a>`.\n\n'
        "```html\n"
        '<a id="fenced-id"></a>\n'
        "```\n\n"
        '<!-- <a id="commented-id"></a> -->\n'
        '<!--\n<a id="multiline-comment-id"></a>\n-->\n\n'
        '<a id="real-anchor"></a>\n\n'
        "- [CJK fake](#安裝)\n"
        "- [Inline name fake](#inline-name)\n"
        "- [Fenced fake](#fenced-id)\n"
        "- [Comment fake](#commented-id)\n"
        "- [Multiline comment fake](#multiline-comment-id)\n"
        "- [Real ok](#real-anchor)\n",
        encoding="utf-8",
    )

    broken = checker.check_repository(tmp_path)
    targets = {item.target for item in broken}

    assert targets == {
        "#安裝",
        "#inline-name",
        "#fenced-id",
        "#commented-id",
        "#multiline-comment-id",
    }


def test_repository_documentation_has_no_broken_links():
    doc_files = checker.collect_doc_files(checker.REPO_ROOT)
    rel_paths = {path.relative_to(checker.REPO_ROOT).as_posix() for path in doc_files}
    assert {
        "README.md",
        "CHANGELOG.md",
        "docs/API.md",
        "docs/en/workbench-manual.md",
        "docs/zh-TW/workbench-manual.md",
        "docs/zh-TW/README.md",
    }.issubset(rel_paths)

    broken = checker.check_repository(checker.REPO_ROOT)
    assert broken == [], "\n".join(checker.format_broken_link(item, checker.REPO_ROOT) for item in broken)


def test_scratch_docs_are_excluded_even_when_reviews_are_included(tmp_path: Path):
    scratch = tmp_path / "docs" / "superpowers" / "plans"
    scratch.mkdir(parents=True)
    (scratch / "plan.md").write_text("[Scratch link](missing.md)\n", encoding="utf-8")
    reviews = tmp_path / "docs" / "reviews"
    reviews.mkdir()
    (reviews / "review.md").write_text("[Review link](missing.md)\n", encoding="utf-8")

    assert checker.check_repository(tmp_path) == []
    assert [link.source for link in checker.check_repository(tmp_path, include_reviews=True)] == [reviews / "review.md"]


def test_docker_test_stage_and_dockerignore_expose_doc_and_openapi_inputs():
    dockerignore_lines = [
        line.strip()
        for line in (checker.REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert "docs/" not in dockerignore_lines
    assert "!docs/**/*.md" in dockerignore_lines
    assert dockerignore_lines.index("docs/superpowers/**") > dockerignore_lines.index("!docs/**/*.md")
    assert "!docs/api/openapi.json" in dockerignore_lines
    assert "!docs/api/ui-openapi.json" in dockerignore_lines
    assert "!docs/images/workbench-v3/*.png" in dockerignore_lines

    dockerfile = (checker.REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    _, _, test_stage = dockerfile.partition("FROM runtime AS test")
    assert "README.md" in test_stage
    assert "CHANGELOG.md" in test_stage
    assert "LICENSE" in test_stage
    assert "docs/" in test_stage
