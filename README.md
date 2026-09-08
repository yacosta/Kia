# Kia

## Utilities

### `scripts/strip-invisible-unicode.py`

Removes invisible / zero-width / bidirectional-control Unicode characters from
text and code — the characters (zero-width spaces, word joiners, soft hyphens,
bidi overrides, Unicode tag characters) that get silently injected into text,
where they can break code, corrupt diffs, defeat search, or hide content.

Standard-library Python only — no third-party packages, no network access.

```bash
# Report what's present, change nothing (exit 1 if anything is found):
python3 scripts/strip-invisible-unicode.py --check path/to/file.md

# Scan a live web page (fetched as raw bytes, then scanned):
python3 scripts/strip-invisible-unicode.py --check https://example.com

# Clean to a sibling file (path/to/file.cleaned.md):
python3 scripts/strip-invisible-unicode.py path/to/file.md

# Clean in place:
python3 scripts/strip-invisible-unicode.py --in-place path/to/file.md

# Read from stdin, write cleaned text to stdout:
pbpaste | python3 scripts/strip-invisible-unicode.py -
```

**Scope:** this detects the invisible-Unicode *text* class of marks only. It does
not detect image watermarks, statistical text watermarks (SynthID-Text and
similar, which live in word choice rather than special characters), or
C2PA/Content Credentials metadata. A web scan reads raw HTML and does not crawl,
follow links, or fetch a page's images.

Run `python3 scripts/strip-invisible-unicode.py --help` for all options
(`--keep-joiners`, `--normalize-spaces`, `--remove-variation-selectors`).
