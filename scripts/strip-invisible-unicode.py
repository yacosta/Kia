#!/usr/bin/env python3
"""Strip invisible / zero-width / bidirectional-control Unicode from text.

These are the characters that get silently injected into text and code —
zero-width spaces, word joiners, soft hyphens, bidirectional overrides, and
Unicode "tag" characters used to hide data. They are invisible on screen but
can break code, corrupt diffs, defeat search, or smuggle hidden content.

Pure Python standard library. No third-party packages. It fetches a URL only
when you pass one (via urllib); with files or stdin it does no network I/O.
Read it before you trust it: everything it does is in this file.

Scope: this detects the invisible-Unicode *text* class of marks only. It does
NOT detect image watermarks, statistical text watermarks (SynthID-Text and
similar, which live in word choice, not special characters), or C2PA/Content
Credentials metadata.

Usage
-----
    # Report what's present, change nothing (exit 1 if anything is found):
    python3 scripts/strip-invisible-unicode.py --check path/to/file.md

    # Scan a live web page (fetched as raw bytes, then scanned):
    python3 scripts/strip-invisible-unicode.py --check https://example.com

    # Clean to a sibling file (path/to/file.cleaned.md), print a report:
    python3 scripts/strip-invisible-unicode.py path/to/file.md

    # Clean in place:
    python3 scripts/strip-invisible-unicode.py --in-place path/to/file.md

    # Read from stdin, write cleaned text to stdout (report goes to stderr):
    pbpaste | python3 scripts/strip-invisible-unicode.py -

    # Several files at once, edited in place:
    python3 scripts/strip-invisible-unicode.py --in-place src/*.py docs/*.md

A web scan reads the raw HTML, so it flags invisible characters anywhere in the
markup (visible text, attributes, inline scripts). It does not crawl, follow
links, or fetch a page's images/assets — one URL is one document.

Options
-------
    --check           Report only; make no changes. Exit 1 if anything found.
    --in-place        Overwrite the input file(s) with the cleaned text.
    --keep-joiners    Preserve U+200C / U+200D (needed for emoji sequences and
                      some scripts such as Persian). Off by default.
    --normalize-spaces
                      Also convert non-breaking and other Unicode spaces
                      (NBSP, narrow NBSP, en/em spaces, ideographic space, ...)
                      to a plain ASCII space. Off by default.
    --remove-variation-selectors
                      Also strip variation selectors (U+FE00-FE0F,
                      U+E0100-E01EF). WARNING: this changes emoji rendering.
                      Off by default.
    -q, --quiet       Suppress the per-character report.

Exit codes
----------
    0   no invisible characters found, or cleaning succeeded
    1   (--check only) invisible characters were found
    2   usage / I/O error

Tab (U+0009), newline (U+000A), and carriage return (U+000D) are ordinary
whitespace and are never touched.
"""

from __future__ import annotations

import argparse
import sys
import unicodedata
import urllib.request

# --- Character classes -------------------------------------------------------
#
# Each entry is a single code point or an inclusive (start, end) range, paired
# with a short human-readable label used in the report. Keeping the data
# explicit (rather than relying on Unicode categories alone) makes the tool's
# behavior auditable and predictable.

# Zero-width and otherwise invisible formatting characters. These are the
# classic "hidden text" injection vectors and are almost never wanted in
# prose or code.
_INVISIBLE = {
    0x00AD: "SOFT HYPHEN",
    0x200B: "ZERO WIDTH SPACE",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
}

# Joiners: legitimate inside emoji sequences and some scripts, but a common
# injection marker in plain text/code. Removed by default; kept with
# --keep-joiners.
_JOINERS = {
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
}

# Bidirectional formatting/override characters. Beyond cosmetics these enable
# "Trojan Source" style attacks where displayed order differs from logical
# order.
_BIDI = {
    0x061C: "ARABIC LETTER MARK",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    (0x202A, 0x202E): "BIDIRECTIONAL EMBEDDING/OVERRIDE",  # LRE RLE PDF LRO RLO
    (0x2066, 0x2069): "BIDIRECTIONAL ISOLATE",             # LRI RLI FSI PDI
}

# Deprecated "tag" characters. Invisible, and used to encode hidden data
# (steganography) that rides along inside ordinary-looking text.
_TAGS = {
    (0xE0000, 0xE007F): "UNICODE TAG CHARACTER",
}

# Non-ASCII space characters. Legitimate in typeset text; off by default
# because collapsing them changes meaning for some users.
_SPACES = {
    0x00A0: "NO-BREAK SPACE",
    0x2007: "FIGURE SPACE",
    0x202F: "NARROW NO-BREAK SPACE",
    0x205F: "MEDIUM MATHEMATICAL SPACE",
    0x3000: "IDEOGRAPHIC SPACE",
    (0x2000, 0x200A): "UNICODE SPACE",  # en quad .. hair space
}

# Variation selectors. Removing them changes emoji/CJK rendering, so opt-in.
_VARIATION_SELECTORS = {
    (0xFE00, 0xFE0F): "VARIATION SELECTOR",
    (0xE0100, 0xE01EF): "VARIATION SELECTOR SUPPLEMENT",
}


def _expand(table: dict) -> dict[int, str]:
    """Flatten a class table (single code points and ranges) to {cp: label}."""
    out: dict[int, str] = {}
    for key, label in table.items():
        if isinstance(key, tuple):
            start, end = key
            for cp in range(start, end + 1):
                out[cp] = label
        else:
            out[key] = label
    return out


def build_removal_map(
    *,
    keep_joiners: bool,
    normalize_spaces: bool,
    remove_variation_selectors: bool,
) -> tuple[dict[int, str], dict[int, str]]:
    """Return (delete_map, replace_with_space_map) for the chosen options.

    delete_map               code points removed entirely
    replace_with_space_map   code points turned into a single ASCII space
    """
    delete: dict[int, str] = {}
    delete.update(_expand(_INVISIBLE))
    delete.update(_expand(_BIDI))
    delete.update(_expand(_TAGS))
    if not keep_joiners:
        delete.update(_expand(_JOINERS))
    if remove_variation_selectors:
        delete.update(_expand(_VARIATION_SELECTORS))

    replace: dict[int, str] = {}
    if normalize_spaces:
        replace.update(_expand(_SPACES))

    return delete, replace


def clean_text(
    text: str,
    delete: dict[int, str],
    replace: dict[int, str],
) -> tuple[str, dict[int, int]]:
    """Return (cleaned_text, counts) where counts maps code point -> occurrences.

    Deleted characters are dropped; replaced characters become a space.
    """
    counts: dict[int, int] = {}
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in delete:
            counts[cp] = counts.get(cp, 0) + 1
            continue
        if cp in replace:
            counts[cp] = counts.get(cp, 0) + 1
            out.append(" ")
            continue
        out.append(ch)
    return "".join(out), counts


def _label_for(cp: int, delete: dict[int, str], replace: dict[int, str]) -> str:
    label = delete.get(cp) or replace.get(cp) or ""
    try:
        official = unicodedata.name(chr(cp))
    except ValueError:
        official = ""
    name = official or label or "UNKNOWN"
    suffix = " -> space" if cp in replace else ""
    return f"{name}{suffix}"


def format_report(
    counts: dict[int, int],
    delete: dict[int, str],
    replace: dict[int, str],
) -> str:
    if not counts:
        return "clean: no invisible or control characters found"
    total = sum(counts.values())
    lines = [f"found {total} character(s) across {len(counts)} code point(s):"]
    for cp in sorted(counts):
        lines.append(
            f"  U+{cp:04X}  x{counts[cp]:<5} {_label_for(cp, delete, replace)}"
        )
    return "\n".join(lines)


def _out_path(path: str) -> str:
    if "." in path.rsplit("/", 1)[-1]:
        base, ext = path.rsplit(".", 1)
        return f"{base}.cleaned.{ext}"
    return f"{path}.cleaned"


_URL_SCHEMES = ("http://", "https://", "file://")


def _is_url(arg: str) -> bool:
    return arg.startswith(_URL_SCHEMES)


def _fetch_url(url: str) -> str:
    """Fetch a URL and return its raw body decoded as UTF-8.

    Uses urllib, which honors HTTP(S)_PROXY environment variables. Bytes are
    decoded with surrogateescape so no byte is lost or altered before scanning.
    """
    req = urllib.request.Request(
        url, headers={"User-Agent": "strip-invisible-unicode/1.0"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310
        return resp.read().decode("utf-8", errors="surrogateescape")


def process_stream(args, delete, replace) -> int:
    raw = sys.stdin.buffer.read().decode("utf-8", errors="surrogateescape")
    cleaned, counts = clean_text(raw, delete, replace)
    if not args.quiet:
        print(format_report(counts, delete, replace), file=sys.stderr)
    if args.check:
        return 1 if counts else 0
    sys.stdout.buffer.write(cleaned.encode("utf-8", errors="surrogateescape"))
    return 0


def process_url(url: str, args, delete, replace, show_header: bool) -> int:
    try:
        raw = _fetch_url(url)
    except Exception as exc:  # noqa: BLE001 - report any fetch failure and move on
        print(f"error: cannot fetch {url}: {exc}", file=sys.stderr)
        return 2

    cleaned, counts = clean_text(raw, delete, replace)

    if not args.quiet:
        if show_header:
            print(f"== {url} ==", file=sys.stderr)
        print(format_report(counts, delete, replace), file=sys.stderr)

    if args.check:
        return 1 if counts else 0

    # A URL is read-only: emit the cleaned text to stdout (never write remotely).
    sys.stdout.buffer.write(cleaned.encode("utf-8", errors="surrogateescape"))
    return 0


def process_file(path: str, args, delete, replace, show_header: bool) -> int:
    try:
        with open(path, "r", encoding="utf-8", errors="surrogateescape") as fh:
            raw = fh.read()
    except OSError as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return 2

    cleaned, counts = clean_text(raw, delete, replace)

    if not args.quiet:
        if show_header:
            print(f"== {path} ==", file=sys.stderr)
        print(format_report(counts, delete, replace), file=sys.stderr)

    if args.check:
        return 1 if counts else 0

    if not counts:
        return 0  # nothing to write

    dest = path if args.in_place else _out_path(path)
    try:
        with open(dest, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write(cleaned)
    except OSError as exc:
        print(f"error: cannot write {dest}: {exc}", file=sys.stderr)
        return 2
    if not args.quiet:
        print(f"wrote {dest}", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        description="Strip invisible / zero-width / bidi-control Unicode from text.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("paths", nargs="+",
                   help="file(s) or URL(s) to process, or - for stdin")
    p.add_argument("--check", action="store_true",
                   help="report only; exit 1 if anything is found")
    p.add_argument("--in-place", action="store_true",
                   help="overwrite the input file(s)")
    p.add_argument("--keep-joiners", action="store_true",
                   help="preserve U+200C/U+200D (emoji, Persian, etc.)")
    p.add_argument("--normalize-spaces", action="store_true",
                   help="convert NBSP and other Unicode spaces to ASCII space")
    p.add_argument("--remove-variation-selectors", action="store_true",
                   help="also strip variation selectors (changes emoji rendering)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="suppress the per-character report")
    args = p.parse_args(argv)

    if args.check and args.in_place:
        print("error: --check and --in-place are mutually exclusive", file=sys.stderr)
        return 2

    delete, replace = build_removal_map(
        keep_joiners=args.keep_joiners,
        normalize_spaces=args.normalize_spaces,
        remove_variation_selectors=args.remove_variation_selectors,
    )

    if args.paths == ["-"]:
        return process_stream(args, delete, replace)

    if "-" in args.paths:
        print("error: cannot mix stdin (-) with file paths", file=sys.stderr)
        return 2

    if args.in_place and any(_is_url(a) for a in args.paths):
        print("error: --in-place cannot be used with a URL (read-only source)",
              file=sys.stderr)
        return 2

    worst = 0
    show_header = len(args.paths) > 1
    for arg in args.paths:
        if _is_url(arg):
            rc = process_url(arg, args, delete, replace, show_header)
        else:
            rc = process_file(arg, args, delete, replace, show_header)
        worst = max(worst, rc)
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
