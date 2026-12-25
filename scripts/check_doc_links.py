#!/usr/bin/env python3
"""Check that the citations in durable files still resolve.

AGENTS.md makes reference/ the cited source of truth: code comments, the
README and the reference documents themselves point into it by path
(`reference/protocol.md`), by bare name (`protocol.md`), and by section
(`protocol.md "Transport"`). Nothing else notices when a document is renamed
or a heading reworded, so a citation can go on pointing at nothing. This
checks, over every Git-visible UTF-8 text file outside the transient folder:

  1. every path into reference/, docs/, src/, scripts/, reporters/ or sender/
     names a file or directory that exists (a path led by `../` is read from
     the citing file's own directory; a glob is skipped);
  2. every bare markdown file name in src/, reference/, docs/ or scripts/ is
     a document at the root or in reference/ or docs/;
  3. every section cited as a document name followed by one or more quoted
     headings is a heading of that document, compared with backticks
     removed and whitespace folded.

The transient folder itself is not checked: it carries no truth guarantee.
AGENTS.md and CLAUDE.md are checked for paths only, since they name the
standing document layout, documents this project does not have, in the
abstract.
Files containing NUL bytes are treated as binary and skipped.
brokkr.toml is skipped: its lint rules spell the paths they forbid.

That nothing durable cites the transient folder is a textlint in
brokkr.toml, not a check here.

Prints "document conventions ok" as its last line only when every
check is clean.
"""

import functools
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TRANSIENT = "notes"
SKIPPED = {"brokkr.toml"}
PATHS_ONLY = {"AGENTS.md", "CLAUDE.md"}
BARE_NAME_DIRS = ("src", "reference", "docs", "scripts")
DOC_DIRS = ("", "reference", "docs")

# Not inside a longer path (sender/src/... is not src/...), but after a
# `../` lead, which resolve() reads.
PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_-]/)\b(?:reference|docs|src|scripts|reporters|sender)/[A-Za-z0-9_.*-]+(?:/[A-Za-z0-9_.*-]+)*"
)
LEAD_RE = re.compile(r"(?:\.\./)+$")
BARE_RE = re.compile(r"(?<![\w/.-])([A-Za-z0-9_-]+\.md)\b")
QUOTED_HEADING = r'"[^"\n]+(?:\n[^"\n]+)*"'
SECTION_RE = re.compile(
    r"(?<![\w-])([A-Za-z0-9_./-]*?[A-Za-z0-9_-]+\.md)`?,?\s+"
    rf'({QUOTED_HEADING}(?:(?:,\s*(?:and\s+)?|\s+and\s+){QUOTED_HEADING})*)'
)
QUOTED_HEADING_RE = re.compile(QUOTED_HEADING)
HEADING_RE = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")


def files():
    out = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    for name in sorted(n for n in out.stdout.split("\0") if n):
        rel = pathlib.PurePosixPath(name)
        if name in SKIPPED or rel.parts[0] == TRANSIENT:
            continue
        path = ROOT / name
        # A deletion not yet staged is still in the index.
        if path.is_file():
            yield rel, path


def resolve(rel, prefix, target):
    """The repository path `target` names, given the text before it."""
    lead = LEAD_RE.search(prefix)
    if lead is None:
        return target
    joined = os.path.normpath(os.path.join(ROOT, rel.parent, lead.group(0) + target))
    if os.path.commonpath([joined, str(ROOT)]) != str(ROOT):
        return None
    return pathlib.Path(joined).relative_to(ROOT).as_posix()


def document(name):
    """The repository path of a cited document, or None."""
    if "/" in name:
        return name if (ROOT / name).is_file() else None
    for directory in DOC_DIRS:
        candidate = f"{directory}/{name}" if directory else name
        if (ROOT / candidate).is_file():
            return candidate
    return None


def normalize(heading):
    return " ".join(heading.replace("`", "").split())


@functools.cache
def headings(doc):
    found = set()
    fenced = False
    for line in (ROOT / doc).read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
            continue
        match = None if fenced else HEADING_RE.match(line)
        if match:
            found.add(normalize(match.group(1)))
    return found


def main():
    dangling = []
    unknown_docs = []
    unknown_sections = []
    scanned = 0
    for rel, path in files():
        data = path.read_bytes()
        if b"\0" in data:
            continue
        try:
            lines = data.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        scanned += 1
        relstr = rel.as_posix()
        paths_only = relstr in PATHS_ONLY
        for num, line in enumerate(lines, 1):
            for match in PATH_RE.finditer(line):
                prefix = line[: match.start()]
                token = prefix.rsplit(maxsplit=1)
                if token and "://" in token[-1]:
                    continue
                target = match.group(0).rstrip(".,;:)")
                if "*" in target:
                    continue
                target = resolve(rel, prefix, target)
                if target is not None and not (ROOT / target).exists():
                    dangling.append(f"{relstr}:{num}: {target}")
            if paths_only:
                continue
            if rel.parts[0] in BARE_NAME_DIRS:
                for match in BARE_RE.finditer(line):
                    if document(match.group(1)) is None:
                        unknown_docs.append(f"{relstr}:{num}: {match.group(1)}")
        if paths_only:
            continue
        content = "\n".join(lines)
        if rel.suffix == ".rs":
            content = re.sub(r"(?m)^[ \t]*//[/!]?[ \t]*", "", content)
        for match in SECTION_RE.finditer(content):
            num = content.count("\n", 0, match.start()) + 1
            name = match.group(1).lstrip("./")
            doc = document(name)
            if doc is None:
                unknown_docs.append(f"{relstr}:{num}: {name}")
                continue
            for quoted in QUOTED_HEADING_RE.finditer(match.group(2)):
                section = normalize(quoted.group(0)[1:-1])
                if section not in headings(doc):
                    unknown_sections.append(f'{relstr}:{num}: {doc} "{section}"')

    if scanned == 0:
        print("no files scanned; a pass over nothing is not a pass")
        return 1
    rows = (
        ("dangling paths", dangling),
        ("unknown documents", unknown_docs),
        ("unknown sections", unknown_sections),
    )
    for label, found in rows:
        if found:
            print(f"== {label}: {len(found)}")
            for row in found:
                print(f"   {row}")
    if dangling or unknown_docs or unknown_sections:
        print("document conventions failed")
        return 1
    print("document conventions ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
