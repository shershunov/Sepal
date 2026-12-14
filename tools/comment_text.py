"""Writes the comments of the source files as text files for the STE check.

Usage: python -I tools/comment_text.py OUT_DIR FILE...

Each output file has the path of its source file plus ".md". A line of a comment keeps its text
and its line number. Each other line is empty, so a block of comments is one paragraph. The
checker then gives the line numbers of the source file. Code examples in comments stay out.
"""
import pathlib
import re
import sys

COMMENT = re.compile(r"^\s*(//[/!]?|#)\s?(.*)$")


def comment_lines(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    shell = path.suffix in {".sh", ".toml"} or path.name == "justfile"
    out = []
    in_code = False
    for line in lines:
        match = COMMENT.match(line)
        marker = match.group(1) if match else ""
        if not match or (marker == "#" and not shell) or (marker != "#" and shell):
            out.append("")
            continue
        text = match.group(2).rstrip()
        if line.lstrip().startswith("#!") or text.startswith("SAFETY:"):
            out.append("")
            continue
        if text.startswith("```"):
            in_code = not in_code
            out.append("")
            continue
        out.append("" if in_code else text)
    return out


def main():
    out_dir = pathlib.Path(sys.argv[1])
    for name in sys.argv[2:]:
        source = pathlib.Path(name)
        target = out_dir / (name + ".md")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(comment_lines(source)) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
