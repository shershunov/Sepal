"""Fail if a repository file or a release binary contains a private term.

Usage:
    python tools/privatecheck.py [--terms FILE] [--binary FILE ...]

The repository files are the files that Git does not ignore. The terms file has one regular
expression on each line. An empty line and a line that starts with "#" do not count. The check
ignores the letter case. Without the terms file, the check prints a notice and passes. For a
binary, the check reads the bytes as 8-bit text and as UTF-16LE text.
"""

import argparse
import pathlib
import re
import subprocess
import sys

def load_terms(path):
    file = pathlib.Path(path)
    if not file.is_file():
        return None
    terms = []
    for line in file.read_text(encoding="utf-8").splitlines():
        text = line.strip()
        if text and not text.startswith("#"):
            terms.append(re.compile(text, re.IGNORECASE))
    return terms


def tracked_files():
    output = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")
    return [path for path in output.split("\0") if path]


def file_findings(path, terms):
    findings = [f"{path}: file name: {term.pattern}" for term in terms if term.search(path)]
    file = pathlib.Path(path)
    if not file.is_file():
        return findings
    data = file.read_bytes()
    if b"\0" in data:
        return findings + binary_findings(path, data, terms)
    for number, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
        findings += [f"{path}:{number}: {term.pattern}" for term in terms if term.search(line)]
    return findings


def binary_findings(path, data, terms):
    views = (data.decode("latin-1"), data.decode("utf-16-le", errors="ignore"))
    return [
        f"{path}: binary: {term.pattern}"
        for term in terms
        if any(term.search(view) for view in views)
    ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--terms", default=".private-terms")
    parser.add_argument("--binary", action="append", default=[])
    arguments = parser.parse_args()
    terms = load_terms(arguments.terms)
    if terms is None:
        print(f"notice: {arguments.terms} does not exist. The check passes.")
        return 0
    findings = []
    for path in tracked_files():
        findings += file_findings(path, terms)
    for path in arguments.binary:
        findings += binary_findings(path, pathlib.Path(path).read_bytes(), terms)
    for finding in findings:
        print(finding)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
