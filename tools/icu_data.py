"""Write the folder `icu-data`: the ICU data of the dependencies without the word dictionaries.

Usage:
    python tools/icu_data.py

The variable ICU4X_DATA_DIR in `.cargo/config.toml` points to the folder. Each ICU data crate
then reads `mod.rs` from it. For the segmenter, the folder gives the stock data and two
dictionary files with empty tables. For each other crate, it gives the stock data. Run the
tool again after a version change of an ICU data crate.
"""

import json
import pathlib
import re
import subprocess

OUT = pathlib.Path("icu-data")
SEGMENTER = "icu_segmenter_data"
DICTIONARIES = ("segmenter_dictionary_auto_v2.rs.data", "segmenter_dictionary_extended_v2.rs.data")
STOCK = 'include!(concat!(core::env!("CARGO_MANIFEST_DIR"), "/data/{name}"));'
LOCAL = 'include!(concat!(core::env!("ICU4X_DATA_DIR"), "/{name}"));'
BYTE_TEXT = r'b"(?:[^"\\]|\\.)*"'
TRIE_STORE = re.compile(r"(ZeroTrieSimpleAscii\s*\{\s*store\s*:\s*)" + BYTE_TEXT)
VALUES_START = re.compile(r"=\s*&\s*\[")
VALUES_END = re.compile(
    r"unsafe\s*\{\s*icu_provider\s*::\s*baked\s*::\s*zerotrie\s*::\s*Data\s*::\s*"
    r"from_trie_and_values_unchecked"
)


def data_crates():
    """Return the name and the data folder of each ICU data crate in the lock file."""
    metadata = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    crates = {}
    for package in json.loads(metadata.stdout)["packages"]:
        if re.fullmatch(r"icu_\w+_data", package["name"]):
            crates[package["name"]] = pathlib.Path(package["manifest_path"]).parent / "data"
    return crates


def write(name, text):
    (OUT / name).write_text(text, encoding="utf-8", newline="\n")


def segmenter_module(text):
    """Return the stock module with the stock data files and the local dictionary files."""

    def include(match):
        name = match.group(1)
        return (LOCAL if name in DICTIONARIES else STOCK).format(name=name)

    text, count = re.subn(r'(?m)^include!\("([^"]+)"\);', include, text)
    if count < len(DICTIONARIES):
        raise SystemExit("error: the module of the segmenter data has a different form")
    return re.sub(r"(?m)^\s*//.*\n", "", text)


def empty_dictionary(text):
    """Return the macro of a dictionary file with an empty lookup table and no values."""
    text, stores = TRIE_STORE.subn(lambda match: match.group(1) + 'b""', text, count=1)
    start = VALUES_START.search(text, text.index("const VALUES"))
    end = VALUES_END.search(text, start.end()) if start else None
    if stores != 1 or end is None:
        raise SystemExit("error: a dictionary file has a different form")
    text = text[: start.start()] + "= &[]; " + text[end.start() :]
    return re.sub(r"(?m)^\s*//.*\n", "", text)


def main():
    crates = data_crates()
    if SEGMENTER not in crates:
        raise SystemExit(f"error: the lock file has no crate {SEGMENTER}")
    OUT.mkdir(exist_ok=True)
    for old in OUT.iterdir():
        old.unlink()
    write("mod.rs", LOCAL.format(name='", core::env!("CARGO_PKG_NAME"), ".rs') + "\n")
    for name, folder in sorted(crates.items()):
        if name == SEGMENTER:
            write(f"{name}.rs", segmenter_module((folder / "mod.rs").read_text(encoding="utf-8")))
            for dictionary in DICTIONARIES:
                source = (folder / dictionary).read_text(encoding="utf-8")
                write(dictionary, empty_dictionary(source))
        else:
            write(f"{name}.rs", STOCK.format(name="mod.rs") + "\n")
    for file in sorted(OUT.iterdir()):
        print(f"{file.as_posix()}: {file.stat().st_size} bytes")


if __name__ == "__main__":
    main()
