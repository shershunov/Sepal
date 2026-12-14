//! Compiles the Slint UI and embeds the icon and the version information in the executable.
//!
//! The MSVC linker accepts a compiled resource file (`.res`). The script writes that file itself,
//! so the build does not need a resource compiler.

use std::path::Path;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
/// English (United States). Windows uses it when the resources have no version for the UI language.
const LANGUAGE: u16 = 0x0409;
/// UTF-16.
const CODE_PAGE: u16 = 1200;

fn main() {
    slint_build::compile("ui/app.slint").expect("the Slint files compile");
    println!("cargo:rerun-if-changed=icon/sepal.ico");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    // Windows looks for the DLLs of the imports in the folder of the program first. Another file
    // in the download folder can have the name of such a DLL. The flag LOAD_LIBRARY_SEARCH_SYSTEM32
    // limits the search to the system folder.
    println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
    let out = std::env::var_os("OUT_DIR").expect("cargo gives the output folder");
    let path = Path::new(&out).join("sepal.res");
    let icon = std::fs::read("icon/sepal.ico").expect("the icon file exists");
    let version = std::env::var("CARGO_PKG_VERSION").expect("cargo gives the version");
    std::fs::write(&path, resources(&icon, &version))
        .expect("cargo lets the script write the resource file");
    println!("cargo:rustc-link-arg-bins={}", path.display());
}

/// Builds the `.res` file: the icon images, icon group 1 and the version information.
fn resources(icon: &[u8], version: &str) -> Vec<u8> {
    let images = icon_images(icon);
    let mut out = Vec::new();
    // A resource file starts with an empty entry.
    entry(&mut out, 0, 0, 0, &[]);
    let mut group = Vec::new();
    put16(&mut group, 0);
    put16(&mut group, 1);
    put16(
        &mut group,
        u16::try_from(images.len()).expect("the icon has fewer than 65536 images"),
    );
    for (index, (directory, data)) in images.iter().enumerate() {
        let id = u16::try_from(index + 1).expect("the icon has fewer than 65536 images");
        entry(&mut out, RT_ICON, id, 0x1010, data);
        // A group entry is the icon file entry with the resource ID in place of the image offset.
        group.extend_from_slice(directory.get(..12).expect("a directory entry has 16 bytes"));
        put16(&mut group, id);
    }
    entry(&mut out, RT_GROUP_ICON, 1, 0x1030, &group);
    entry(&mut out, RT_VERSION, 1, 0x0030, &version_info(version));
    out
}

/// Returns the directory entry (16 bytes) and the data of each image in an `.ico` file.
fn icon_images(icon: &[u8]) -> Vec<(&[u8], &[u8])> {
    let count = usize::from(read16(icon, 4));
    (0..count)
        .map(|index| {
            let start = 6 + index * 16;
            let directory = icon
                .get(start..start + 16)
                .expect("the icon directory is complete");
            let size = read32(directory, 8) as usize;
            let offset = read32(directory, 12) as usize;
            let data = icon
                .get(offset..offset + size)
                .expect("the icon image is complete");
            (directory, data)
        })
        .collect()
}

/// Writes one resource entry. The head has the data size, the head size of 32 bytes, the type
/// and the name. The head also has the memory flags and the language. The type and the name are
/// numbers after 0xffff. Zeros fill the entry to a 4-byte boundary.
fn entry(out: &mut Vec<u8>, kind: u16, name: u16, flags: u16, data: &[u8]) {
    put32(
        out,
        u32::try_from(data.len()).expect("a resource is smaller than 4 GiB"),
    );
    put32(out, 32);
    for value in [0xffff, kind, 0xffff, name] {
        put16(out, value);
    }
    put32(out, 0);
    put16(out, flags);
    put16(out, if kind == 0 { 0 } else { LANGUAGE });
    put32(out, 0);
    put32(out, 0);
    out.extend_from_slice(data);
    align(out);
}

fn version_info(version: &str) -> Vec<u8> {
    let mut parts = version
        .split('.')
        .map(|part| part.parse::<u32>().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0) & 0xffff;
    let (major, minor, patch) = (next(), next(), next());
    let mut fixed = Vec::new();
    for value in [
        0xfeef_04bd,
        0x0001_0000,
        major << 16 | minor,
        patch << 16,
        major << 16 | minor,
        patch << 16,
        0x3f,
        0,
        // VOS_NT_WINDOWS32
        0x0004_0004,
        // VFT_APP
        1,
        0,
        0,
        0,
    ] {
        put32(&mut fixed, value);
    }
    let strings: Vec<Vec<u8>> = [
        ("FileDescription", "Sepal"),
        ("FileVersion", version),
        ("InternalName", "sepal"),
        ("LegalCopyright", "Copyright 2026 The Sepal authors"),
        ("OriginalFilename", "sepal.exe"),
        ("ProductName", "Sepal"),
        ("ProductVersion", version),
    ]
    .iter()
    .map(|(key, value)| node(key, Value::Text(value), &[]))
    .collect();
    let table_key = format!("{LANGUAGE:04X}{CODE_PAGE:04X}");
    let table = node(&table_key, Value::None, &strings);
    let string_info = node("StringFileInfo", Value::None, &[table]);
    let mut translation = Vec::new();
    put16(&mut translation, LANGUAGE);
    put16(&mut translation, CODE_PAGE);
    let var = node("Translation", Value::Binary(&translation), &[]);
    let var_info = node("VarFileInfo", Value::None, &[var]);
    node(
        "VS_VERSION_INFO",
        Value::Binary(&fixed),
        &[string_info, var_info],
    )
}

enum Value<'a> {
    None,
    Binary(&'a [u8]),
    Text(&'a str),
}

/// Returns one block of the version resource. The block has the length, the length of the
/// value, the type, the key, the value and the child blocks. The value and each child block
/// start on a 4-byte boundary. The length of a text value is in UTF-16 units. The length of a
/// binary value is in bytes.
fn node(key: &str, value: Value<'_>, children: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0; 6];
    put_text(&mut out, key);
    align(&mut out);
    let (value_length, kind) = match value {
        Value::None => (0, 1),
        Value::Binary(data) => {
            out.extend_from_slice(data);
            (data.len(), 0)
        }
        Value::Text(text) => {
            let characters = put_text(&mut out, text);
            (characters, 1)
        }
    };
    for child in children {
        align(&mut out);
        out.extend_from_slice(child);
    }
    let length = u16::try_from(out.len()).expect("a version block is smaller than 64 KiB");
    let value_length = u16::try_from(value_length).expect("a version value is smaller than 64 KiB");
    out.splice(
        0..6,
        [length, value_length, kind]
            .iter()
            .flat_map(|value| value.to_le_bytes()),
    );
    out
}

/// Writes the text in UTF-16 with a null at the end. Returns the number of UTF-16 units.
fn put_text(out: &mut Vec<u8>, text: &str) -> usize {
    let mut units = 0;
    for unit in text.encode_utf16().chain([0]) {
        put16(out, unit);
        units += 1;
    }
    units
}

fn align(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn put16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn read16(data: &[u8], at: usize) -> u16 {
    let bytes = data.get(at..at + 2).expect("the icon file is complete");
    u16::from_le_bytes(bytes.try_into().expect("the range has two bytes"))
}

fn read32(data: &[u8], at: usize) -> u32 {
    let bytes = data.get(at..at + 4).expect("the icon file is complete");
    u32::from_le_bytes(bytes.try_into().expect("the range has four bytes"))
}
