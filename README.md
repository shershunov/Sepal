<h1 align="center">
  <img src="app/icon/sepal.svg" width="96" height="96" alt="The Sepal icon"><br>
  Sepal
</h1>

<p align="center">
  Sepal is a local password manager for Windows.<br>
  It keeps all items in one encrypted file on your computer.<br>
  <img src="docs/images/quantum-interference.svg" width="18" height="18" align="absmiddle" alt="">
  Its 256-bit encryption key provides a margin against quantum brute-force attacks.
</p>

<p align="center">
  <a href="#download">Download</a> ·
  <a href="#features">Features</a> ·
  <a href="#security">Security</a> ·
  <a href="docs/format.md">File format</a> ·
  <a href="#build">Build</a>
</p>

<p align="center">
  <img src="docs/images/main.png" width="820" alt="The main window of Sepal: the item list and one item with a one-time code">
</p>

You select the folder for the vault file. Sepal does not use the network. It runs from one file, `sepal.exe`, of about 10 MB, and keeps its settings and the path of the last vault in `%APPDATA%\Sepal\settings.json`.

Sepal adds parity data to the vault file. If a part of the file has damage, Sepal restores the damaged bytes from the parity data. The section [Damage resistance](#damage-resistance) gives the limits.

## Download

1. Download `sepal.exe` and `SHA256SUMS.txt` from the [releases page](https://github.com/shershunov/Sepal/releases/latest).
2. Calculate the SHA-256 value of the downloaded file in PowerShell:

   ```powershell
   Get-FileHash .\sepal.exe -Algorithm SHA256
   ```

3. Compare the result with the value in `SHA256SUMS.txt`. PowerShell shows the value in uppercase letters, so ignore the letter case. If the two values are different, do not start the file.
4. Start `sepal.exe`.

Sepal runs on the 64-bit versions of Windows 10 and Windows 11.

## Features

### Items

A login has a user name, a password, a website, tags, notes, and extra fields. An extra field can be hidden. Use a hidden field for recovery codes.

An item can have a one-time code (TOTP). Sepal makes the code from an `otpauth://` URI or from a Base32 secret.

The password generator makes random passwords of 8 to 64 characters. You select the character sets: lowercase letters, uppercase letters, digits, and symbols. Each password has one or more characters of each selected set.

Sepal has five dark color schemes.

### Bank cards

Select **New item** and then **Bank card**. Enter a title, the card number, the name on the card and the expiry date. The CVV/CVC is optional.

Sepal displays the card number in groups of four digits as you type. For the expiry date, type `0531` to get `05/31`.

The list shows only the last four digits of the card number. After you unlock the vault, you can show or copy the number and the CVV/CVC separately.

### API keys

Select **API keys** and then **New API key**. Enter a title, the service name and the key. The expiry date is optional.

You can search by service, sort by expiry date and copy a key without showing it.

### SSH keys

An SSH key item holds a private key file, the public key, and an optional passphrase. Sepal keeps the private key file as it is, so an export gives the same file. The damage protection of the vault file covers the key files.

The import takes one or more files. You can select all files of a folder. Sepal takes each private key file and the `.pub` file next to it. The original files stay in their folder. A key file can have 64 KiB or less.

| Format | What Sepal reads from the private key file |
|---|---|
| OpenSSH | The public key and the key type. Sepal also checks a passphrase that you enter. |
| PuTTY (PPK) | The public key and the key type |
| Other PEM files, for example `BEGIN RSA PRIVATE KEY` | Nothing. The public key comes from the `.pub` file. |

If the `.pub` file is for a different private key, Sepal does not import that key.

The details of the item show the public key, its SHA-256 fingerprint, and the key type. You can copy the public key. Sepal never shows the private key.

An exported private key file gets an access list with three entries: your account, the system account, and the administrators. OpenSSH for Windows refuses a private key file that other accounts can read.

### Keyboard

<kbd>Ctrl</kbd>+<kbd>K</kbd> opens the command palette, which finds items and commands. The keyboard shortcuts operate with all keyboard layouts, for example Cyrillic and Greek.

### Import and export

Sepal imports data from these sources:

- CSV files from Bitwarden, KeePassXC, 1Password, Chromium browsers, and Firefox
- KeePass files (KDBX 3 and KDBX 4)
- SSH key files in the OpenSSH, PuTTY, and PEM formats

An import file can have 256 MiB or less.

Sepal exports only logins to a CSV file. The export asks for the master password. That file is plain text, so delete it after use. On a disk with access lists, only your account, the system account, and the administrators can open the file. The private key of an SSH key item has its own export.

### Protection during use

Sepal locks the vault after 5 minutes of idle time and when the Windows session locks. It also locks the vault when Windows reports a sleep or a hibernation. You can change the idle time in the settings.

A copied secret stays out of the Windows clipboard history. Sepal clears the clipboard after 20 seconds, and you can change this time in the settings.

Screenshots, screen recordings, screen sharing and Recall do not show the window of Sepal. A switch in the settings turns this protection off. If a remote access tool does not show the window, start Sepal with the option `--allow-screencapture`:

```
sepal.exe --allow-screencapture
```

With this option, screen capture shows the window until Sepal closes. The option does not change the saved setting.

<table>
  <tr>
    <td><img src="docs/images/palette.png" alt="The command palette with its commands"></td>
    <td><img src="docs/images/generator.png" alt="The password generator"></td>
  </tr>
  <tr>
    <td align="center">The command palette</td>
    <td align="center">The password generator</td>
  </tr>
  <tr>
    <td><img src="docs/images/one-time-codes.png" alt="The list of one-time codes"></td>
    <td><img src="docs/images/damaged-file.png" alt="The note about a damaged vault file with the count of the lost items"></td>
  </tr>
  <tr>
    <td align="center">One-time codes</td>
    <td align="center">The report of a damaged file</td>
  </tr>
</table>

## Security

Sepal uses the Rust crates `argon2` and `chacha20poly1305` for the cryptography.

| Function | Algorithm |
|---|---|
| Key from the master password | Argon2id: 256 MiB of memory, 8 passes, 4 lanes |
| Key from the master password, setting "Strong" | Argon2id with 512 MiB of memory |
| Data-encryption key | 256 random bits. The key from the master password encrypts it. |
| Encryption of the items | XChaCha20-Poly1305. Each item has its own random nonce and its own tag. |

Quantum algorithms can speed up brute-force key search. The random 256-bit data-encryption key provides a margin against that speedup.

An attacker with a copy of the vault file can test master password guesses offline. Argon2id slows each attempt, and a strong master password makes a match harder to find.

With the default setting, an unlock needs 256 MiB of memory and about 0.3 s on a computer with six cores.

[docs/format.md](docs/format.md) describes the file format. [SECURITY.md](SECURITY.md) has the threat model and the procedure to report a vulnerability.

## Damage resistance

A storage device can damage a file. Sepal protects the vault file in these ways:

- For every two blocks of data, the file has at least one block of Reed-Solomon parity. Sepal restores the full file after one damaged range of about a third of the file or less.
- The file has two copies of the header, at the start and at the end.
- An interrupted save leaves the previous vault file in place. Sepal asks Windows to write each save to the disk at once.
- A backup folder next to the vault keeps the last five versions before the current one. For the seven most recent days that have a backup, it also keeps the newest version of each day.

A disk fault can lose bytes or add bytes. Then all the data after that point moves, and Sepal finds it at its new position.

With more damage, Sepal keeps the items outside the lost parts. If one copy of the item list is intact, Sepal shows how many items are missing.

## Limits

Sepal does not have these functions:

- Synchronization between devices
- Autofill in a browser
- Passkeys
- An SSH agent
- Mobile applications

Sepal has no recovery function. If you lose the master password, you lose the items.

If two Sepal windows have the same vault open, the last save wins. The backup folder keeps the other version. After a change of the master password in one window, the other window does not save. It locks the vault.

## Build

Sepal uses Rust and the [Slint](https://slint.dev) user interface toolkit. The build needs the MSVC build tools, and the file `rust-toolchain.toml` selects Rust 1.100.1.

```sh
cargo build -p sepal --release --locked
```

[CONTRIBUTING.md](CONTRIBUTING.md) lists the checks and the rules for a change.

## License

The application in the folder `app` has the GNU General Public License, version 3 or any later version. The text is in [LICENSE](LICENSE). The core library `sepal-core` in the folder `core` has two licenses: the MIT License and the Apache License 2.0. You select one of them. Their texts are in [core/LICENSE-MIT](core/LICENSE-MIT) and [core/LICENSE-APACHE](core/LICENSE-APACHE). The list of common passwords `core/data/common-passwords.txt` comes from SecLists and has the MIT License of SecLists, in [core/data/LICENSE-SecLists.txt](core/data/LICENSE-SecLists.txt). The other files of the repository have the license of the application, with two exceptions in `app`. The fonts Onest and Geist Mono have the SIL Open Font License 1.1. The Lucide icon data has the ISC License. Their license files are in `app/ui/fonts` and `app/licenses`.

Copyright 2026 The Sepal authors.

The release binary contains Slint, which Sepal uses under the GNU General Public License, version 3. The About section in the settings shows the Slint attribution. `THIRD-PARTY-NOTICES.txt` in each release lists the licenses of all dependencies.
