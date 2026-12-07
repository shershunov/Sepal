# Security policy

Sepal has no independent security audit.

## Supported versions

Only the latest release gets security fixes.

## Report a vulnerability

Do not open a public issue for a vulnerability.

1. Open the [Security tab](https://github.com/shershunov/Sepal/security) of the repository.
2. Select "Report a vulnerability". GitHub sends the report to the maintainer in private.
3. Give the version of Sepal and the version of Windows.
4. Give the steps that show the vulnerability.
5. If the vulnerability needs a vault file, make a new vault with test data. Do not send a vault with real passwords.

<!-- TODO: the owner sets the two times below. -->

The maintainer replies within 7 days. The maintainer and the reporter agree on a date to publish the details. The default date is 90 days after the report or the day of the fixed release, whichever comes first.

Sepal has no bug bounty.

### Examples of a vulnerability

- A person without the master password reads an item from a vault file.
- A person changes an item in a vault file, and Sepal accepts the changed item.
- An import file or a damaged vault file runs code in Sepal.
- A locked Sepal shows or copies a secret.
- A copied secret stays in the Windows clipboard history.

### Out of scope

- A fault that needs a changed `sepal.exe` or code in the Sepal process.
- A fault in a dependency that Sepal cannot trigger. Report it to the maintainer of the dependency.
- A crash with no effect on secrets. Open a regular issue.

## Threat model

### What Sepal protects

- A person who gets a copy of the vault file needs the master password to read the items. Such a copy can come from a stolen disk, a backup in a cloud folder, or a USB drive.
- Argon2id makes each guess of the master password slow. With 256 MiB of memory and eight passes, one guess takes about 0.3 s on a computer with six cores.
- XChaCha20-Poly1305 authenticates each item together with the vault ID, the item ID, and the revision. Sepal rejects an item that a person changed or moved to a different vault.
- The key slot holds a key commitment, so the slot opens with one master password only.
- The file dialogs run in a separate copy of Sepal. The shell extensions of other programs load into that copy, which has no vault data.
- A change of the master password also makes a new data-encryption key. The old password and a copy from before the change do not open later versions of the file. A Sepal window that opened the vault before the change does not save over the file. That window locks the vault.
- The file holds an encrypted list of all items, so Sepal reports how many items are missing or have an older revision.
- Parity data, two header copies, the atomic save, and the backup folder protect the vault file from accidental damage. The [README](README.md#damage-resistance) and [docs/format.md](docs/format.md) describe them.
- On an unattended computer, Sepal locks the vault after an idle time and when the Windows session locks. Sepal also locks the vault when Windows reports a sleep or a hibernation. Then the hibernation file gets no vault key.
- Sepal clears a copied secret from the clipboard after a time, and the secret stays out of the Windows clipboard history.

### Limits of the protection

- Malware that runs as the same user or as an administrator can record the keyboard and read the screen. Sepal gives the other programs of the same user no right to read its memory. A memory dump then needs administrator rights. Malware can still put its own code into the Sepal process, for example through a window hook. That code can read the memory.
- Sepal writes zeros over each block of heap memory before it frees the block. At a lock, Sepal also closes the views of the vault and their text fields. Some traces can stay after a lock. The text layout of the user interface keeps parts of the last text in its work buffers. A minimized window keeps its last picture until the window shows again. Windows keeps its own copies of typed text, for example in the message queue. Sepal turns off the input method in the password fields. The other fields give their text to the input method.
- While the vault is open, Windows can write the memory of Sepal to the page file. The page file stays on the disk until Windows writes over it. On a computer with Modern Standby, Windows can report a sleep late or not at all. The hibernation file can then get the vault key. Turn on BitLocker or the device encryption of Windows. Then a person with the disk cannot read the page file and the hibernation file.
- A person who uses the computer while the vault is open can read the items.
- Other programs can read the clipboard before Sepal clears it. After a paste, the target program holds the secret.
- A CSV export is plain text, so anyone who gets the file can read all its items. Before the export, Sepal asks for the master password. Sepal gives the file an access list for your account, the system account, and the administrators. A disk without access lists, for example a USB drive with FAT, does not keep this list.
- An exported private key file is outside the vault. Sepal limits its access list to your account, the system account, and the administrators. A key without a passphrase has no other protection there.
- The import of SSH keys leaves the original key files in their folder.
- Anyone with a copy of the vault file can try to guess a short or common master password. The copy also shows the header and the plain fields of each frame. These fields give the vault ID, the number of saves, the Argon2id cost, the file layout, and the number of items. For each item, the copy shows the ID, the revision, and the length of the data. The length can show that an item holds an SSH key. Two copies of the file thus show which items changed.
- With write access to the vault file, an attacker can damage more of it than the parity data restores. The attacker can also replace the file with an older valid version, or put deleted items back from an older copy. If the attacker also puts back the older encrypted list, older revisions of items come back. Sepal opens such a file without a report.
- A copy of the vault file from before a change of the master password opens with the old password. The copy shows the items of that time. The backup folder keeps such copies until Sepal deletes them after later saves. If another person possibly knows the old password, delete the backups from before the change. The backups are in the folder `<vault file name>.backups` next to the vault file. Also replace your other copies of the vault file with a new copy.
- The backup folder is next to the vault, so one disk failure can destroy the vault and all backups. Keep one more copy of the vault file on a different device.

## Check a download

The [README](README.md#download) gives the steps to check `sepal.exe` against `SHA256SUMS.txt`.

<!-- TODO: add the signature check here when the releases have a signature or a build attestation. -->
