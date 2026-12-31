# Vault file format, version 2

All integers are little-endian. A CRC-32 is the IEEE CRC-32 of zlib.

## File

A file has four parts in this order:

1. The first header copy.
2. The body.
3. The last header copy. It has the same bytes as the first copy.
4. The footer: 16 bytes.

The reader accepts a file of 1 GiB or less.

## Header

| Field | Size | Value |
|---|---|---|
| Magic | 8 | `SEPALVLT` |
| Version | 2 | 2 |
| Length | 2 | The length of the header copy in bytes |
| Vault ID | 16 | Random bytes |
| Generation | 8 | Increases at each save |
| Body length | 8 | The length of the logical body |
| Shard size | 4 | 512 |
| Data shards | 2 | k: data shards in a stripe |
| Parity shards | 2 | m: parity shards in a stripe |
| Stripes | 4 | The number of stripes |
| Slot count | 1 | 1 to 8. The writer writes one slot. |
| Fixed CRC | 4 | The CRC-32 of the fields from the vault ID to the slot count |
| Key slots | 121 each | See "Key slot" |
| Header CRC | 4 | The CRC-32 of all previous bytes of the header copy |

The fixed fields and each key slot have their own CRC-32, so the reader can join the good parts of two damaged copies.

## Key slot

| Field | Size | Value |
|---|---|---|
| Kind | 1 | 2: master password with a key commitment |
| Memory | 4 | Argon2id memory in KiB |
| Passes | 4 | Argon2id passes |
| Lanes | 4 | Argon2id lanes |
| Salt | 32 | Random bytes |
| Commitment | 24 | The key commitment |
| Wrapped key | 48 | The encrypted data-encryption key (32 bytes) and the tag (16 bytes) |
| Slot CRC | 4 | The CRC-32 of the previous fields of the slot |

To open a slot:

1. The master password goes into Argon2id as the UTF-8 bytes of its NFC form, the canonical composition of Unicode. Thus a text with combining accents and its composed form give the same key.
2. Argon2id (version 0x13) derives 56 bytes from the password, the salt, and the cost of the slot. The first 32 bytes are the key. The last 24 bytes must be equal to the commitment of the slot.
3. XChaCha20-Poly1305 decrypts the wrapped key with that key and a nonce of 24 zero bytes. Each slot has a new random salt, so its key encrypts one message only.

The commitment makes the slot open with one password only. Two passwords give the same commitment with a probability of 2^-192. XChaCha20-Poly1305 alone does not commit to its key: one wrapped key can decrypt correctly under more than one key.

The associated data of the decryption is `sepal key slot`, the magic, the version, the vault ID, the kind, the memory, the passes, the lanes, and the salt. The result is the data-encryption key: 32 bytes.

The reader accepts 1 to 64 passes, 1 to 16 lanes, and at most 4 GiB of memory. These limits protect the reader from a damaged or hostile header.

## Footer

| Field | Size | Value |
|---|---|---|
| Header length | 4 | The length of the last header copy |
| Magic | 8 | `SEPALEND` |
| CRC | 4 | The CRC-32 of the previous 12 bytes |

## Body

The logical body is a sequence of frames. Zero bytes fill the logical body to `stripes × k × 512` bytes. The writer cuts the filled body into shards of 512 bytes, the size of a disk sector. Stripe s holds the data shards from `s × k` to `s × k + k − 1`.

For each stripe, a Reed-Solomon code makes m parity shards from the k data shards. The code comes from the crate `reed-solomon-simd` 3, which uses the Leopard-RS algorithm over GF(2^16). The index of a data shard in its stripe is 0 to k − 1. The index of a parity shard is k to k + m − 1.

A unit on the disk is a shard and then its CRC-32: 516 bytes. The CRC-32 covers the stripe index (4 bytes), the shard index in the stripe (2 bytes), and the shard. So a unit identifies its own place.

The writer interleaves the units: unit `(stripe s, shard j)` is at position `j × stripes + s`. Position p starts at the byte offset `header length + p × 516` of the file. A damaged range of bytes thus removes few shards from each stripe.

The writer selects the layout from the length of the logical body:

1. n is the number of shards of 512 bytes for the body, at least 1.
2. stripes is n / 32, rounded up.
3. k is n / stripes, rounded up.
4. With one stripe, m is k. With more stripes, m is k / 2, rounded up. m is at least 2.

A body of one stripe is 16 KiB or less. It has at least as many parity shards as data shards, so the stripe can lose half of its shards. A larger body can lose a third of each stripe.

The reader accepts a body of 1 GiB or less on the disk, with the parity shards and the CRC values. This limit applies to the layout in the header, so a damaged header cannot make the reader reserve more than 1 GiB for the body.

## Frames

| Field | Size | Value |
|---|---|---|
| Sync | 8 | `9e 5a c3 17 7b e4 28 d1` |
| Kind | 1 | 1: item, 2: manifest, 3: vault data |
| Length | 4 | The length of the payload |
| Head CRC | 4 | The CRC-32 of the kind and the length |
| Payload | Length | See below |

The sync bytes come from a random source and are the same in each frame. At one offset, encrypted data is equal to them with a probability of 2^-64.

The reader counts a frame with an unknown kind as a damaged frame. The next save drops that frame.

The payload of each frame:

| Field | Size | Value |
|---|---|---|
| ID | 16 | The item ID. Zero bytes for the manifest and the vault data. |
| Revision | 8 | The item revision. The generation for the manifest and the vault data. |
| Nonce | 24 | Random bytes |
| Ciphertext | rest | The encrypted plain text and a tag of 16 bytes |

XChaCha20-Poly1305 encrypts the plain text with the data-encryption key. The associated data is `sepal frame`, the vault ID, the kind, the ID, and the revision. The decryption fails in a different vault or with a changed ID or revision.

The writer writes the manifest, the vault data, the items, and the manifest again. The manifest is the first frame and the last frame, so a damaged range at one end of the body leaves the other copy.

## Plain text of the frames

An item and the vault data are sequences of fields. A field has a tag (2 bytes), a length (4 bytes), and the value. The writer omits an empty text field.

The reader keeps a field with an unknown tag in an item or in the vault data and writes it again. Inside a custom field, the reader drops an unknown field.

| Tag | Item field | Value |
|---|---|---|
| 1 | Title | UTF-8 |
| 2 | User name | UTF-8 |
| 3 | Password | UTF-8 |
| 4 | URL | UTF-8 |
| 5 | Notes | UTF-8 |
| 6 | One-time code | An `otpauth://` URI or a Base32 secret |
| 7 | Tag | UTF-8. The field can occur more than once. |
| 8 | Custom field | Fields 1: name, 2: value, 3: hidden (1 byte). The field can occur more than once. |
| 9 | Favorite | 1 byte: 0 or 1 |
| 10 | Created | Unix time in seconds, 8 bytes, signed |
| 11 | Modified | Unix time in seconds, 8 bytes, signed |
| 12 | Kind | 1 byte. Use 1 for an SSH key, 2 for a bank card, and 3 for an API key. A login has no kind field. |
| 13 | Private key | The bytes of a private key file |
| 14 | Public key | UTF-8. One line in the OpenSSH format. |
| 15 | Card number | UTF-8. The digits include all leading zeros. |
| 16 | Name on the card | UTF-8 |
| 17 | Card expiry date | UTF-8. The format is `MM/YY`. |
| 18 | CVV/CVC | UTF-8. The writer omits this field if the code is empty. |
| 19 | Service name | UTF-8 |
| 20 | API key | UTF-8. The writer keeps leading and trailing spaces. |
| 21 | API key expiry date | UTF-8. The format is `YYYY-MM-DD`. The writer omits this field for a key without an expiry date. |

The reader keeps a kind with an unknown value as a field with an unknown tag.

An SSH key item holds the private key file as it is. The writer never changes these bytes, so an export gives the same file. The password field of the item holds the passphrase of the private key.

The vault data has field 1: the vault name in UTF-8.

The manifest has the item count (4 bytes) and, for each item, the ID (16 bytes) and the revision (8 bytes).

## How the reader opens a file

The reader does these steps for each file, damaged or intact.

1. The reader probes the first copy at the start and the last copy at the position from the footer. If the footer has damage, the reader finds the last magic in the last 64 KiB.
2. A copy with a valid header CRC wins. Otherwise, the reader takes the fixed fields and the key slots with a valid CRC from both copies.
3. The reader opens a key slot that has a valid CRC.
4. The reader checks the CRC of each unit at its place. If the CRC is wrong, the reader looks for the unit at each offset of the file, as "Search for moved units" describes. A missing unit is an erasure.
5. If a stripe has at most m erasures, the Reed-Solomon code restores its data shards. Otherwise, the damaged data shards stay zero bytes.
6. The reader finds the frames by the sync bytes and checks the head CRC of each frame.
7. The reader decrypts each frame. A frame that fails the decryption is lost, and the other frames stay. If two item frames have the same ID, the frame with the higher revision wins.
8. The reader compares the items with the first manifest that decrypts and reports missing items and items with an older revision. If both manifest copies are lost, the reader reports the lost manifest. An item outside the manifest stays in the vault, with no report.

### Search for moved units

A disk fault can lose bytes or add bytes. Then all the units after that point move. The search uses a property of CRC-32:

1. Calculate the CRC-32 of the 512 bytes at an offset, with the start value 0 and the final XOR value 0.
2. XOR the result with the 4 bytes after them, which are the stored CRC of a unit.
3. For a valid unit, the result is the CRC-32 of the stripe index, the shard index, and 512 zero bytes.

The reader calculates that value for each missing unit. A rolling CRC then finds the units at all offsets in one pass.

The reader accepts a unit outside its place if the unit of the previous or the next position lies next to it. This rule rejects a lone random match of a CRC.
