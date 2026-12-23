# Format specifications

This document describes the FSS3 format, version 1, as implemented in `fss_core_2_1_1.py`. It contains everything needed to write a compatible implementation. The older FSS2 and FSS1 formats, which can be read but no longer created, are described at the end.

## Contents

1. [Conventions](#1-conventions)
2. [Codes](#2-codes)
3. [Container](#3-container)
4. [Plaintext](#4-plaintext)
5. [Input key material](#5-input-key-material)
6. [Encryption and decryption](#6-encryption-and-decryption)
7. [Keys](#7-keys)
8. [Generated passwords](#8-generated-passwords)
9. [Text form](#9-text-form)
10. [Test vector](#10-test-vector)
11. [FSS2, read only](#11-fss2-read-only)
12. [FSS1, read only](#12-fss1-read-only)

## 1. Conventions

- Integers are unsigned and big-endian.
- `||` means concatenation of bytes.
- Text is encoded in UTF-8.
- Random values come from the secure generator of the operating system.

## 2. Codes

| Field | Value | Meaning |
|---|---|---|
| Version | `0x01` | FSS3 version 1 |
| Mode | `0x01` | Password |
| | `0x02` | Keys |
| Suite | `0x01` | Argon2id, HKDF-SHA-256, AES-256-GCM. Password mode only. |
| | `0x02` | X25519 and ML-KEM-1024 with SHA3-256 combiner, HKDF-SHA-256, AES-256-GCM. Keys mode only. |
| Content type | `0x01` | Text |
| | `0x02` | File |
| | `0x03` | Private key. Password mode only. |
| | `0x04` | Public key |
| | `0x05` | Message with 1 to 5 files |
| Password kind | `0x01` | Free password, used exactly as entered |
| | `0x02` | Generated passphrase, tolerant of letter case and spaces |

A reader must refuse any other value and any other combination of mode and suite.

## 3. Container

### 3.1 Password mode

The header has 59 bytes.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `FSS3` (`46 53 53 33`) |
| 4 | 1 | Version |
| 5 | 1 | Mode `0x01` |
| 6 | 1 | Suite `0x01` |
| 7 | 1 | Content type |
| 8 | 1 | Password kind |
| 9 | 4 | Argon2id memory in KiB |
| 13 | 1 | Argon2id passes |
| 14 | 1 | Argon2id lanes |
| 15 | 16 | Salt |
| 31 | 16 | Check value |
| 47 | 12 | Nonce |
| 59 | variable | AES-256-GCM ciphertext followed by the 16-byte tag |

### 3.2 Keys mode

The header has 1,652 bytes.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `FSS3` |
| 4 | 1 | Version |
| 5 | 1 | Mode `0x02` |
| 6 | 1 | Suite `0x02` |
| 7 | 1 | Content type |
| 8 | 16 | Salt |
| 24 | 1568 | ML-KEM-1024 ciphertext |
| 1592 | 32 | Ephemeral X25519 public key |
| 1624 | 16 | Check value |
| 1640 | 12 | Nonce |
| 1652 | variable | AES-256-GCM ciphertext followed by the 16-byte tag |

The container does not identify the recipient's key.

### 3.3 Authenticated data

All header bytes, from the magic to the nonce included, are the associated data of AES-GCM. The first 8 bytes, called `prefix` below, also enter the key derivation.

## 4. Plaintext

| Content type | Plaintext | Limit |
|---|---|---|
| Text | Valid UTF-8 text | 1 MiB |
| File | Name, `0x00`, file bytes | File of 1 GiB |
| Private key | 97 bytes, see [section 7](#7-keys) | Exact size |
| Public key | 1,601 bytes, see [section 7](#7-keys) | Exact size |
| Message | Structure below | Text of 1 MiB, files of 1 GiB in total |

A file name has from 1 to 255 bytes and contains no `0x00` and no path.

**Message with files**

| Field | Size | Notes |
|---|---|---|
| Text length | 4 | From 0 to 1,048,576 |
| Text | variable | Valid UTF-8, can be empty |
| Number of files | 1 | From 1 to 5 |
| *For each file* name length | 1 | From 1 to 255 |
| Name | variable | Same rules as above |
| File size | 4 | The sum of all files is at most 1 GiB |
| File bytes | variable | |

The declared lengths must cover the plaintext exactly.

**Reading file names.** A name read from a container is untrusted. The reference engine removes folders, control characters, characters not allowed by Windows, and final dots and spaces. It adds `_` before reserved Windows names such as `CON` or `LPT1`, replaces an empty name with `file` and shortens names longer than 255 bytes while keeping the extension. Repeated names inside a message receive a number.

After decryption the plaintext must be checked against its content type. If it is not valid, the container is damaged.

## 5. Input key material

Both modes produce a 32-byte value called `ikm`.

### 5.1 Password mode

1. When encrypting, the password must have from 12 to 128 characters after Unicode NFC normalisation.
2. Normalise the password.
   - Free password: `NFC(password)`.
   - Generated passphrase: apply NFC, remove spaces at both ends, convert to lower case, split on any sequence of spaces and `-`, and join the words with a single `-`.
3. Compute `ikm = Argon2id(password, salt, passes, memory, lanes)` with Argon2 version `0x13` and an output of 32 bytes.

| Parameter | Written | Accepted when reading |
|---|---|---|
| Memory | 65,536 KiB | 19,456 to 131,072 KiB, and at least 8 times the lanes |
| Passes | 3 | 2 to 6 |
| Lanes | 4 | 1 to 4 |

A reader must refuse values outside these ranges **before** running Argon2id.

### 5.2 Keys mode

`ek_M` and `ek_X` are the ML-KEM-1024 and X25519 parts of the recipient's public key.

```
(ss_M, ct_M) = ML-KEM-1024.Encaps(ek_M)
e            = new random X25519 private key
ct_X         = X25519(e, 9)
ss_X         = X25519(e, ek_X)          refuse an all-zero result
ikm          = SHA3-256(ss_M || ss_X || ct_M || ct_X || ek_M || ek_X || "FSS3-KEM-v1")
```

To decrypt, compute `ss_M = ML-KEM-1024.Decaps(dk_M, ct_M)` and `ss_X = X25519(dk_X, ct_X)`, then apply the same formula.

This is the universal combiner of `draft-irtf-cfrg-hybrid-kems-11`, section 5.1.3, with SHA3-256 as KDF and the ASCII label `FSS3-KEM-v1`.

## 6. Encryption and decryption

```
info(purpose) = "FSS3" || byte(length of purpose) || purpose || prefix
aes_key       = HKDF-SHA-256(ikm, salt, info("aes-256-gcm key"), 32)
check_value   = HKDF-SHA-256(ikm, salt, info("check value"), 16)
```

`salt` is the 16-byte salt of the container. In password mode the same salt is used by Argon2id and HKDF.

**Encryption.** Generate a random 12-byte nonce and compute `AES-256-GCM(aes_key, nonce, plaintext, associated data = header)`.

**Decryption** follows this order.

1. Check magic, version, codes, parameters and lengths before allocating memory or running Argon2id.
2. Derive `ikm`, `aes_key` and `check_value`.
3. Compare the check value with the header in constant time. If it differs, the password or the key is wrong. Stop without processing the content.
4. Decrypt with AES-GCM. If the tag is not valid, the content is damaged or altered. Return no partial data.
5. Check the plaintext against its content type.

A change to the salt, the Argon2id parameters or the key exchange data makes step 3 fail. It is therefore reported as a wrong password or key, because the two cases cannot be told apart.

## 7. Keys

### 7.1 Public key

The binary form has 1,601 bytes.

```
0x01 || ML-KEM-1024 public key (1568) || X25519 public key (32)
```

The text form, used in `.fss3pub` files, is standard Base64 in lines of 64 characters.

```
-----BEGIN FSS3 PUBLIC KEY-----
...
-----END FSS3 PUBLIC KEY-----
```

The **fingerprint** is the SHA-256 of the binary form. It is shown in upper case in groups of 4 characters. The **key reference** used in file names and in the audit log is its first 12 characters.

### 7.2 Private key

The binary form has 97 bytes.

```
0x01 || ML-KEM-1024 seed, d || z (64) || X25519 private key (32)
```

A `.fss3key` file is an FSS3 container in password mode with content type `0x03` and these 97 bytes as plaintext. A private key is never stored without a password.

FSS3 keys are not compatible with OpenSSL, OpenPGP or SSH.

## 8. Generated passwords

- **Random characters.** 12 symbols chosen uniformly from the 94 printable ASCII characters from `0x21` to `0x7E`, about 78.7 bits.
- **Passphrase.** 6 words chosen uniformly from a list of 7,772 and joined by `-`, about 77.5 bits.

The list is the EFF Large Wordlist without `drop-down`, `felt-tip`, `t-shirt` and `yo-yo`, in alphabetical order. The SHA-256 of the words joined by a line feed, without a final line feed, is:

```
76e3348ad957cad7d9c5c68873e89410ed998c19f4956367ab52d9aec4eee884
```

The password strength estimate shown by the program is advice and is not part of the format.

## 9. Text form

A reader accepts two forms.

1. **Plain Base64** of the whole container. Spaces and line breaks are ignored. Files with this content use the extension `.fss3.b64`.
2. **Message block** with lines of 76 characters.

```
-----BEGIN FSS3 MESSAGE-----
<Base64 of the container>
-----END FSS3 MESSAGE-----
```

The block can be anywhere in a longer text, such as an email. Before decoding, remove from the start of each line the spaces and the `>` signs added by quoted replies. A block without the END line must be refused.

The first 4 bytes, raw or decoded from Base64, identify the generation: `FSS3`, `FSS2` or `FSS1`.

## 10. Test vector

Password mode, content type text, free password. The password is encoded in UTF-8. Values are hexadecimal unless they are text.

```
password     : Prova-Vettore-2026!
container    : 465353330101010101000100000304dec8fc9d2ed71b66fc02c2b47fbdd463d4
               471975a701a3f34c9d87d5651f5018217d0cc700591d1dd34d086c6e802911e5
               d3b70180331294b5eac6a913f21391bcda87128af704e49528bebb442a55a035
               d106d307df9cd63d586e3e4123

salt         : dec8fc9d2ed71b66fc02c2b47fbdd463
Argon2id     : cf1ac756247bac1681945084d992f5fac951416df69052473d4b16bf7600e996
AES key      : e92d07fdb28289449b2d008b99a0aa2df76ac7f5df045285c2f8c867d60c4f04
check value  : d4471975a701a3f34c9d87d5651f5018
nonce        : 217d0cc700591d1dd34d086c
plaintext    : Testo di prova FSS3 – àèìòù
```

## 11. FSS2, read only

FSS2 was created by version 2 and is read by `fss_core_1_1_1.py`.

| Offset | Size | Field | Meaning |
|---|---|---|---|
| 0 | 4 | Magic | `FSS2` |
| 4 | 1 | Version | `2` |
| 5 | 1 | Algorithm | `1` password, `2` RSA |
| 6 | 1 | Payload type | `0` text, `1` file |
| 7 | 1 | KDF | `1` PBKDF2-HMAC-SHA256 for passwords, `0` for RSA |
| 8 | 4 | Iterations | `600000` for passwords, `0` for RSA |
| 12 | 2 | Key length | `0` for passwords, 512 to 1024 for RSA |
| 14 | 16 | Salt | PBKDF2 salt. Random and unused with RSA. |
| 30 | 12 | Nonce | AES-GCM nonce |
| 42 | key length | Encrypted key | AES-256 key encrypted with RSA-OAEP (MGF1, SHA-256, no label). Empty for passwords. |
| after the key | variable | Ciphertext | AES-256-GCM ciphertext followed by the 16-byte tag |

Every byte before the ciphertext is associated data of AES-GCM. The plaintext of a text is the UTF-8 text. The plaintext of a file is the file name, `0x00` and the file bytes.

RSA keys are PEM files, `SubjectPublicKeyInfo` for public keys and PKCS#8 for private keys, from 4096 to 8192 bits. The fingerprint is the SHA-256 of the DER form of the public key.

## 12. FSS1, read only

FSS1 was created by version 1.

**Password**

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `FSS1` |
| 4 | 1 | Version `1` |
| 5 | 4 | Hash length, always `32` |
| 9 | 32 | SHA-256 of the plaintext |
| 41 | 16 | PBKDF2 salt |
| 57 | 12 | AES-GCM nonce |
| 69 | variable | AES-256-GCM ciphertext and tag |

**RSA**

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `FSS1` |
| 4 | 1 | Version `1` |
| 5 | 4 | Hash length, always `32` |
| 9 | 32 | SHA-256 of the plaintext |
| 41 | 2 | Encrypted key length, 100 to 1024 |
| 43 | key length | AES-256 key encrypted with RSA-OAEP |
| after the key | 16 | Salt, unused |
| after the salt | 12 | AES-GCM nonce |
| after the nonce | variable | AES-256-GCM ciphertext and tag |

The password is processed with PBKDF2-HMAC-SHA256 and 600,000 iterations. FSS1 has no associated data. The plaintext is the file name, `0x00` and the content, checked against the stored SHA-256 after decryption.
