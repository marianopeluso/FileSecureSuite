# Changelog

All notable changes to File Secure Suite. Dates use the format YYYY-MM-DD.

## [3.5.5] - 2027-01-02

Update of the interface. The engines and the FSS3 format do not change. Files, messages and keys created with 3.5.0 and 3.5.2 open with 3.5.5 and the other way round.

### Added

- **Icons and double click, in Windows only,** for encrypted files, public keys and private keys. They open in Decrypt, Contacts and Key Management. The program connects them at the first start, for the current user only, and leaves alone the types already opened by another program. You can turn them off in About.
- If the program is already open, the file opens in that window.
- Icon of the program

### Changed

- **Everything the program saves is now in one folder, `FSS_Data`**, next to the program. See the upgrade notes.
- In Windows, the program started from source no longer leaves a console window open.

### Fixed

- Without the legacy engine, a damaged public key file caused an internal error instead of a message.

### Upgrade notes

- The program does not move the folders of earlier versions. Close it and move `keys`, `contacts`, `encrypted`, `decrypted`, `backup` and `logs` into `FSS_Data`. Until then your keys and contacts do not appear, but they are still in the old folders.
- After the move, versions up to 3.5.2 no longer find the folders.

Versions 3.5.3 and 3.5.4 were internal and were not published.

## [3.5.2] - 2026-12-31

Engine update. The FSS3 format does not change. Files, messages and keys created with 3.5.0 open with 3.5.2 and the other way round. If you only encrypt and decrypt with the desktop program, nothing changes for you.

### Added

- New engine, `fss_core_2_3_0.py`, in place of `fss_core_2_1_1.py`
- **Authentication to sites and programs (experimental)**, for developers. The normal `.fss3key` private key can be used both for files and to sign in. The engine derives a different sign-in key for each site or program and account, and never saves it. See [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md#8-authentication-experimental) and [SECURITY.md](SECURITY.md#authentication-to-sites-and-programs).

### Changed

- The encryption and decryption code is the same as in engine 2.1.1.
- The pages and functions of the program do not change. The desktop program does not use the authentication functions.

Version 3.5.1 and engine 2.2.0 were internal and were not published.

## [3.5.0] - 2026-12-23

Version 3 introduces the FSS3 format and a reorganised interface. **Version 2 cannot open content created with version 3.**

### Added

- **FSS3 format** with a new engine, `fss_core_2_1_1.py`. See [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md).
- **Hybrid post-quantum keys** that combine X25519 with ML-KEM-1024
- **Argon2id** for passwords, in place of PBKDF2
- **Generated passwords**: 12 random characters or a passphrase of 6 words, in addition to your own password
- **Messages with files.** A message and up to 5 files can be encrypted together in one `.fss3` file.
- **Contacts** page for the public keys of other people, with suggested names, rename, removal with restore, and backup
- **Email reading in Decrypt.** Encrypted text and attachments are found in pasted emails and in `.eml` and Outlook `.msg` files. If there are several, you can choose which one to open.
- **Text block with BEGIN and END lines**, found automatically inside a longer text or a quoted reply
- Conversion of text copied from QRVaultLink QR codes and SonarLink packets
- Password change and renaming for existing keys
- Option to add or omit the key reference in the names of encrypted files
- Warning before saving decrypted files that may contain programs or macros

### Changed

- The pages are now Key Generation, Encrypt, Decrypt, Multi Files, Contacts, Key Management, Audit log and About. Encrypt and Decrypt replace Text. Multi Files replaces File.
- Encrypted and decrypted results are saved in two separate folders, `encrypted` and `decrypted`.
- Private keys must always have a password. An unprotected key can no longer be created.
- Key files use the extensions `.fss3key` and `.fss3pub`.
- Each backup is saved in its own dated folder.
- The audit log identifies keys by a short reference and no longer contains the full fingerprint. It also records failed attempts to unlock a private key.
- Python 3.10 or later and `cryptography` 48 or later are required to run from source.

### Removed

- Creation of FSS2 content and RSA keys. Existing FSS1 and FSS2 content can still be opened with the original password or RSA key.
- The optional `pyperclip` dependency. The clipboard is now handled by the interface library.

### Upgrade notes

- Create a new key pair and exchange the new public keys with your contacts.
- Keep your RSA private keys for as long as you need the files encrypted with them.
- To update an old file, decrypt it and encrypt it again.
- FSS Mobile 0.5.3 uses the FSS2 format and cannot open FSS3 content.

## [2.0.1] - 2026-10-04

Security hardening release. No change to the encrypted file and text formats: everything encrypted with 2.0.0 opens with 2.0.1 and vice versa.

### Security
- Password-protected private keys are now written as PKCS#8 with **PBES2, PBKDF2-HMAC-SHA256 at 600,000 iterations and AES-256-CBC** — the same work factor FSS already used for password-encrypted files and texts. In 2.0.0 the protection parameters were chosen by the `cryptography` library (`BestAvailableEncryption`), which uses only 2,048 PBKDF2 iterations, making offline guessing of a stolen key file's password much cheaper.
- Keys created with 2.0.0 keep working unchanged; they keep their original (2,048-iteration) protection until they are re-encrypted (see `DOCUMENTATION.md`, section 9.3).

### Changed
- Core engine updated to `fss_core_1_1_1.py` (Core 1.1.1); GUI file renamed to `FileSecureSuite_2_0_1.py` (GUI 2.0.1). No interface or behaviour changes besides the key protection above.
- The new key files remain standard and OpenSSL-compatible (`openssl pkey` reads them with the key password).

## [2.0.0] - 2026-09-21

File Secure Suite 2.0.0 is a full rewrite: from a command-line menu tool to a native desktop GUI (PySide6), with a new authenticated container format. It replaces v1.0.5 as the current release.

### Added
- New cross-platform desktop GUI (Windows, Linux, macOS) replacing the old CLI menu interface
- Batch file encryption/decryption: up to 5 files at a time, up to 1 GiB combined, via drag-and-drop
- Text/Chat mode: encrypt or decrypt text/messages for pasting into any chat or email app, kept in memory, with an explicit **Save text…** button (nothing is written to disk automatically)
- Key Management panel: RSA-4096 key backup, public-key export (including as a QR code), and SHA-256 key fingerprint display
- Audit log with a live filter/search box, now also recording failed decrypt attempts (metadata only — no plaintext or key material)
- Results of file operations, key generation, and public-key export are saved automatically in the app's own folders (`files`, `keys`, `backup`); originals are never modified
- Key generation offers password protection for the private key by default, and asks for confirmation before creating an unprotected key
- Ready-to-run single-file **Windows executable** (built with PyInstaller), published as a zip on the Releases page, with a SHA-256 checksum and a detached GPG signature
- New authenticated **FSS2** container format (see `FORMAT_SPECIFICATIONS.md`)
- Non-blocking "weak password" warning (heuristic) shown during password entry, without blocking acceptance
- Self-clearing clipboard: text copied after decryption is cleared automatically after 15 seconds
- Persistent on-screen warnings that lost passwords/keys cannot be recovered (no backdoor, no master key)
- "About" panel with a responsible-use disclaimer and Lightning Network donation option

### Changed
- Default container format for new encryption is now **FSS2** (previously FSS1)
- Combined AES password policy: 12–128 characters, rejects highly repetitive passwords; RSA key-protection passwords additionally require an uppercase letter, a lowercase letter, a digit, and a symbol
- The 1 GiB size limit now applies to the **combined total** of a batch, not to each file individually
- Available-RAM safety margin raised from 3x to 5x the operation size, based on real memory profiling
- RSA public/private key encoding unchanged (PKCS#8 / SubjectPublicKeyInfo PEM, OpenSSL-compatible) but now generated and managed entirely from the GUI
- QR code generation now uses an embedded, trimmed copy of the Nayuki QR Code generator (MIT-licensed) instead of the external `qrcode` package
- Minimum supported Python version raised to 3.9+

### Removed
- External `qrcode` and `colorama` dependencies (no longer needed)
- Unused portions of the embedded QR generator's public API (binary-mode, ECI and Kanji segment support), which the app never calls

### Security
- FSS1 decryption is kept for backward compatibility with files created by earlier releases; it is never used to encrypt new data
- Release executable is distributed with a SHA-256 checksum signed with the author's GPG key (the executable itself is not code-signed with a Windows certificate)
- All file paths the app reads from or writes to reject symlinks and Windows reparse points
- No signing, verification, or identity-authentication functionality — File Secure Suite remains encryption-only and anonymous by design (a key identifies only itself, never a real-world identity)

### Fixed
- Numerous interface issues from internal testing: missing word-wrap on several labels, layout regressions in multi-button rows, and clipboard/audit-log edge cases

## [1.0.5] - 2025-12-03

- Command-line, menu-driven interface
- AES-256 password-based file and text encryption using the legacy FSS1 container
- Optional `colorama` (terminal coloring) and `qrcode`/`pyperclip` dependencies

---

*Internal development between these two releases went through many intermediate build numbers (GUI 1.1 → 1.5.x, core 1.0.5 → 1.1.0) that were never published individually. This changelog summarizes the net, user-visible differences between the two published releases rather than listing every internal build.*
