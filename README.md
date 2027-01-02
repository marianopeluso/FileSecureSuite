# File Secure Suite

**File Secure Suite** is a free and open source desktop program that encrypts messages and files with a password or with public key cryptography. It runs entirely on your computer. There are no accounts, no cloud, no telemetry and no network connections.

Version 3 introduces **FSS3**, a new encrypted format designed to resist future quantum computers.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)

> Secret is what you hide. Private is what you choose to reveal. Privacy is the power to selectively reveal oneself to the world. You don't need something to hide to need privacy.
>
> Inspired by Eric Hughes, *A Cypherpunk's Manifesto*, 1993

## Main features

- **Password encryption** with AES-256-GCM and Argon2id. Use your own password or let the program generate random characters or a passphrase.
- **Key encryption** with a hybrid of X25519 and ML-KEM-1024, the NIST post-quantum standard. An attacker would have to break both.
- **Messages and files together.** Encrypt a message, up to 5 files, or both in one `.fss3` file.
- **Email support.** Decrypt finds the encrypted text and attachments inside a pasted email or an email file (`.eml` or Outlook `.msg`).
- **Multi Files** encrypts or decrypts up to 5 separate files in one operation.
- **Contacts** stores the public keys you receive, apart from your own keys.
- **Key Management** covers backup, public key export with QR image, password change and renaming.
- **One key for files and sign-in (experimental).** The engine can also use your FSS3 key to sign in to sites and programs that support it. This is for developers. The desktop program does not have a page for it yet. See [Authentication](FORMAT_SPECIFICATIONS.md#8-authentication-experimental).
- **Icons and double click (Windows only).** Encrypted files and keys have their own icon and open in the right page of the program. You can turn this off in About.
- **Audit log** without messages, file names, passwords or keys.
- **Old files.** Files created with FSS1 and FSS2 can still be opened.

## Before you use it

- **There is no password recovery.** If you lose the password or the private key, nobody can recover the data.
- **The program does not prove who wrote a message.** It has no digital signatures by design. Anyone who has your public key can encrypt a message for you.
- **The FSS3 format has not had a formal independent cryptographic audit.** The algorithms are established, but the format that combines them is new. See [SECURITY.md](SECURITY.md#review-status).

## Download for Windows

The program is a single file for Windows 10 or 11 (64-bit). You do not need Python and there is nothing to install.

1. Download `filesecuresuite_3_5_5.zip` from the [Releases](https://github.com/marianopeluso/FileSecureSuite/releases) page.
2. Verify the download as described below.
3. Extract the zip into a folder of its own, on your disk or on a USB drive, and start `FileSecureSuite_3_5_5.exe`. The folder must be writable, so avoid `C:\Program Files`.
4. If you come from an earlier version, see [Upgrading from 3.5.0 or 3.5.2](#upgrading-from-350-or-352).

The executable is not signed with a Windows certificate. Windows SmartScreen or an antivirus program may show a warning. For this reason every release includes a SHA-256 checksum signed with the author's GPG key.

### Verify the download

Each release contains three files.

| File | Content |
|---|---|
| `filesecuresuite_3_5_5.zip` | The program and a copy of the author's public GPG key |
| `filesecuresuite_3_5_5.zip.sha256` | The SHA-256 checksum of the zip |
| `filesecuresuite_3_5_5.zip.sha256.asc` | The GPG signature of the checksum |

Use the GPG key published in this repository, [`filesecuresuite.asc`](filesecuresuite.asc), and not the copy inside the zip. A modified zip could contain a modified key. The fingerprint of the key is:

```
0FD9 7EB8 55F7 C5BB 1048 D424 F204 94B9 FAB5 3C10
```

In PowerShell:

```powershell
# 1. The two values must be identical
(Get-FileHash filesecuresuite_3_5_5.zip -Algorithm SHA256).Hash
Get-Content filesecuresuite_3_5_5.zip.sha256

# 2. The signature must be good and the fingerprint must match (requires GnuPG)
gpg --import filesecuresuite.asc
gpg --fingerprint mariano@peluso.me
gpg --verify filesecuresuite_3_5_5.zip.sha256.asc filesecuresuite_3_5_5.zip.sha256
```

GnuPG reports a good signature and may add that the key is not certified. This is expected. What matters is that the fingerprint matches.

## Run from source

You need Python 3.10 or later and a graphical desktop (Windows, Linux or macOS).

```bash
git clone https://github.com/marianopeluso/FileSecureSuite.git
cd FileSecureSuite
pip install -r requirements.txt
python FileSecureSuite_3_5_5.py
```

| Library | Purpose |
|---|---|
| [PySide6](https://pypi.org/project/PySide6/) | Interface |
| [cryptography](https://pypi.org/project/cryptography/) 48 or later | All cryptographic algorithms, including ML-KEM |

The program consists of three files and a folder of icons that must stay together.

| File | Purpose |
|---|---|
| `FileSecureSuite_3_5_5.py` | Interface and file handling |
| `fss_core_2_3_0.py` | FSS3 engine, required. It also contains the experimental authentication functions. |
| `fss_core_1_1_1.py` | Legacy engine, used only to open old FSS1 and FSS2 files. Without it the program starts and reports that old files cannot be opened. |
| `icons` | Icon of the program and, in Windows, of its files. Without this folder the program works but has no icons. |

## Quick start

**With a password**

1. Open **Encrypt**, write a message or add files, choose **Password** and press **Encrypt**.
2. Send the encrypted text or the `.fss3` file. Give the password to the recipient through a different and secure channel.
3. The recipient opens **Decrypt**, loads the content, enters the password and presses **Decrypt**.

**With keys**

1. Create your key pair in **Key Generation** and send the public key (`.fss3pub`) to the people you communicate with.
2. Save the public keys you receive in **Contacts** and compare their fingerprints with the owners.
3. In **Encrypt**, choose **Keys** and select the contact. Only that person can open the content.

The complete guide is in [DOCUMENTATION.md](DOCUMENTATION.md).

## Upgrading from 3.5.0 or 3.5.2

Earlier versions kept the folders `keys`, `contacts`, `encrypted`, `decrypted`, `backup` and `logs` next to the program. Version 3.5.5 keeps them inside one folder, `FSS_Data`. It does not move the old ones.

1. Close the program.
2. Create a folder named `FSS_Data` next to the program, if it is not there yet.
3. Move the old folders into `FSS_Data`.

Until you do this your keys and contacts do not appear in the program, but they are still in the old folders. After the move, versions up to 3.5.2 no longer find them.

## Upgrading from version 2

- Version 3 opens files and texts created with version 2, with a password or with an RSA key.
- Version 3 creates only FSS3 content. **Version 2 cannot open it**, so your correspondents need to upgrade too.
- RSA keys cannot encrypt new content. Create a new key pair and exchange the new public keys.
- Keep your old RSA private keys for as long as you need the files encrypted with them.
- The results of version 2 are not moved or changed.

Details are in [Moving from version 2](DOCUMENTATION.md#11-moving-from-version-2).

## Android app

[FSS3 Mobile](https://github.com/marianopeluso/FSS-Mobile) is the Android companion of version 3. It encrypts messages and files up to 25 MB with a password, and what you encrypt on the phone opens on the desktop and the other way round. Content encrypted with keys opens only on the desktop.

The older app, [FSS Mobile 0.5.3](https://github.com/marianopeluso/FSS-Mobile/releases/tag/v0.5.3), works with version 2 and uses RSA keys. Version 3 opens the texts and files encrypted with it, if you have the RSA private key. FSS Mobile cannot open FSS3 content.

## Where your data is stored

The program saves everything in the folder `FSS_Data`, next to the program file. To move the program to another place, move this folder with it.

| Folder inside `FSS_Data` | Content |
|---|---|
| `keys` | Your key pairs. Private keys are always protected by a password. |
| `contacts` | Public keys of other people |
| `encrypted` | Encrypted results |
| `decrypted` | Decrypted files, **readable by anyone who can open the folder** |
| `backup` | Copies of keys and contacts, in dated folders |
| `logs` | Audit log |

In Windows the program also writes a few entries in the registry of the current user, for the icons and the double click. They contain the path and the version of the program and no personal data. Remove the ticks in **About** before you delete the program.

## Documents

| Document | Content |
|---|---|
| [DOCUMENTATION.md](DOCUMENTATION.md) | Complete user guide |
| [SECURITY.md](SECURITY.md) | What the program protects, its limits, how to report a vulnerability |
| [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md) | The FSS3 format byte by byte, and the older formats |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to report bugs, contribute and build the executable |
| [CHANGELOG.md](CHANGELOG.md) | Changes in each release |

## Responsible use

File Secure Suite protects private conversations, sensitive documents and personal data. Use it responsibly, within the law and with respect for the privacy of others. The software is provided as is, without warranty. The author is not liable for how it is used.

## Support the project

You can support the development with a Lightning Network donation.

```
lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrdakj7tnhv4kxctttdehhwm30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq
```

Questions and ideas are welcome in [Issues](https://github.com/marianopeluso/FileSecureSuite/issues) and [Discussions](https://github.com/marianopeluso/FileSecureSuite/discussions).

## License

[MIT License](LICENSE). The program also contains the QR Code generator by [Project Nayuki](https://www.nayuki.io/page/qr-code-generator-library) (MIT License) and the [EFF Large Wordlist](https://www.eff.org/dice) by Joseph Bonneau, Electronic Frontier Foundation (CC BY 3.0 US), from which four hyphenated words were removed.
