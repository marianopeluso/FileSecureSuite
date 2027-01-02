# User guide

This guide describes File Secure Suite 3.5.5. For a short introduction see the [README](README.md).

## Contents

1. [What the program does](#1-what-the-program-does)
2. [Password or keys](#2-password-or-keys)
3. [Key Generation](#3-key-generation)
4. [Contacts](#4-contacts)
5. [Encrypt](#5-encrypt)
6. [Decrypt](#6-decrypt)
7. [Multi Files](#7-multi-files)
8. [Key Management](#8-key-management)
9. [Audit log](#9-audit-log)
10. [Files and folders](#10-files-and-folders)
11. [Moving from version 2](#11-moving-from-version-2)
12. [How the encryption works](#12-how-the-encryption-works)
13. [Compatibility with other programs](#13-compatibility-with-other-programs)
14. [Limits](#14-limits)
15. [Problems and solutions](#15-problems-and-solutions)
16. [References](#16-references)

## 1. What the program does

File Secure Suite encrypts messages and files so that only the intended person can read them. You decide how to send the result: email, chat, cloud storage or a USB drive. The program does not send anything and does not connect to the Internet.

It is designed for ordinary exchanges between people. You do not need an account, a certificate or a central server. A key does not contain a name, an email address or any other personal information.

Three points are worth knowing from the start.

- **Lost passwords and keys cannot be recovered.** There is no backdoor and no master key.
- **An encrypted message does not prove who wrote it.** The program has no digital signatures.
- **Encryption protects the content, not the fact that you are communicating.** Your email provider still sees sender, recipient, time and size.

[SECURITY.md](SECURITY.md) describes the protection and its limits in detail.

## 2. Password or keys

| | Password | Keys |
|---|---|---|
| What you need to encrypt | A password | The recipient's public key |
| What the recipient needs | The same password | Their private key and its password |
| Main advantage | Simple and immediate | No secret has to be sent |
| Main risk | The password is weak or is intercepted | The public key was replaced by someone else |
| Suitable for | Personal archives, occasional exchanges | Regular exchanges with the same people |

### Choosing a password

You can enter your own password or let the program generate one.

| Option | Example | Strength |
|---|---|---|
| Your own password | | Depends on the password |
| Random characters | `k7#Qm2!xRp9@` | About 78 bits |
| Passphrase | `resurrect-navy-attribute-kilogram-submarine-flagstone` | About 77 bits |

These examples are public, so do not use them. A passphrase is easier to remember and to read aloud. When you enter a generated passphrase, letter case does not matter and spaces can replace the hyphens. Your own passwords must be entered exactly.

Every password must have from 12 to 128 characters. The program estimates the strength as weak, medium or strong. It accepts a weak password only after you confirm. The estimate for your own passwords is approximate.

Share a password through a different channel from the encrypted content. If you send the file by email, give the password by phone.

## 3. Key Generation

A key pair has two parts.

- The **public key** is for sharing. Other people use it to encrypt content for you.
- The **private key** is for you only. It decrypts the content encrypted with your public key.

To create a pair, enter a name such as "work" or "personal", choose a password and press the button. The name is used only in the file names. The password protects the private key and is always required. A generated passphrase is a good choice here because you will need it for a long time.

The program saves four files in the `keys` folder, inside `FSS_Data`.

| File | Content | Share it? |
|---|---|---|
| `..._private.fss3key` | Private key, encrypted with your password | **Never** |
| `..._public.fss3pub` | Public key | Yes |
| `..._public_qr.png` | Public key as a QR image | Yes |
| `..._info.txt` | Name, date and full fingerprint | Useful for comparing the fingerprint |

The file names contain the name you chose, the key reference and a random code. For example: `work_328C7D803601_c93d0c21ae41cf70_public.fss3pub`.

Make a backup as soon as you create a key. See [Key Management](#8-key-management).

### Fingerprint and key reference

The **fingerprint** identifies a public key. It has 64 characters, shown in groups of four. Two different keys have different fingerprints.

The **key reference** is the first 12 characters of the fingerprint. It is short and helps you recognise a key in file names and in the log. It is not enough to verify a key.

## 4. Contacts

Contacts stores the public keys that other people send you, apart from your own keys. Saved contacts are available each time you start the program and can be selected in Encrypt and Multi Files.

### Add a contact

1. Load the `.fss3pub` file you received or drag it into the page.
2. Check the name. The program suggests one from the file name and you can change it.
3. Press **Add contact**.
4. Compare the fingerprint with the owner before you use the key.

The program tells you if the key is already saved, if it is one of your own keys, or if you already have a different key with the same name. It never replaces a saved key.

### Compare the fingerprint

This check confirms that nobody replaced the key while it was being sent to you.

1. Contact the person through a different channel. If the key arrived by email, use a phone or video call or meet in person.
2. Ask them to read their fingerprint from the `_info.txt` file in their `keys` folder.
3. Follow the 16 groups under **SHA-256 fingerprint** in your Contacts page.
4. If even one group is different, do not use the key. Remove it and ask for it again.

### Remove and restore

**Remove** moves a contact to **Removed contacts**. From there you can restore it or delete it permanently. **Remove all contacts…** asks you to type REMOVE. The **Clear** buttons in other pages only empty the fields and never remove contacts.

### Back up contacts

**Back up contacts** shows the names that will be copied. Press **Back up now** to save them in a dated folder inside `backup`. **Restore from backup…** adds the contacts that are missing and never changes those already saved.

### If a contact is marked in red

The file no longer contains the key you saved, or it cannot be read. The program does not use it for encryption and does not include it in the backup. Remove it, then restore it from a backup or ask for the key again.

Contact names are visible as file names. Use initials or a nickname if you prefer not to show who you write to.

## 5. Encrypt

1. Write or paste a message, add files, or do both. You can add up to 5 files, with a total size of 1 GiB.
2. Choose **Password** or **Keys**. With Keys, choose a contact or load a public key.
3. Press **Encrypt**.

### A message without files

The result is a block of text.

```
-----BEGIN FSS3 MESSAGE-----
RlNTMwEBAQEBAAEAAAME3sj8nS7XG2b8AsK0f73UY9RHGXWnAaPzTJ2H1WUfUBghfQzHAFkdHdNN
CGxugCkR5dO3AYAzEpS16sapE/ITkbzahxKK9wTklSi+u0QqVaA10QbTB9+c1j1Ybj5BIw==
-----END FSS3 MESSAGE-----
```

Copy the whole block, including the first and last lines, into an email, a chat or a document. The program does not save it.

### Files, with or without a message

The result is one `.fss3` file in the `encrypted` folder, ready to be attached to an email. If a service accepts only text, **Export Base64 copy** creates a text version of the file.

### Names of encrypted files

| Content | Name of the encrypted file |
|---|---|
| A single file | `contract.pdf_2026-12-23_09-30-00_328C7D803601.fss3` |
| A message with files, or several files | `message_2026-12-23_09-30-00_328C7D803601.fss3` |

The final code is the key reference and appears only in Keys mode. It helps recipients with more than one key. It also lets anyone who has that public key recognise the recipient. Turn off **Add key reference to file name** if you prefer not to show it. The option is on each time you start the program.

The name of a single file remains visible in the encrypted name. Rename the `.fss3` file if necessary. The original name is also stored inside the encrypted content and is restored when the file is opened.

### Encrypting for yourself

You can choose your own public key as the recipient, for example to protect an archive. The program reminds you that only you will be able to open the content.

## 6. Decrypt

1. Paste the encrypted text or load a file. You can drag it into the page.
2. Enter the password or load your private key and enter its password.
3. Press **Decrypt**.

### What you can open

- A block of encrypted text, even inside a longer text or a quoted reply
- `.fss3` files and their `.b64` text copies
- Emails saved as `.eml` or as Outlook `.msg`
- Texts copied from QRVaultLink QR codes and from SonarLink
- Text and files in the old FSS2 and FSS1 formats

### Emails

The program looks for encrypted blocks in the text and for encrypted attachments. You do not need to save the attachments first. If there are several encrypted items, the first one is selected and the page tells you how many were found. Press **Choose another…** to open a different one. Blocks in the text come before attachments.

With some versions of Outlook you may need to drag the email to a folder first, and then from the folder to the program.

### After decryption

The message appears on the screen and the files are listed below it. **Nothing is written to disk until you save it.** Use **Save decrypted text…** for the message, the button next to a file to save it, or **Save all…** to save everything in one folder.

Saved content is no longer encrypted. The program warns you before it saves files that may contain programs or macros. It does not scan for viruses, so open only files you expect.

Text copied with the button of the program is removed from the clipboard after 15 seconds.

## 7. Multi Files

Use this page to encrypt or decrypt up to 5 separate files in one operation, with the same password or key. The total size is up to 1 GiB. Unlike Encrypt, it creates a separate `.fss3` file for each original.

- Encrypted files are saved in the `encrypted` folder.
- Decrypted files are saved **automatically** in the `decrypted` folder with their original names. If a name already exists, a number is added, for example `report (1).pdf`.
- Original files are never changed.
- If a file fails, the others are still processed and the reason is shown.

Decrypted files can be read by anyone who opens the folder. Delete them when you no longer need them.

An encrypted message that contains text must be opened in Decrypt. Emails must be opened in Decrypt too.

## 8. Key Management

This page is for your own keys.

| Function | What it does |
|---|---|
| Export public key | Creates the public key again from the private key, for example if you lost the file |
| Change password | Saves the private key with a new password. The key and its fingerprint do not change. |
| Rename | Changes the name in all the files of a key pair |
| Back up | Copies the selected key files to a dated folder inside `backup` |

### Backups

Each backup has its own folder, for example `FSS_Data/backup/keys_2026-12-23_09-30-00`, and never replaces an earlier one. The files keep their original names.

- The `backup` folder is on the same disk as the program. Copy it to a USB drive or another device.
- Keep the password in a different place from the key.
- **If you change the password of a key, earlier backups still open with the old password.** Make a new backup, check it, and delete the old copies if the old password is no longer safe.

To restore a key, copy its files from the backup to the `keys` folder.

### Key files

Do not edit a key file. Any change makes a private key unusable, and the program cannot tell a wrong password from a damaged file. You can rename the files, because a key is recognised by its content.

## 9. Audit log

The log records the date, the operation, the method and the result. It includes failed attempts, such as a wrong password for a private key. You can filter it by typing a word such as FAILED.

It never contains messages, file names, passwords or keys. Operations with keys show the key reference, so a person who reads the log and has a public key can see when that key was used.

The log is the file `FSS_Data/logs/encryption_audit.log`. You can delete it at any time and the program will create a new one.

## 10. Files and folders

The program saves everything in the folder `FSS_Data`, which it creates next to the program file the first time it saves something. It works from any writable folder, including a USB drive. Two copies in different folders do not share any data.

| Folder inside `FSS_Data` | Content | Encrypted |
|---|---|---|
| `keys` | Your key pairs | Private keys only |
| `contacts` | Public keys of other people. Removed contacts are in `contacts/removed`. | No |
| `encrypted` | Encrypted files, messages with files and Base64 copies | Yes |
| `decrypted` | Decrypted files | **No** |
| `backup` | Copies of keys and contacts | Private keys only |
| `logs` | Audit log | No |

To move the program to another place, move `FSS_Data` with it. If the folder of the program is synchronised with a cloud service, the content of `decrypted` is uploaded too.

Versions up to 3.5.2 kept these folders next to the program. To go on using them, close the program and move them into `FSS_Data`.

### Open files with a double click (Windows only)

In Windows the program gives an icon to its files and opens them with a double click. It does this by itself the first time it starts, for your user only and without administrator rights.

| File | Opens in |
|---|---|
| Encrypted file (`.fss3`) | Decrypt, with the file loaded |
| Public key (`.fss3pub`) | Contacts. The key is saved only when you press **Add contact**. |
| Private key (`.fss3key`) | Key Management |

The program only loads the file. It always asks for the password. If a window of the program is already open, the file opens there.

If another program already opens one of these types, File Secure Suite does not replace it. To choose which types to connect, use the ticks in **About**, under **Open files with a double click**. The program remembers the ticks you remove.

If you move the program, start it once from its new place and the double click works again.

### Uninstall

In Windows, remove the ticks in **About**, under **Open files with a double click**. Copy your keys and contacts elsewhere if you still need them, then delete the folder.

## 11. Moving from version 2

Install version 3 in a new folder and keep version 2 until you have finished.

| Item from version 2 | In version 3 |
|---|---|
| Files and texts encrypted with a password | Open in Decrypt with the same password |
| Files and texts encrypted with RSA | Open in Decrypt with your old private key (`.pem`) |
| RSA keys | Used only to open old content |
| FSS1 content from version 1 | Can still be opened |

1. Create a new key pair in version 3.
2. Send the new public key to your contacts and ask for theirs.
3. Keep your old RSA keys (`.pem` files) and their passwords in a safe place. Version 3 uses them only to open old content. New keys have the extensions `.fss3key` and `.fss3pub`.
4. If you want to protect an old file with FSS3, decrypt it and encrypt it again. There is no automatic conversion.

**Version 2 cannot open FSS3 content.** Your correspondents need version 3 to read what you send.

Encrypting an old file again protects the new copy. Anyone who already obtained the RSA version still has it.

Old content requires the file `fss_core_1_1_1.py`, which is included in the executable. If you run from source and the file is missing, the program shows a red message and works normally with FSS3 content.

## 12. How the encryption works

### Password mode

1. The password is processed with Argon2id, which uses 64 MiB of memory for each attempt. This makes large numbers of guesses expensive.
2. HKDF-SHA-256 derives an AES key.
3. AES-256-GCM encrypts the content and protects it from changes.

### Keys mode

1. The program generates new random secrets for each item.
2. Two methods protect them with the recipient's public key: X25519, widely used today, and ML-KEM-1024, the NIST standard designed to resist quantum computers.
3. The results of both are combined to derive the AES key. An attacker would have to break both methods.
4. AES-256-GCM encrypts the content.

The private key is itself stored in a container protected in password mode. Its security therefore also depends on its password.

### One key for files and sign-in

From engine 2.3.0 the same private key that opens your files can also sign you in to sites and programs that support FSS3 authentication. The engine derives a separate sign-in key for each site or program and for each account. It is never saved, and it cannot open your files.

This function is **experimental** and has not had an independent review. It is a component for developers. File Secure Suite for desktop does not use it and still does not connect to the Internet. The details are in [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md#8-authentication-experimental).

### Why post-quantum

A large quantum computer could break RSA and X25519. No such machine is known today, but someone could record encrypted content now and try to open it in the future. ML-KEM-1024 is intended to prevent this. AES-256 with a strong password is not affected in the same way.

### Base64

Base64 is a way to write binary data as text. It is not encryption. The text block is safe because its content was already encrypted.

The exact format is in [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md).

## 13. Compatibility with other programs

FSS3 is a format of its own. OpenPGP, GnuPG, OpenSSL and SSH cannot open its files or use its keys.

| Need | Suitable tool |
|---|---|
| Encrypt messages and files between people who use File Secure Suite | File Secure Suite |
| Exchange encrypted email with PGP users | OpenPGP or GnuPG |
| Sign documents or prove who wrote a message | OpenPGP, GnuPG or a digital signature service |
| Encrypt for several recipients at once | OpenPGP or GnuPG |
| Connect to a remote computer | SSH |
| Protect a whole disk | BitLocker, FileVault, LUKS or VeraCrypt |

Content encrypted **with a password** in the FSS3 format can also be opened by other programs of the same author that support FSS3. Keys are used only by File Secure Suite for desktop.

## 14. Limits

| Item | Limit |
|---|---|
| Files in one operation | 5 |
| Total size of the files | 1 GiB |
| Message | 1 MiB of text |
| Email file | 32 MiB |
| Password | 12 to 128 characters |
| Recipients of one item in Keys mode | 1 |

Files are processed in memory. The program checks the available memory before it starts, and large files may need several times their size.

## 15. Problems and solutions

| Message | What to do |
|---|---|
| Wrong password. | Check capital letters, spaces and keyboard layout. If the password is certainly correct, the file may be damaged. |
| This private key does not open this file because it was encrypted for another key. | Compare the key reference shown with the one at the end of the file name and load the matching key. |
| Wrong password for this private key. | Check the password. If you changed it, an older copy of the key may still have the old one. |
| The file is damaged or has been altered. | Ask for the file again. For text, copy the whole block with the BEGIN and END lines. |
| The FSS3 block is incomplete: its END line is missing. | Copy the text again, up to the END line. |
| No encrypted text or encrypted attachment was found in this email. | Save the attachment and load it. To encrypt a whole email, use Encrypt. |
| Not enough free memory for this operation. | Close other programs or use a smaller file. |
| The legacy engine is not loaded | Put `fss_core_1_1_1.py` next to the program and start it again. It is needed only for old files. |
| The program does not start and mentions ML-KEM | Update the library with `pip install -U cryptography`. |
| Windows shows a warning when you start the executable | Verify the download as described in the [README](README.md#verify-the-download). |

If the problem remains, open an [issue](https://github.com/marianopeluso/FileSecureSuite/issues). Do not include passwords, private keys or confidential files.

## 16. References

- [FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 197, AES](https://csrc.nist.gov/pubs/fips/197/final)
- [RFC 9106, Argon2](https://www.rfc-editor.org/rfc/rfc9106.html)
- [RFC 7748, X25519](https://www.rfc-editor.org/rfc/rfc7748.html)
- [RFC 5869, HKDF](https://www.rfc-editor.org/rfc/rfc5869.html)
- [Hybrid KEM combiners, IETF draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/)
- [NIST Post-Quantum Cryptography project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [EFF wordlists for passphrases](https://www.eff.org/dice)
