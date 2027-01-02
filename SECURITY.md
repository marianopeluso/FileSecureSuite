# Security

This document explains what File Secure Suite protects, what it does not protect and how to report a vulnerability.

## Supported versions

| Version | Security fixes |
|---|---|
| 3.x | Yes |
| 2.0.x | No, please upgrade to 3.x |
| 1.0.x | No, please upgrade to 3.x |

Only the latest release receives fixes.

## Report a vulnerability

Do not open a public issue for a vulnerability. Open the **Security** tab of the repository and choose **Report a vulnerability**. The report is private and visible only to the maintainer until a fix is available.

Include the version, a description of the problem and the steps to reproduce it. Never include a real password or private key. You will be credited in the release notes unless you prefer to remain anonymous.

## Review status

The FSS3 format has not had a formal independent cryptographic audit. Take this into account before you use the program for data whose exposure would have serious consequences.

- The algorithms come from the Python `cryptography` library. The program does not implement its own ciphers.
- The way X25519 and ML-KEM-1024 are combined follows an IETF draft, `draft-irtf-cfrg-hybrid-kems`, which is not a final standard.
- The engine is tested with official vectors from NIST, the RFCs and Wycheproof, and with altered and truncated containers.
- The authentication functions of the engine (FSS3-AUTH) are **experimental** and have had no independent review. The desktop program does not use them.
- The format is fully documented in [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md). Reviews are welcome.

## Cryptographic design

| Purpose | Algorithm |
|---|---|
| Content encryption | AES-256-GCM with a random 96-bit nonce and a 128-bit tag |
| Password derivation | Argon2id (RFC 9106) with 64 MiB of memory, 3 passes and 4 lanes |
| Key encryption | X25519 and ML-KEM-1024 (FIPS 203) joined with the universal combiner, SHA3-256 |
| Key derivation | HKDF-SHA-256 (RFC 5869) |
| Key fingerprint | SHA-256 of the public key |
| Random values | The secure generator of the operating system |

- Every encrypted item uses a new random salt, a new nonce and a new AES key.
- The whole header is authenticated. A change in any byte of the container makes decryption fail.
- No partial data is returned when decryption fails.
- A private key is always stored encrypted with a password.
- The content of the encrypted file includes the original file name. The name given to the encrypted file is a separate matter, described under *Metadata* below.

## Authentication to sites and programs

From version 2.3.0 the engine can use the FSS3 private key to sign in to a site or a program. The server stores only a public key, so there is no password or password hash to steal from it. Each challenge can be answered only by the matching key, is bound to the address, the account and the browser session, and expires after 60 seconds by default.

Before you use these functions, take these points into account.

- They are experimental and have had no independent review. Do not use them to protect services that matter.
- The server must delete each challenge at the first answer, limit the attempts, use HTTPS and create a new session after the sign-in. The engine cannot do this.
- The client must read the address from the browser and never from the page.
- A site that receives the FSS3 public key used for files can recognise the same person on other sites that receive it. The derived sign-in keys are different on every site.
- They do not protect an infected device or a session stolen after the sign-in.
- If the page itself opens the private key, whoever controls or imitates the site could steal the key and its password.
- If you lose the private key or its password, you also lose the access. If someone obtains both, they can open your files and sign in with your name.

## What the program protects

- **Confidentiality** of messages and files, provided that the password is strong or the private key has not been compromised.
- **Integrity** of encrypted content. A modified or incomplete container is refused.
- **Long-term confidentiality** in Keys mode. The hybrid design is intended to protect content recorded today against a future quantum computer.

## What the program does not protect

**A compromised computer.** Malware can read passwords while you type them, copy decrypted files or modify the program itself. No encryption program can prevent this.

**The identity of the sender.** There are no digital signatures. A message that opens correctly proves only that its author had your public key or knew the password. If someone uses your computer or your email account, they can write in your name. Confirm important messages through another channel.

**Replaced public keys.** A person who can alter your communications could send you their own key in place of the real one. Compare the whole fingerprint with the owner through a different channel.

**Weak passwords.** Anyone who obtains an encrypted file can try to guess its password without limits. Argon2id makes each attempt slower and more expensive but cannot protect a predictable password.

**Metadata.** Encryption does not hide who communicates with whom, when and how much. In particular:

- Multi Files keeps the original file name in the name of the encrypted file, for example `contract.pdf_2026-12-23_09-30-00.fss3`. A single file encrypted in Encrypt follows the same rule. Rename the encrypted file if its name reveals too much.
- In Keys mode the file name also ends with the key reference, the first 12 characters of the key fingerprint. Anyone who has the public key can recognise it. You can turn this off before encrypting.
- The size of the encrypted file reveals the approximate size of the content.
- Contact names are visible as file names in the `contacts` folder.

**Forward secrecy.** The same key pair is used until you replace it. If a private key and its password are compromised, all earlier content encrypted for that key can be read.

**Decrypted files.** Files in the `decrypted` folder, texts you save and the clipboard are not encrypted. Deleting a file does not guarantee that it cannot be recovered from the disk.

**Lost passwords and keys.** There is no recovery, no backdoor and no master key.

## Protective measures in the program

- Passwords must have from 12 to 128 characters. The program estimates their strength and asks for confirmation before it uses a weak one.
- Header fields and sizes are checked before any memory is allocated. Files that request excessive Argon2id resources are refused.
- File names found inside encrypted content are made safe before use. They cannot point to another folder.
- Automatic saving never overwrites existing files.
- Symbolic links and Windows reparse points are refused.
- The program's data folders are restricted to the current user account.
- Decrypted text copied with the button of the program is removed from the clipboard after 15 seconds, if it is still there.
- A warning appears before saving files that may contain programs, scripts or macros. The program does not scan for viruses.
- The program checks the key reference in the name of each contact file and refuses a contact whose key has changed. A person who can write in the folder could change both, so this does not replace the comparison of fingerprints.
- The encryption engines are loaded only from the folder of the program.
- A file opened with a double click is only loaded in its page. The password is always asked and a public key is saved only after you confirm. If a window is already open, the path of the file reaches it through a local channel reserved to the current user. The program does not use the network.

## Recommended practices

1. Use a generated passphrase, especially for private keys.
2. Share a password through a different channel from the encrypted content, for example by phone.
3. Compare the whole fingerprint of a new public key with its owner, in person or by voice.
4. Keep a backup of your private keys on another device, and keep the password somewhere else.
5. If you change the password of a private key, make a new backup. Earlier copies still open with the old password.
6. Delete decrypted files when you no longer need them.
7. Lock your computer when you leave it and use full disk encryption.
8. Verify every download as described in the [README](README.md#verify-the-download).

## Older formats

FSS1 and FSS2 content can be opened but not created. It is handled by a separate legacy engine, `fss_core_1_1_1.py`. FSS2 uses PBKDF2 for passwords and RSA-4096 for keys. **RSA is not resistant to quantum computers.** Encrypting a file again with FSS3 protects the new copy. It does not protect copies of the old file that someone may have already obtained.
