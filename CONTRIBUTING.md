# Contributing

Bug reports, suggestions and pull requests are welcome. The project has a single maintainer, so a reply may take some time.

## Before you start

- For a **vulnerability**, follow the private procedure in [SECURITY.md](SECURITY.md#report-a-vulnerability).
- For everything else, open an [issue](https://github.com/marianopeluso/FileSecureSuite/issues). Discuss large changes before you start working on them.

## Report a bug

Include the following information.

- The operating system and, if you run from source, the Python version
- The versions shown at the bottom of the side menu, for example GUI 3.5.5 and Core 2.3.0
- The steps to reproduce the problem
- What you expected and what happened
- The complete error message

Remove private file names and paths. Never share a password or a private key.

## Suggest a feature

Describe the problem you want to solve and who would benefit. The program has a limited scope and few dependencies. Features that add complexity or new libraries are evaluated with care, because every addition is more code to verify.

## Set up the project

```bash
git clone https://github.com/marianopeluso/FileSecureSuite.git
cd FileSecureSuite
pip install -r requirements.txt
python FileSecureSuite_3_5_5.py
```

## Structure

| File | Role |
|---|---|
| `FileSecureSuite_3_5_5.py` | Interface, file handling, contacts, email reading |
| `fss_core_2_3_0.py` | FSS3 engine. It receives bytes, passwords and keys and returns bytes. The last section contains the experimental authentication functions. |
| `fss_core_1_1_1.py` | Legacy engine for FSS1 and FSS2, read only in this version |
| `icons` | Icon of the program and of its file types in Windows |

## Rules for the code

- **Keep the engine separate.** `fss_core_2_*.py` must contain no interface, network, logging or file system code. Every cryptographic choice belongs there.
- **Do not weaken security defaults.** State clearly in the pull request any change to algorithms, parameters or limits.
- **Do not change the FSS3 format in place.** A change to the byte layout requires a new format version and an update of [FORMAT_SPECIFICATIONS.md](FORMAT_SPECIFICATIONS.md).
- **Preserve access to existing files.** FSS3, FSS2 and FSS1 content must remain readable.
- **Never log secrets.** Passwords, keys, messages and file names must not appear in the log.
- **Write simple interface texts.** Use short sentences and plain words, and tell the user what to do next.

## Before you submit

1. Compile the files you changed with `python -m py_compile`.
2. Encrypt and decrypt a message, a file and a message with files, in both modes.
3. Check that a wrong password, a wrong key and an altered file are refused.
4. Open an old FSS2 file if you changed the reading of old formats.
5. Update [CHANGELOG.md](CHANGELOG.md) and the documents affected by the change.

Keep each pull request focused on a single change and explain what it does and why.

## Build the Windows executable

PyInstaller builds a Windows executable only on Windows. Use a clean virtual environment.

```
pip install -r requirements.txt pyinstaller
pyinstaller --onefile --windowed --icon icons\FileSecureSuite.ico --icon icons\fss3.ico --icon icons\fss3key.ico --icon icons\fss3pub.ico --add-data "icons;icons" --name FileSecureSuite_3_5_5 FileSecureSuite_3_5_5.py
```

The result is `dist\FileSecureSuite_3_5_5.exe`. Both engines are included automatically when the three files are in the same folder. Keep the icons in this order, because Windows finds the icon of each file type by its number. Check the About page of the executable before you distribute it.

Do not commit executables, archives or checksums. They belong to the Releases page.

## Versions

The interface and the engine have separate version numbers. A change to the interface does not require a new engine. The major version changes when the encrypted format changes.

## License

By contributing you agree that your contribution is released under the [MIT License](LICENSE).
