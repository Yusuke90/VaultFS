# VaultFS

VaultFS is a Linux filesystem written in C with FUSE 3 and OpenSSL. Applications read and write ordinary files through a mount. VaultFS encrypts their contents before writing them to disk and verifies them before returning plaintext.

For example, saving `Hello Mark` creates a **10-byte file** in the mount and a **46-byte file** in the backing directory. The extra 36 bytes hold the file header, including the nonce and authentication tag.

**Status** · Working prototype tested on Ubuntu under WSL2. Use disposable data. See [limitations](#limitations) before trying it.

## Quick start

On Ubuntu, use a Linux filesystem such as your WSL home directory. The kernel must support FUSE and `openat2`, with `/dev/fuse` and `/proc` available.

Run these commands from the repository root.

```bash
sudo apt update
sudo apt install build-essential pkg-config fuse3 libfuse3-dev libssl-dev python3 util-linux xxd
make
```

### Create and mount a test vault

Use a **new** vault path and an empty mount directory. Keep both outside the repository. In the first terminal, run

```bash
mkdir -p "$HOME/vaultfs-mount"
./vaultfs init "$HOME/vaultfs-demo"
./vaultfs mount "$HOME/vaultfs-demo" "$HOME/vaultfs-mount" -f -s
```

Choose a password at initialization and enter it again to mount. Leave this terminal running. The `-f` flag keeps VaultFS in the foreground. **Always use `-s`** so only one request modifies a file at a time.

### Compare the two views

In a second terminal, verify that the mount is active before writing.

```bash
M="$HOME/vaultfs-mount"
V="$HOME/vaultfs-demo"
if findmnt -rn -M "$M" -t fuse.vaultfs; then
    printf 'Hello Mark' > "$M/hello.txt"
    cat "$M/hello.txt"
    echo
    stat -c '%s bytes  %n' "$M/hello.txt" "$V/data/hello.txt"
    xxd "$V/data/hello.txt"
fi
```

The mount returns `Hello Mark`. The backing file starts with `VFIL` and version 1. Its nonce, tag and ciphertext will vary between writes.

### Lock and reopen

```bash
fusermount3 -u "$HOME/vaultfs-mount"
```

To reopen, run the same `mount` command again and enter the password. Run `init` only once per vault. Keep `metadata.bin` with the entire `data/` directory when backing up an unmounted vault. Losing the metadata loses access to the file key, even with the password.

## VaultPad

VaultPad is an optional PyQt5 editor for UTF-8 text notes up to 2 MiB in the vault root. It supports creating a vault, opening an existing one, filtering filenames, saving copies and locking on exit.

![VaultPad demo showing the note list, text editor and save controls](docs/vaultpad.png)

*Editor preview in demo mode. Demo notes are temporary and disappear on exit.*

```bash
sudo apt install python3-pyqt5
/usr/bin/python3 vaultpad_gui.py
```

Run the editor beside the compiled `vaultfs` binary in a graphical Linux or WSLg session. Unmount any CLI session using the same vault first. Select **Open existing vault** and choose the folder containing `metadata.bin` and `data/`. VaultPad manages its own temporary mount. Use **Lock and exit** when finished.

For a temporary editor preview, run `/usr/bin/python3 vaultpad_gui.py --demo`.

## How it works

```mermaid
flowchart LR
    A[Shell or VaultPad] <-->|Plaintext| B[Linux VFS and FUSE]
    B <-->|File operations| C[VaultFS]
    C <-->|Encrypted files| D[data/]
    E[metadata.bin] -->|Wrapped file key| C
```

### Unlocking the vault

1. Initialization generates a random 256-bit data encryption key (DEK) and a salt.
2. scrypt derives a key encryption key (KEK) from the password and salt. AES-256-GCM encrypts the DEK with that KEK.
3. The 100-byte `metadata.bin` stores the format identifier, version, scrypt parameters, salt, wrapping nonce, encrypted DEK and tag.
4. On mount, VaultFS derives the KEK again and authenticates the encrypted DEK. A failed check prevents unlocking. On success, FUSE callbacks access the DEK through the mount's `VaultContext`.

### Reading and writing files

Each regular file has a fixed header followed by ciphertext. Multi-byte integers use big-endian order.

| Byte offset | Length | Field |
|---:|---:|---|
| 0 | 4 | Magic bytes `VFIL` |
| 4 | 4 | Format version |
| 8 | 12 | File nonce |
| 20 | 16 | AES-GCM authentication tag |
| 36 | Variable | Ciphertext |

- **Create** writes an authenticated empty file. Its backing file occupies 36 bytes.
- **Read** authenticates and decrypts the file before copying the requested byte range to the caller.
- **Write and truncate** authenticate the previous contents, apply the change in memory, zero-fill gaps and re-encrypt with a fresh nonce. VaultFS syncs a temporary file and renames it over the previous version.
- **File size** is the backing size minus the header. A size lookup alone does not authenticate the file.

## Integration tests

With a **disposable CLI vault mounted**, run the following from the repository root in the second terminal, before unmounting.

```bash
python3 tests/test_mount.py "$HOME/vaultfs-demo" "$HOME/vaultfs-mount"
```

The test creates a unique directory and checks empty files, header bytes, reported sizes, readback, nonce changes, offset writes, truncation, zero-filled gaps, append and rename. It deliberately modifies one ciphertext byte in its own test file, expects a read error, restores the byte and checks recovery.

For a separate persistence check, unmount, try a wrong password, then remount with the correct one and read `hello.txt` again.

## Source map

| File | Responsibility |
|---|---|
| `src/main.c` | CLI initialization and mount lifecycle |
| `src/operations.c` | FUSE callbacks, directory handling and logical file sizes |
| `src/vault.c` | Vault initialization, key wrapping, unlocking and metadata persistence |
| `src/crypto.c` | OpenSSL random generation, scrypt and AES-GCM |
| `src/file_crypto.c` | File headers, whole-file encryption and disk I/O |
| `src/utils.c` | Terminal password input and integer serialization |
| `vaultpad_gui.py` | Vault selection, mounting and note editing |
| `tests/` | Component and integration tests |

## Limitations

- **Metadata remains visible.** Filenames, directory structure, timestamps and file sizes are observable. An unlocked mount exposes plaintext to processes with access to it.
- **Authentication has a scope.** A modified ciphertext fails verification. The format does not bind files to paths or detect deletion, substitution of another valid file from the same vault, or rollback to an older valid copy.
- **Whole-file processing costs memory and time.** The backend limits plaintext to 64 MiB per file. Even a small edit can require decrypting and rewriting the whole file.
- **Single-threaded operation is required.** Use one mount per vault and avoid modifying the backing directory directly. Atomic replacement applies to each write operation. A sequence of writes is not a transaction.
- **Linux-specific prototype.** The implementation uses owner-only backing permissions and does not support the full range of POSIX filesystem semantics. It has not undergone an independent security audit.

## Roadmap

- Enforce single-threaded operation in the CLI and extend failure-recovery tests.
- Benchmark whole-file I/O and explore authenticated block-level storage.
- Investigate hash-chained audit logging and rollback detection.
