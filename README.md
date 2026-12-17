# VaultFS

An ongoing systems programming project implementing a
user-space encrypted filesystem in C using Linux FUSE.

## Current Progress

- FUSE application scaffolding
- Command-line argument handling
- Backing directory resolution
- Filesystem path translation and error handling

## Roadmap

- Passthrough filesystem operations
- Transparent file encryption and decryption
- AES-256-GCM authenticated encryption
- Password-based key derivation
- Tamper detection
- Hash-chained forensic audit logging
- Performance benchmarking

## Technology Stack

- C
- Linux
- libfuse3
- OpenSSL (planned)
- Make

## Status

Under active development. Filesystem operations and
encryption are not yet implemented.
