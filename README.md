# AdaCrypt

A special encrypter built on ACKMP-3/512 Adava Software system.

Experimental cryptographic research software — Adava Development Labs.

## Build (Linux, OpenSSL 3)

```sh
sudo apt install build-essential libssl-dev
make
make test
```

## Usage

```sh
./adacrypt keygen master.amk
./adacrypt encrypt master.amk message.txt message.adc
./adacrypt decrypt master.amk message.adc recovered.txt
```

Both participants must securely obtain the same 64-byte master key beforehand. Never publish or transmit it in plaintext. Only the .adc container needs to be transmitted.

## ACKMP-3/512 v1 format

All fields are binary, in order:

| Field | Bytes |
|---|---:|
| Magic (ACMKP3, 0x01, 0x00) | 8 |
| Random salt | 32 |
| Public K1 | L |
| Public K2 | L |
| MSG | L |
| HMAC-SHA-512 | 64 |

L is the plaintext length, inferred from (file size - 104)/3. Limit: 16 MiB plaintext. Empty files supported.

HKDF-SHA-512 uses the master key and salt with distinct ASCII info labels ACKMP-3/512/v1/encryption (32-byte output) and ACKMP-3/512/v1/authentication (64-byte output). K3 is the ChaCha20 keystream using the derived encryption key and zero 16-byte OpenSSL IV. Fresh random 32-byte salts are required for every encryption; the IV is fixed only because the derived key changes with the salt. MSG = plaintext XOR K1 XOR K2 XOR K3. HMAC authenticates all preceding bytes. The receiver verifies the tag before decrypting or creating output.

## Security notice

This is an experimental composition of established primitives, not an independently audited cipher. Public K1 and K2 cancel algebraically and add no confidentiality. Confidentiality depends on ChaCha20 and key derivation; a 512-bit master key does not imply 512-bit encryption security or perfect secrecy. No replay protection, forward secrecy or secure key storage is implemented. Files are processed in memory; memory cleansing is best effort. Outputs are created with restrictive permissions and never overwritten. Do not use for sensitive or production data.

Copyright (c) 2026 Adava Software.
