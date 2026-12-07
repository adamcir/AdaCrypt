# AdaCrypt

An experimental encrypter based on ACMKP-3/512 (AdaCrypt Multi Key Protocol 3/512) by Adava Software.

Experimental cryptographic research software — Adava Development Labs.

## How ACMKP-3/512 works

![ACMKP-3/512 v2 encryption and authentication overview](docs/ackmp3-overview.svg)

Both participants use the same pre-shared 512-bit Master Key locally. Fresh per-message working keys protect the contents with Threefish-512 and HMAC-SHA-512. Only the encrypted `.adc` container is transferred. The receiver verifies the authentication tag before recovering the plaintext. Sensitive memory buffers are cleansed on a best-effort basis.

The diagram is a conceptual overview, not a security guarantee. Security must depend on secret keys, not on hiding the algorithm.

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

## ACMKP-3/512 v2 format

All fields are binary, in order:

| Field | Bytes |
|---|---:|
| Magic (ACMKP3, 0x02, 0x00) | 8 |
| Random salt | 32 |
| Public K1 | L |
| Public K2 | L |
| MSG | L |
| HMAC-SHA-512 | 64 |

L is the plaintext length, inferred from (file size - 104)/3. Limit: 16 MiB plaintext. Empty files supported.

HKDF-SHA-512 derives two 64-byte secrets using the master key and salt, with distinct ASCII info labels ACKMP-3/512/v2/encryption-seed and ACKMP-3/512/v2/authentication. These legacy HKDF labels are intentionally retained for compatibility with existing v2 ciphertext after the protocol rename. The final Threefish key is HMAC-SHA-512(authentication secret, encryption seed). K3 is Threefish-512 in counter mode: 72 rounds, zero tweak, 64-byte blocks with a little-endian 64-bit counter starting at zero and remaining bytes zero. Fresh random 32-byte salts are required for every encryption. MSG = plaintext XOR K1 XOR K2 XOR K3. HMAC authenticates all preceding bytes. The receiver verifies the tag before creating output.

Both derived secrets are inputs to the final encryption key, so merely skipping tag verification does not compensate for an incorrect authentication secret. Possession of the final encryption key itself still permits decryption. This construction is experimental and unaudited.

Version 1 ciphertext is not supported by version 2; retain the old executable for migration. Master keys remain 64 bytes.

Run `./adacrypt selftest` for the Threefish-512 zero-key/zero-block known-answer test.

## Security notice

This is an experimental composition of established primitives, not an independently audited cipher. Public K1 and K2 cancel algebraically and add no confidentiality. Confidentiality depends on Threefish-512 and key derivation; a 512-bit master key does not establish 512-bit security or perfect secrecy. No replay protection, forward secrecy or secure key storage is implemented. Files are processed in memory; memory cleansing is best effort. Outputs are created with restrictive permissions and never overwritten. Do not use for sensitive or production data.

Copyright (c) 2026 Adava Software.
