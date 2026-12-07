# AdaCrypt

ACMKP-3/512 — AdaCrypt Multi Key Protocol 3/512.

Experimental cryptographic research software by Adava Development Labs.

## Build (Linux, OpenSSL 3)

```sh
sudo apt install build-essential libssl-dev
make
make test
```

## Usage

```sh
./adacrypt keygen Adam
./adacrypt token init Adam ask0.img
./adacrypt encrypt Adam message.txt message.adc
./adacrypt decrypt Adam message.adc recovered.txt
```

Key generation creates a named profile in ~/.adacrypt/keys/NAME with independently generated 64-byte K1.lsk, K2.psk and K4.uk files. Directories must be private and owned by the current user. Existing profiles are not overwritten. Names may contain ASCII letters, digits, underscores and hyphens (1–64 characters).

Token initialization generates an independent K3 and creates a new 512-byte ASK-0 image protected by K4. Keep a secure backup of this image and all three local keys. Reinitializing a token generates a different K3 and cannot recover old ciphertext.

Encrypt and decrypt prompt for the ASK-0 path, or accept it as the final command-line argument. A regular image file or readable raw partition is supported. On Linux, use `sudo ./adacrypt token install Adam /dev/sdb1` to generate and install a new ASK-0 record directly in memory without a temporary image file. Replace the example device with your actual dedicated USB partition, identified using `lsblk -o NAME,SIZE,MODEL,TRAN,FSTYPE,MOUNTPOINTS`. Unmount the partition first. The command requires an interactive exact-path confirmation, a USB-backed partition with 512-byte logical sectors, and exclusive device access. It refuses to overwrite an existing ASK-0 header and verifies the write. This operation overwrites the first sector and can destroy filesystem access; never use a partition containing needed data. The command uses the invoking sudo user's home directory for the profile. For subsequent non-root use, the user needs read permission on the partition. A normal flash drive remains clonable and is not a hardware security module.

## Delete local keys

Run `./adacrypt keydelete Adam` and type the exact profile name to confirm. This removes only K1.lsk, K2.psk and K4.uk from the selected local profile. It does not erase the USB token, encrypted files or backups. Loss of these keys may make existing ciphertext permanently inaccessible. Ordinary file deletion does not guarantee physical erasure on SSDs, flash storage or journaling filesystems.

## How ACMKP-3/512 v3 works

![ACMKP-3/512 v3 overview](docs/ackmp3-overview.svg)

KMP-3 combines K1, K2 and the authenticated decrypted K3 (in that order, 192 bytes total) using HKDF-SHA-512 with a 32-byte zero salt, info ACMKP-3/512/KMP-3/v1/AMK and 64-byte output. The AMK is never saved as a file.

ASK-0 uses AES-256-GCM; its 32-byte key is derived from K4 by HKDF-SHA-512 using a 32-byte zero salt and info ACMKP-3/512/ASK-0/v1. Record layout: 8-byte magic (ASK0, 1, 0, 0, 0), 12-byte random nonce, 64-byte encrypted K3, 16-byte tag, and 412 bytes of random padding. The first 20 bytes are authenticated as AAD. Padding is not used or authenticated.

## ADC v3 format

| Field | Bytes |
|---|---:|
| Magic (ACMKP3, 3, 0) | 8 |
| Random salt | 32 |
| Ciphertext | plaintext length |
| HMAC-SHA-512 | 64 |

HKDF-SHA-512 derives two 64-byte values from AMK and the file salt, using info ACMKP-3/512/v3/encryption-seed and ACMKP-3/512/v3/authentication. The Threefish-512 key is HMAC-SHA-512(authentication secret, encryption seed). Counter mode uses zero tweak and a 64-byte input block containing a little-endian 64-bit counter starting at zero, with remaining bytes zero. Ciphertext is plaintext XOR the resulting stream. HMAC covers the header, salt and ciphertext. The tag is verified before output is created. Overhead is 104 bytes. The plaintext limit is 16 MiB.

Version 3 is incompatible with v1/v2 ciphertext. Keep the corresponding old executable and keys to migrate old data. The old public XOR masks have been removed.

## Security notice

Experimental, unaudited construction; not intended for sensitive or production data. The three key inputs do not imply 1536-bit security. K4 protection uses AES-256-GCM. Local keys on one computer are not independent security boundaries; theft of the computer and flash image can compromise all secrets. An attacker controlling the running computer can capture secrets or plaintext. Memory cleansing and locking are best effort. No remote key rotation, TPM protection, or hardware token firmware is implemented. Outputs are never overwritten.

Copyright (c) 2026 Adava Software.
