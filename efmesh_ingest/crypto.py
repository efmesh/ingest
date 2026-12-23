# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype
# Copyright (C) 2026 EF Mesh contributors
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version. This program is distributed WITHOUT ANY WARRANTY; see
# the LICENSE file for details.
"""Meshtastic channel crypto (AES-CTR), mirroring firmware CryptoEngine.

Verified against meshtastic/firmware v2.7.26 (src/mesh/CryptoEngine.cpp,
src/mesh/Channels.cpp) and master on 2026-12-21:

* nonce (16 bytes) = packetId as u64 LE (8 bytes) + fromNode u32 LE + 4 zero
  bytes. master writes packetId as u32 + extraNonce(0) u32, which is the same
  bytes for channel packets. setCounterSize(4): only the last 4 bytes count.
* 1-byte PSK n expands to the default PSK with its last byte += n - 1;
  n == 0 means no encryption.
* AES-128 for 16-byte keys, AES-256 for 32-byte keys; short keys zero-padded.
* channel hash = xor(name bytes) ^ xor(expanded key bytes).
"""
from __future__ import annotations

import base64

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DEFAULT_PSK = bytes(
    [0xD4, 0xF1, 0xBB, 0x3A, 0x20, 0x29, 0x07, 0x59,
     0xF0, 0xBC, 0xFF, 0xAB, 0xCF, 0x4E, 0x69, 0x01]
)


def expand_psk(psk_b64: str) -> bytes:
    """Return the effective AES key for a channel PSK given in base64."""
    raw = base64.b64decode(psk_b64)
    if len(raw) == 0:
        return b""
    if len(raw) == 1:
        idx = raw[0]
        if idx == 0:
            return b""
        k = bytearray(DEFAULT_PSK)
        k[-1] = (k[-1] + idx - 1) & 0xFF
        return bytes(k)
    if len(raw) < 16:
        return raw.ljust(16, b"\0")
    if len(raw) < 32 and len(raw) != 16:
        return raw.ljust(32, b"\0")
    return raw


def xor_hash(data: bytes) -> int:
    h = 0
    for b in data:
        h ^= b
    return h


def channel_hash(name: str, key: bytes) -> int:
    return xor_hash(name.encode()) ^ xor_hash(key)


def nonce(from_node: int, packet_id: int) -> bytes:
    return (packet_id & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little") + \
        (from_node & 0xFFFFFFFF).to_bytes(4, "little") + b"\0\0\0\0"


def aes_ctr(key: bytes, from_node: int, packet_id: int, data: bytes) -> bytes:
    """Encrypt or decrypt (same operation in CTR mode)."""
    if not key:
        return data
    c = Cipher(algorithms.AES(key), modes.CTR(nonce(from_node, packet_id))).encryptor()
    return c.update(data) + c.finalize()
