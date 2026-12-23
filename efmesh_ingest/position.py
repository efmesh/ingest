# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype
# Copyright (C) 2026 EF Mesh contributors
#
# This program is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option)
# any later version. This program is distributed WITHOUT ANY WARRANTY; see
# the LICENSE file for details.
"""Position re-coarsening, matching firmware PositionModule
computeImpreciseLatLon / applyPositionPrecision (v2.7.26)."""
from __future__ import annotations


def _to_u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _to_i32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v & 0x80000000 else v


def coarsen_i(value_i: int, bits: int) -> int:
    """Keep the top `bits` bits of a signed int32 coordinate, then add the
    half-cell offset so the result is the cell centre. Idempotent for a given
    `bits`, so re-applying to an already-coarse firmware value is safe."""
    if bits <= 0 or bits >= 32:
        return _to_i32(value_i)
    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
    u = (_to_u32(value_i) & mask) + (1 << (31 - bits))
    return _to_i32(u)


def effective_bits(claimed: int) -> int:
    """precision_bits 0 (unset, older firmware or phone) or >= 32 = exact."""
    return 32 if claimed <= 0 or claimed >= 32 else claimed


def store_bits(claimed: int, cap: int) -> int:
    return min(effective_bits(claimed), cap)


def coarsen(lat_i: int, lon_i: int, claimed_bits: int, cap: int) -> tuple[int, int, int]:
    """Return (lat_i, lon_i, bits) safe to store. Always re-applies the mask,
    so a packet that claims coarse precision but carries exact coordinates is
    still truncated."""
    bits = store_bits(claimed_bits, cap)
    return coarsen_i(lat_i, bits), coarsen_i(lon_i, bits), bits
