# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
import base64

import pytest
from meshtastic.protobuf import mesh_pb2, mqtt_pb2

from efmesh_ingest import crypto
from efmesh_ingest.config import Config, DEFAULT_CHANNELS
from efmesh_ingest.ingest import Ingestor, parse_topic
from efmesh_ingest.position import coarsen, coarsen_i
from efmesh_ingest.storage import Storage

from . import synth

T0 = 1_780_000_000.0


@pytest.fixture
def ing():
    db = Storage()
    yield Ingestor(db, Config(laplace_b=0))
    db.close()


def q(ing, sql, *a):
    ing.flush()
    return ing.db.conn.execute(sql, a).fetchall()


# ------------------------------------------------------------------ crypto
def test_aes_ctr_matches_firmware_test_vectors():
    # firmware test/test_crypto test_AES_CTR (RFC 3686 vectors)
    def ctr_raw(key_hex, iv_hex):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        e = Cipher(algorithms.AES(bytes.fromhex(key_hex)), modes.CTR(bytes.fromhex(iv_hex))).encryptor()
        return e.update(b"Single block msg")
    assert ctr_raw("776BEFF2851DB06F4C8A0542C8696F6C6A81AF1EEC96B4D37FC1D689E6C1C104",
                   "00000060DB5672C97AA8F0B200000001").hex().upper() == "145AD01DBF824EC7560863DC71E3E0C0"
    assert ctr_raw("AE6852F8121067CC4BF7A5765577F39E",
                   "00000030000000000000000000000001").hex().upper() == "E4095D4FB7A7B3792D6175A3261311B8"


def test_nonce_layout_and_known_channel_hashes():
    assert crypto.nonce(0x11223344, 0xAABBCCDD) == bytes.fromhex("ddccbbaa00000000" "44332211" "00000000")
    # Well-known hashes seen on public meshes: LongFast=8, MediumFast=31.
    assert crypto.channel_hash("LongFast", crypto.expand_psk("AQ==")) == 8
    assert crypto.channel_hash("MediumFast", crypto.expand_psk("AQ==")) == 31
    assert crypto.expand_psk("Ww==")[-1] == 0x01 + 0x5B - 1
    assert len(crypto.expand_psk(DEFAULT_CHANNELS["forest-chat"])) == 32


def test_topic_parse():
    t = parse_topic("msh/EF/2/e/MediumFast/!deadbeef")
    assert (t.root, t.channel, t.gateway) == ("EF", "MediumFast", "!deadbeef")
    assert parse_topic("msh/US/AZ/2/e/Weather/!0000abcd").root == "US/AZ"
    assert parse_topic("msh/EF/2/json/MediumFast/!deadbeef") is None
    assert parse_topic("msh/EF/2/e/MediumFast/deadbeef") is None


# --------------------------------------------------------------- allowlist
def test_allowlist_is_exactly_three_channels(ing):
    assert set(ing.keys) == {"MediumFast", "forest-chat", "Weather"}
    for i, ch in enumerate(["MediumFast", "forest-chat", "Weather"]):
        assert ing.ingest(*synth.msg(ch, 100 + i, 1, synth.data_telemetry()), now=T0) == "new"


@pytest.mark.parametrize("channel", ["LongFast", "squad-7", "mediumfast", "MediumFast2", ""])
def test_other_channels_dropped(ing, channel):
    r = ing.ingest(*synth.msg(channel, 5, 1, synth.data_telemetry(), psk_b64="AQ=="), now=T0)
    assert r.startswith("drop:")
    assert q(ing, "SELECT COUNT(*) FROM packets") == [(0,)]


def test_pki_topic_dropped(ing):
    p = synth.encrypted_packet("MediumFast", 7, 9, synth.data_text("secret dm"))
    p.pki_encrypted = True
    topic, payload = synth.envelope("PKI", "!0000aaaa", p)
    assert ing.ingest(topic, payload, now=T0) == "drop:pki"
    # PKI flag on an allowed topic is dropped too.
    topic, payload = synth.envelope("MediumFast", "!0000aaaa", p)
    assert ing.ingest(topic, payload, now=T0) == "drop:pki"
    assert q(ing, "SELECT COUNT(*) FROM packets") == [(0,)]
    assert q(ing, "SELECT n FROM drops WHERE reason='pki'") == [(2,)]


def test_envelope_must_match_topic(ing):
    p = synth.encrypted_packet("MediumFast", 7, 9, synth.data_telemetry())
    env = mqtt_pb2.ServiceEnvelope(packet=p, channel_id="squad", gateway_id="!0000aaaa")
    assert ing.ingest("msh/EF/2/e/MediumFast/!0000aaaa", env.SerializeToString(), T0) == "drop:envelope_mismatch"


def test_plaintext_dropped(ing):
    p = mesh_pb2.MeshPacket(id=5, decoded=synth.data_telemetry())
    setattr(p, "from", 9)
    assert ing.ingest(*synth.envelope("MediumFast", "!0000aaaa", p), now=T0) == "drop:plaintext"


# ------------------------------------------------------------ decrypt fail
def test_wrong_key_dropped(ing):
    wrong = base64.b64encode(bytes(range(32))).decode()
    good_hash = crypto.channel_hash("forest-chat", crypto.expand_psk(DEFAULT_CHANNELS["forest-chat"]))
    drops = 0
    for pid in range(1, 201):
        # Right channel hash, wrong key: only the payload check can catch it.
        r = ing.ingest(*synth.msg("forest-chat", 77, pid, synth.data_position(43.7, -86.36),
                                  psk_b64=wrong, hash_override=good_hash), now=T0)
        drops += r == "drop:decrypt_failed"
    # AES-CTR has no MAC; random bytes occasionally parse as a valid Data.
    print(f"\nwrong-key packets caught: {drops}/200")
    assert drops >= 190
    # The wrong-hash case is always caught.
    r = ing.ingest(*synth.msg("forest-chat", 77, 999, synth.data_telemetry(), psk_b64=wrong,
                              gateway="!0000bbbb"), now=T0)
    assert r == "drop:decrypt_failed"


def test_garbage_ciphertext_dropped(ing):
    p = synth.encrypted_packet("MediumFast", 7, 9, synth.data_telemetry())
    p.encrypted = b"\xff" * 40
    assert ing.ingest(*synth.envelope("MediumFast", "!0000aaaa", p), now=T0) == "drop:decrypt_failed"


# ------------------------------------------------------------------ dedupe
def test_dedupe_small(ing):
    p = synth.encrypted_packet("MediumFast", 42, 1234, synth.data_telemetry())
    for g in range(5):
        r = ing.ingest(*synth.envelope("MediumFast", synth.gw_id(g + 1), p, rssi=-80 - g, snr=g),
                       now=T0 + g)
        assert r == ("new" if g == 0 else "dup")
    # Same gateway hearing a second relay of it: still one rx row for that gw.
    ing.ingest(*synth.envelope("MediumFast", synth.gw_id(1), p, rssi=-120), now=T0 + 9)
    assert q(ing, "SELECT first_seen FROM packets") == [(T0,)]
    rows = q(ing, "SELECT gateway, n, rssi_sum, snr_n, snr_sum FROM rf_hourly ORDER BY gateway")
    # one public bucket (no gateway ids, H2), still one count per (packet, gateway)
    assert rows == [("pub:*", 5, sum(-80 - g for g in range(5)), 4, 10.0)]


def test_dedupe_conflicting_ciphertext_kept_first(ing):
    a = synth.encrypted_packet("MediumFast", 42, 1, synth.data_telemetry())
    b = synth.encrypted_packet("MediumFast", 42, 1, synth.data_text("hi"))
    assert ing.ingest(*synth.envelope("MediumFast", "!00000001", a), now=T0) == "new"
    assert ing.ingest(*synth.envelope("MediumFast", "!00000002", b), now=T0) == "drop:dedupe_conflict"


def test_dedupe_survives_restart(tmp_path):
    db = Storage(str(tmp_path / "x.db"))
    p = synth.encrypted_packet("Weather", 3, 3, synth.data_telemetry())
    i1 = Ingestor(db)
    assert i1.ingest(*synth.envelope("Weather", "!00000001", p), now=T0) == "new"
    i1.flush()
    # New process, new keys: the stored rows are unlinkable (M8), so they are
    # deleted at start; a late copy then counts as new once. Copies arrive
    # within seconds, so this costs at most one double count per restart.
    i2 = Ingestor(db)
    assert db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
    assert i2.ingest(*synth.envelope("Weather", "!00000002", p), now=T0 + 1) == "new"
    assert i2.ingest(*synth.envelope("Weather", "!00000003", p), now=T0 + 2) == "dup"
    i2.flush()
    assert db.conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1


# ---------------------------------------------------------------- coarsen
def test_coarsen_matches_firmware_math():
    lat_i = 437012345
    # firmware: (u32 & mask) + (1 << (31 - bits))
    assert coarsen_i(lat_i, 18) == (lat_i & (0xFFFFFFFF << 14) & 0xFFFFFFFF) + (1 << 13)
    neg = -863612345
    out = coarsen_i(neg, 18)
    assert out < 0 and ((out & 0xFFFFFFFF) & 0x3FFF) == 1 << 13
    assert coarsen_i(coarsen_i(neg, 18), 18) == coarsen_i(neg, 18)  # idempotent
    assert coarsen_i(coarsen_i(neg, 13), 13) == coarsen_i(neg, 13)
    # Coarser firmware value stays at its own precision.
    assert coarsen(lat_i, neg, 13, 18)[2] == 13
    assert coarsen(lat_i, neg, 0, 18)[2] == 18
    assert coarsen(lat_i, neg, 32, 18)[2] == 18
    assert coarsen(lat_i, neg, 19, 19)[2] == 19
    assert coarsen(lat_i, neg, 32, 19)[2] == 19
    assert coarsen(lat_i, neg, 20, 19)[2] == 19


def test_exact_position_never_stored(ing):
    lat, lon = 43.7031234, -86.3612345
    ing.ingest(*synth.trusted(synth.msg("forest-chat", 1, 1, synth.data_position(lat, lon, 32))), now=T0)
    # Lies about being coarse but carries exact coordinates.
    ing.ingest(*synth.trusted(synth.msg("forest-chat", 2, 1, synth.data_position(lat, lon, 16))), now=T0)
    ing.ingest(*synth.trusted(synth.msg("forest-chat", 3, 1, synth.data_position(lat, lon, 0))), now=T0)
    rows = [(n, *synth.node_row(ing, n, "cell_lat_i, cell_lon_i, cell_bits")) for n in (1, 2, 3)]
    exact = (round(lat * 1e7), round(lon * 1e7))
    for node, la, lo, bits in rows:
        assert bits <= 19
        assert (la, lo) != exact
        assert la == coarsen_i(exact[0], bits) and lo == coarsen_i(exact[1], bits)
    assert [r[3] for r in rows] == [19, 16, 19]
    # Nothing in the whole DB equals the exact values.
    dump = "\n".join(ing.db.conn.iterdump())
    assert str(exact[0]) not in dump and str(exact[1]) not in dump


def test_text_contents_never_stored(ing, tmp_path):
    secret = "meet at the treehouse 2am"
    for pid in range(3):
        ing.ingest(*synth.msg("forest-chat", 9, pid + 1, synth.data_text(secret)), now=T0)
    assert q(ing, "SELECT channel, n FROM text_counts") == [("forest-chat", 3)]
    dump = "\n".join(ing.db.conn.iterdump())
    assert "treehouse" not in dump


# -------------------------------------------------------------- rate cap
def test_gateway_rate_cap():
    db = Storage()
    ing = Ingestor(db, Config(gateway_rate_per_s=1.0, gateway_burst=10))
    results = [ing.ingest(*synth.msg("MediumFast", 5, pid + 1, synth.data_telemetry(),
                                     gateway="!0000000a"), now=T0) for pid in range(25)]
    assert results.count("new") == 10 and results.count("drop:rate_limited") == 15
    # Another gateway is unaffected.
    assert ing.ingest(*synth.msg("MediumFast", 5, 500, synth.data_telemetry(), gateway="!0000000b"), now=T0) == "new"
    # Refill: 5 s later, 5 more allowed.
    later = [ing.ingest(*synth.msg("MediumFast", 5, 1000 + i, synth.data_telemetry(),
                                   gateway="!0000000a"), now=T0 + 5) for i in range(8)]
    assert later.count("new") == 5


# ------------------------------------------------------------------ purge
def test_purge_30_days(ing):
    old, new = T0, T0 + 31 * 86400
    ing.ingest(*synth.msg("forest-chat", 1, 1, synth.data_position(43.7, -86.36)), now=old)
    ing.ingest(*synth.msg("forest-chat", 1, 2, synth.data_text("x")), now=old)
    ing.ingest(*synth.msg("forest-chat", 2, 1, synth.data_position(43.7, -86.36)), now=new)
    ing.flush()
    out = ing.db.purge(now=new, retention_days=30)
    # node 1's row already went at the first daily key rotation after it (M8)
    assert out["packets"] == 2 and out["nodes"] == 0
    assert out["text_counts"] == 1 and out["rf_hourly"] == 1 and out["rf_hops"] == 1
    assert q(ing, "SELECT COUNT(*) FROM nodes") == [(1,)] and synth.node_row(ing, 2, "1") == (1,)
    assert q(ing, "SELECT COUNT(*) FROM packets") == [(1,)]
    # Day-30 boundary: a row exactly 30 days old survives, older goes.
    # packets are kept only 6 h for dedupe, so the newer one is gone too by now.
    assert ing.db.purge(now=new + 30 * 86400, retention_days=30)["packets"] == 1
    assert ing.db.purge(now=new + 30 * 86400 + 1, retention_days=30)["packets"] == 0   # already gone at the 6 h mark
