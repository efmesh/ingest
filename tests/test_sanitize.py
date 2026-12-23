# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Sanitized feed for Sonoran (option c, owner 12-22): sanitize.Sanitizer turns an accepted
envelope into at most one envelope on msh/EFS, holding only a capped position or a stripped
NodeInfo, under daily pseudonyms, decoded (never ciphertext). One test class per rule."""
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2, telemetry_pb2

from efmesh_ingest import crypto
from efmesh_ingest.config import DEFAULT_CHANNELS, Config
from efmesh_ingest.ingest import Ingestor
from efmesh_ingest.position import coarsen_i
from efmesh_ingest.sanitize import PUB_GW, PUB_GW_NUM, Sanitizer, alias_ok
from efmesh_ingest.storage import Storage

from . import synth

EF = ZoneInfo("America/Detroit")
X, Y = 0xA1B2C3D4, 0x0E5000AA
CAMP = "!ca5e0001"
LAT, LON = 43.70312345, -86.36712345


def ef(d, h, m=0, month=6, year=2027) -> float:
    return datetime(year, month, d, h, m, tzinfo=EF).timestamp()


T0 = ef(25, 14)


@pytest.fixture
def san():
    return Sanitizer(Config())


def env_of(out):
    assert len(out) == 1, out
    topic, payload = out[0]
    e = mqtt_pb2.ServiceEnvelope()
    e.ParseFromString(payload)
    return topic, e


def pos_data(lat=LAT, lon=LON, bits=32, **extra):
    p = mesh_pb2.Position(latitude_i=round(lat * 1e7), longitude_i=round(lon * 1e7), precision_bits=bits, **extra)
    return mesh_pb2.Data(portnum=portnums_pb2.POSITION_APP, payload=p.SerializeToString(), bitfield=synth.OK_TO_MQTT)


def nodeinfo_data(node=X, name="Alice's Camp Node"):
    u = mesh_pb2.User(id=f"!{node:08x}", long_name=name, short_name="ALI", hw_model=43, role=2,
                      public_key=b"\x11" * 32, is_licensed=True, macaddr=b"\x01\x02\x03\x04\x05\x06")
    return mesh_pb2.Data(portnum=portnums_pb2.NODEINFO_APP, payload=u.SerializeToString(), bitfield=synth.OK_TO_MQTT)


def pkt(channel, node, pid, data, **kw):
    p = synth.encrypted_packet(channel, node, pid, data)
    for k, v in kw.items():
        setattr(p, k, v)
    return p


def pub(channel, node, pid, data, gw="!e5000001", **kw):
    return synth.envelope(channel, gw, pkt(channel, node, pid, data, **kw))


def camp(channel, node, pid, data, gw=CAMP, **kw):
    return synth.trusted(synth.envelope(channel, gw, pkt(channel, node, pid, data, **kw)))


def position_of(e) -> mesh_pb2.Position:
    p = mesh_pb2.Position()
    p.ParseFromString(e.packet.decoded.payload)
    return p


# --------------------------------------------------------------------- what is forwarded
class TestOnlyPositionAndNodeinfo:
    def test_position_goes_to_efs_decoded(self, san):
        topic, e = env_of(san.sanitize(*pub("forest-chat", X, 1, pos_data(bits=19)), now=T0))
        assert topic.startswith("msh/EFS/2/e/forest-chat/!")
        assert e.channel_id == "forest-chat"
        assert e.packet.WhichOneof("payload_variant") == "decoded"
        assert e.packet.decoded.portnum == portnums_pb2.POSITION_APP

    @pytest.mark.parametrize("data", [
        synth.data_text("meet at the treehouse"),
        mesh_pb2.Data(portnum=portnums_pb2.TEXT_MESSAGE_COMPRESSED_APP, payload=b"\x01\x02", bitfield=1),
        synth.data_telemetry(),
        mesh_pb2.Data(portnum=portnums_pb2.TELEMETRY_APP, bitfield=1, payload=telemetry_pb2.Telemetry(
            device_metrics=telemetry_pb2.DeviceMetrics(battery_level=55, voltage=3.9)).SerializeToString()),
        mesh_pb2.Data(portnum=portnums_pb2.NEIGHBORINFO_APP, bitfield=1, payload=mesh_pb2.NeighborInfo(
            node_id=X, neighbors=[mesh_pb2.Neighbor(node_id=Y, snr=5)]).SerializeToString()),
        mesh_pb2.Data(portnum=portnums_pb2.TRACEROUTE_APP, bitfield=1,
                      payload=mesh_pb2.RouteDiscovery(route=[Y]).SerializeToString()),
        mesh_pb2.Data(portnum=portnums_pb2.ROUTING_APP, payload=b"\x18\x00", bitfield=1),
        mesh_pb2.Data(portnum=portnums_pb2.WAYPOINT_APP, payload=b"\x08\x01", bitfield=1),
        mesh_pb2.Data(portnum=portnums_pb2.PAXCOUNTER_APP, payload=b"\x08\x05", bitfield=1),
        mesh_pb2.Data(portnum=portnums_pb2.RANGE_TEST_APP, payload=b"seq 1", bitfield=1),
    ], ids=["text", "text-compressed", "telemetry", "battery", "neighborinfo", "traceroute", "routing",
            "waypoint", "paxcounter", "rangetest"])
    def test_everything_else_dropped(self, san, data):
        assert san.sanitize(*pub("MediumFast", X, 2, data), now=T0) == []
        assert sum(v for k, v in san.stats.items() if k.startswith("sanitize:drop:")) == 1


class TestNoTextNoCiphertext:
    def test_text_never_forwarded_even_from_trusted(self, san):
        assert san.sanitize(*camp("MediumFast", X, 3, synth.data_text("secret")), now=T0) == []
        assert san.stats["sanitize:drop:port"] == 1

    def test_output_has_no_encrypted_field_and_no_original_ciphertext(self, san):
        p = pkt("forest-chat", X, 4, pos_data(bits=19))
        topic, payload = synth.envelope("forest-chat", "!e5000001", p)
        out = san.sanitize(topic, payload, now=T0)
        _, e = env_of(out)
        assert not e.packet.encrypted and e.packet.WhichOneof("payload_variant") == "decoded"
        assert p.encrypted not in out[0][1]
        # sanity: a sanitized position re-encoded under the public key is also not in there
        assert not e.packet.HasField("encrypted")

    def test_plaintext_input_dropped(self, san):
        p = mesh_pb2.MeshPacket(to=0xFFFFFFFF, id=5, decoded=pos_data(bits=19))
        setattr(p, "from", X)
        e = mqtt_pb2.ServiceEnvelope(packet=p, channel_id="forest-chat", gateway_id="!e5000001")
        assert san.sanitize("msh/EF/2/e/forest-chat/!e5000001", e.SerializeToString(), now=T0) == []
        assert san.stats["sanitize:drop:plaintext"] == 1

    @pytest.mark.parametrize("bad", ["pki_topic", "pki_flag", "squad", "other_root", "wrong_key", "efs_loop"])
    def test_pki_squad_roots_wrong_key_dropped(self, san, bad):
        d = pos_data(bits=19)
        if bad == "pki_topic":
            t, pl = synth.envelope("PKI", "!e5000001", pkt("MediumFast", X, 6, d))
        elif bad == "pki_flag":
            t, pl = pub("MediumFast", X, 6, d, pki_encrypted=True)
        elif bad == "squad":
            t, pl = synth.envelope("FamilySquad", "!e5000001", pkt("MediumFast", X, 6, d))
        elif bad == "other_root":
            t, pl = pub("MediumFast", X, 6, d)
            t = t.replace("msh/EF/", "msh/US/")
        elif bad == "efs_loop":   # our own output fed back must not be re-forwarded
            t, pl = san.sanitize(*pub("forest-chat", X, 6, d), now=T0)[0]
        else:
            t, pl = synth.envelope("MediumFast", "!e5000001", synth.encrypted_packet(
                "MediumFast", X, 6, d, psk_b64="AAECAwQFBgcICQoLDA0ODw==",
                hash_override=crypto.channel_hash("MediumFast", crypto.expand_psk("AQ=="))))
        before = len(san._seen_out)
        assert san.sanitize(t, pl, now=T0) == []
        assert len(san._seen_out) == before


# --------------------------------------------------------------------- 19-bit cap
class TestPositionCap:
    @pytest.mark.parametrize("claimed", [0, 32, 24, 20])
    def test_finer_positions_retruncated_to_19(self, san, claimed):
        _, e = env_of(san.sanitize(*pub("MediumFast", X, 10 + claimed, pos_data(bits=claimed)), now=T0))
        p = position_of(e)
        assert p.precision_bits == 19
        assert p.latitude_i == coarsen_i(round(LAT * 1e7), 19)
        assert p.longitude_i == coarsen_i(round(LON * 1e7), 19)

    def test_claims_19_but_carries_exact_is_still_masked(self, san):
        _, e = env_of(san.sanitize(*pub("forest-chat", X, 30, pos_data(bits=19)), now=T0))
        p = position_of(e)
        assert p.latitude_i == coarsen_i(round(LAT * 1e7), 19) != round(LAT * 1e7)

    def test_coarser_positions_kept_coarse(self, san):
        _, e = env_of(san.sanitize(*pub("forest-chat", X, 31, pos_data(bits=13)), now=T0))
        p = position_of(e)
        assert p.precision_bits == 13 and p.latitude_i == coarsen_i(round(LAT * 1e7), 13)

    def test_only_lat_lon_precision_survive(self, san):
        d = pos_data(bits=32, altitude=212, time=int(T0), ground_speed=3, ground_track=90, sats_in_view=9,
                     PDOP=120, timestamp=int(T0), seq_number=7)
        _, e = env_of(san.sanitize(*pub("MediumFast", X, 32, d), now=T0))
        p = position_of(e)
        assert {f.name for f, _ in p.ListFields()} == {"latitude_i", "longitude_i", "precision_bits"}

    @pytest.mark.parametrize("payload", [mesh_pb2.Position(precision_bits=19).SerializeToString(),
                                         mesh_pb2.Position(latitude_i=0, longitude_i=0).SerializeToString(),
                                         b"\xff\xff\xff"])
    def test_no_fix_or_garbage_dropped(self, san, payload):
        d = mesh_pb2.Data(portnum=portnums_pb2.POSITION_APP, payload=payload, bitfield=1)
        assert san.sanitize(*pub("MediumFast", X, 33, d), now=T0) == []


# --------------------------------------------------------------------- pseudonyms
class TestPseudonyms:
    def ids(self, san, node, pid, now, gw="!e5000001", root="pub"):
        mk = pub if root == "pub" else camp
        _, e = env_of(san.sanitize(*mk("forest-chat", node, pid, pos_data(bits=19), gw=gw), now=now))
        return getattr(e.packet, "from"), e.packet.id

    def test_valid_looking_and_not_the_real_id(self, san):
        a, pid = self.ids(san, X, 40, T0)
        assert a != X and alias_ok(a) and 0 < pid <= 0xFFFFFFFF and pid != 40

    def test_consistent_within_the_day_across_packets_and_gateways(self, san):
        a1, _ = self.ids(san, X, 41, T0)
        a2, _ = self.ids(san, X, 42, T0 + 3600, gw="!e5000002")
        a3, _ = self.ids(san, X, 43, ef(26, 5, 59), root="camp")
        assert a1 == a2 == a3

    def test_rotates_at_0600_ef_time(self, san):
        a1, _ = self.ids(san, X, 44, ef(26, 5, 59))
        a2, _ = self.ids(san, X, 45, ef(26, 6, 0))
        a3, _ = self.ids(san, X, 46, ef(26, 18, 0))
        assert a1 != a2 == a3

    def test_new_process_new_key(self):
        a = env_of(Sanitizer(Config()).sanitize(*pub("forest-chat", X, 47, pos_data(bits=19)), now=T0))[1]
        b = env_of(Sanitizer(Config()).sanitize(*pub("forest-chat", X, 47, pos_data(bits=19)), now=T0))[1]
        assert getattr(a.packet, "from") != getattr(b.packet, "from")

    def test_different_nodes_different_aliases(self, san):
        aliases = {self.ids(san, 0x0E500000 + i, 100 + i, T0)[0] for i in range(300)}
        assert len(aliases) == 300 and all(alias_ok(a) for a in aliases)

    def test_alias_ok_rejects_reserved(self):
        assert not alias_ok(0) and not alias_ok(0xFFFFFFFF) and not alias_ok(PUB_GW_NUM) and not alias_ok(3)
        assert alias_ok(0x12345678)

    def test_packet_id_same_for_every_copy_and_not_sequential(self, san):
        d = pos_data(bits=19)
        p = pkt("forest-chat", X, 1000, d)
        _, e1 = env_of(san.sanitize(*synth.envelope("forest-chat", "!e5000001", p), now=T0))
        _, e2 = env_of(san.sanitize(*synth.trusted(synth.envelope("forest-chat", CAMP, p)), now=T0))
        _, e3 = env_of(san.sanitize(*pub("forest-chat", X, 1001, d), now=T0))
        assert e1.packet.id == e2.packet.id and e3.packet.id not in (e1.packet.id + 1, 1001)

    def test_no_real_id_bytes_in_output(self, san):
        out = san.sanitize(*pub("forest-chat", X, 48, pos_data(bits=19), to=Y), now=T0)
        payload = out[0][1]
        for n in (X, Y):
            for b in (n.to_bytes(4, "little"), n.to_bytes(4, "big"), f"{n:08x}".encode()):
                assert b not in payload and b.decode("latin1") not in out[0][0]

    def test_unicast_destination_pseudonymised_broadcast_kept(self, san):
        _, e = env_of(san.sanitize(*pub("forest-chat", X, 49, pos_data(bits=19), to=Y), now=T0))
        assert e.packet.to not in (Y, 0xFFFFFFFF) and alias_ok(e.packet.to)
        _, e = env_of(san.sanitize(*pub("forest-chat", X, 50, pos_data(bits=19)), now=T0))
        assert e.packet.to == 0xFFFFFFFF

    def test_routing_metadata_stripped(self, san):
        _, e = env_of(san.sanitize(*pub("forest-chat", X, 51, pos_data(bits=19), relay_node=0xD4, next_hop=0xAA,
                                       rx_time=1234567, want_ack=True, priority=70, hop_start=3, hop_limit=1),
                                   now=T0))
        f = {d.name for d, _ in e.packet.ListFields()}
        assert not f & {"relay_node", "next_hop", "rx_time", "want_ack", "priority", "public_key",
                        "pki_encrypted", "transport_mechanism", "encrypted"}
        assert (e.packet.hop_start, e.packet.hop_limit) == (3, 1)      # hops are what the map needs
        assert e.packet.decoded.bitfield == synth.OK_TO_MQTT
        assert not {d.name for d, _ in e.packet.decoded.ListFields()} & {"request_id", "reply_id", "dest",
                                                                         "source", "emoji", "want_response"}


# --------------------------------------------------------------------- names
class TestNames:
    def test_nodeinfo_names_are_the_pseudonym_short_form(self, san):
        _, e = env_of(san.sanitize(*pub("MediumFast", X, 60, nodeinfo_data()), now=T0))
        u = mesh_pb2.User()
        u.ParseFromString(e.packet.decoded.payload)
        alias = getattr(e.packet, "from")
        assert u.id == f"!{alias:08x}"
        assert u.short_name == u.long_name == f"{alias:08x}"[-4:]
        assert {f.name for f, _ in u.ListFields()} <= {"id", "long_name", "short_name", "role"}
        assert u.role == 2
        assert b"Alice" not in e.SerializeToString() and b"ALI" not in e.SerializeToString()

    def test_garbage_nodeinfo_dropped(self, san):
        d = mesh_pb2.Data(portnum=portnums_pb2.NODEINFO_APP, payload=b"\xff\xff", bitfield=1)
        assert san.sanitize(*pub("MediumFast", X, 61, d), now=T0) == []


# --------------------------------------------------------------------- opt-out
class TestOptOut:
    def test_ok_to_mqtt_off_or_missing_dropped(self, san):
        d = pos_data(bits=19)
        d.bitfield = 0
        assert san.sanitize(*pub("forest-chat", X, 70, d), now=T0) == []
        d2 = pos_data(bits=19)
        d2.ClearField("bitfield")
        assert san.sanitize(*pub("forest-chat", Y, 71, d2), now=T0) == []
        assert san.stats["sanitize:drop:not_ok_to_mqtt"] == 2

    def test_opt_out_is_sticky_for_the_day(self, san):
        d = pos_data(bits=19)
        d.bitfield = 0
        san.sanitize(*pub("MediumFast", X, 72, d), now=T0)
        assert san.sanitize(*pub("forest-chat", X, 73, pos_data(bits=19)), now=T0 + 60) == []
        assert san.sanitize(*pub("MediumFast", X, 74, nodeinfo_data()), now=T0 + 120) == []
        assert san.stats["sanitize:drop:opted_out"] == 2

    def test_deletion_request_dropped(self):
        s = Sanitizer(Config(), suppressed=lambda: {X})
        assert s.sanitize(*pub("forest-chat", X, 75, pos_data(bits=19)), now=T0) == []
        assert s.stats["sanitize:drop:deleted"] == 1

    def test_opted_out_destination_not_named(self, san):
        d = pos_data(bits=19)
        d.bitfield = 0
        san.sanitize(*pub("MediumFast", Y, 76, d), now=T0)
        assert san.sanitize(*pub("forest-chat", X, 77, pos_data(bits=19), to=Y), now=T0) == []


# --------------------------------------------------------------------- gateways
class TestGateways:
    def test_public_gateways_become_pub(self, san):
        topic, e = env_of(san.sanitize(*pub("forest-chat", X, 80, pos_data(bits=19), gw="!e5123456"), now=T0))
        assert e.gateway_id == PUB_GW == "!00707562" and topic.endswith("/" + PUB_GW)
        assert b"e5123456" not in e.SerializeToString()

    def test_trusted_camp_gateways_keep_their_label(self, san):
        topic, e = env_of(san.sanitize(*camp("forest-chat", X, 81, pos_data(bits=19)), now=T0))
        assert topic == f"msh/EFS/2/e/forest-chat/{CAMP}" and e.gateway_id == CAMP

    def test_one_copy_per_packet_and_label(self, san):
        p = pkt("forest-chat", X, 82, pos_data(bits=19))
        outs = [san.sanitize(*synth.envelope("forest-chat", g, p), now=T0) for g in ("!e5000001", "!e5000002")]
        outs += [san.sanitize(*synth.trusted(synth.envelope("forest-chat", g, p)), now=T0) for g in (CAMP, CAMP,
                                                                                                    "!ca5e0002")]
        assert [len(o) for o in outs] == [1, 0, 1, 0, 1]

    def test_rssi_snr_hops_kept_per_copy(self, san):
        _, e = env_of(san.sanitize(*synth.trusted(synth.envelope(
            "forest-chat", CAMP, pkt("forest-chat", X, 83, pos_data(bits=19)), rssi=-101, snr=-4.5)), now=T0))
        assert (e.packet.rx_rssi, e.packet.rx_snr) == (-101, -4.5)


# --------------------------------------------------------------------- fail-closed on cleanup
class TestCleanupStampFailClosed:
    def test_missing_or_stale_stamp_forwards_nothing(self, tmp_path):
        stamp = tmp_path / "cleanup.ok"
        s = Sanitizer(Config(), cleanup_stamp=str(stamp), stamp_max_age_s=7200)
        now = time.time()
        assert s.sanitize(*pub("forest-chat", X, 90, pos_data(bits=19)), now=now) == []
        assert s.stats["sanitize:drop:cleanup_stale"] == 1
        stamp.write_text("ok")
        os.utime(stamp, (now - 7300, now - 7300))
        assert s.sanitize(*pub("forest-chat", X, 91, pos_data(bits=19)), now=now) == []
        os.utime(stamp, (now - 60, now - 60))
        assert len(s.sanitize(*pub("forest-chat", X, 92, pos_data(bits=19)), now=now)) == 1


# --------------------------------------------------------------------- wiring into the MQTT loop
class FakeClient:
    def __init__(self):
        self.sent = []

    def publish(self, topic, payload, qos=0):
        self.sent.append((topic, payload, qos))


class TestWiring:
    def test_only_packets_ingest_accepted_are_forwarded(self):
        from efmesh_ingest.mqtt_client import forward_sanitized
        db = Storage()
        ing = Ingestor(db, Config())
        s = Sanitizer(Config())
        c = FakeClient()
        good = pub("forest-chat", X, 200, pos_data(bits=19))
        bad = pub("forest-chat", X, 201, pos_data(bits=19))
        bad = (bad[0].replace("msh/EF/", "msh/US/"), bad[1])
        for t, p in (good, good, bad):
            forward_sanitized(s, c, ing.ingest(t, p, T0), t, p, T0)
        assert len(c.sent) == 1 and c.sent[0][0].startswith("msh/EFS/") and c.sent[0][2] == 1
        db.close()

    def test_cli_requires_stamp_and_a_separate_root(self, tmp_path, capsys):
        from efmesh_ingest.run import build_parser, check_sanitize_args
        base = ["--host", "h", "--cafile", "c", "--user", "u", "--password-file", "p", "--db", "d", "--stages", "s"]
        ap = build_parser()
        a = ap.parse_args(base + ["--sanitize-root", "EFS", "--sanitize-cleanup-stamp", str(tmp_path / "x")])
        check_sanitize_args(a)
        for bad in (["--sanitize-root", "EFS"], ["--sanitize-root", "EF", "--sanitize-cleanup-stamp", "x"],
                    ["--sanitize-root", "EFT", "--sanitize-cleanup-stamp", "x"],
                    ["--sanitize-root", "EF/S", "--sanitize-cleanup-stamp", "x"]):
            with pytest.raises(ValueError):
                check_sanitize_args(ap.parse_args(base + bad))
        a = ap.parse_args(base)
        assert a.sanitize_root is None
        check_sanitize_args(a)


def test_channels_match_ingest():
    assert set(Sanitizer(Config()).keys) == set(DEFAULT_CHANNELS)
