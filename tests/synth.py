# SPDX-License-Identifier: GPL-3.0-or-later
# efmesh-ingest: EF Mesh 2027 ingest prototype. Copyright (C) 2026 EF Mesh contributors.
# Licensed under the GNU GPL v3 or later; see LICENSE.
"""Synthetic packets, encrypted the way firmware does it."""
from __future__ import annotations

from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2

from efmesh_ingest import crypto
from efmesh_ingest.config import DEFAULT_CHANNELS

ROOT = "msh/EF"
# Data.bitfield bit 0 = the sender's "OK to MQTT" switch (firmware sets it
# when config.lora.config_ok_to_mqtt is on). Normal synthetic packets set it.
OK_TO_MQTT = 1


def gw_id(n: int) -> str:
    return f"!{n:08x}"


def data_text(text: str) -> mesh_pb2.Data:
    return mesh_pb2.Data(portnum=portnums_pb2.TEXT_MESSAGE_APP, payload=text.encode(), bitfield=OK_TO_MQTT)


def data_position(lat: float, lon: float, bits: int = 32) -> mesh_pb2.Data:
    pos = mesh_pb2.Position(latitude_i=round(lat * 1e7), longitude_i=round(lon * 1e7),
                            precision_bits=bits)
    return mesh_pb2.Data(portnum=portnums_pb2.POSITION_APP, payload=pos.SerializeToString(),
                         bitfield=OK_TO_MQTT)


def data_telemetry() -> mesh_pb2.Data:
    return mesh_pb2.Data(portnum=portnums_pb2.TELEMETRY_APP, payload=b"\x08\x01", bitfield=OK_TO_MQTT)


def encrypted_packet(channel: str, from_node: int, pid: int, data: mesh_pb2.Data,
                     psk_b64: str | None = None, hash_override: int | None = None) -> mesh_pb2.MeshPacket:
    psk = psk_b64 if psk_b64 is not None else DEFAULT_CHANNELS.get(channel, "AQ==")
    key = crypto.expand_psk(psk)
    p = mesh_pb2.MeshPacket(to=0xFFFFFFFF, id=pid, hop_limit=3, hop_start=3)
    setattr(p, "from", from_node)
    p.channel = hash_override if hash_override is not None else crypto.channel_hash(channel, key)
    p.encrypted = crypto.aes_ctr(key, from_node, pid, data.SerializeToString())
    return p


def envelope(channel: str, gateway: str, packet: mesh_pb2.MeshPacket,
             rssi: int = -90, snr: float = 5.0) -> tuple[str, bytes]:
    p = mesh_pb2.MeshPacket()
    p.CopyFrom(packet)
    p.rx_rssi = rssi
    p.rx_snr = snr
    env = mqtt_pb2.ServiceEnvelope(packet=p, channel_id=channel, gateway_id=gateway)
    return f"{ROOT}/2/e/{channel}/{gateway}", env.SerializeToString()


def trusted(topic_payload: tuple[str, bytes]) -> tuple[str, bytes]:
    """The same envelope on the trusted per-camp root (msh/EFT), as our own
    camp/stage gateways publish it."""
    topic, payload = topic_payload
    return topic.replace(ROOT + "/", "msh/EFT/", 1), payload


def msg(channel: str, from_node: int, pid: int, data: mesh_pb2.Data, gateway: str = "!0000aaaa",
        **kw) -> tuple[str, bytes]:
    return envelope(channel, gateway, encrypted_packet(channel, from_node, pid, data, **kw))


def node_row(ing, node: int, cols: str):
    """The nodes row of `node` (keyed by its daily pseudonym, M8), or None."""
    ing.flush()
    pns = ing.day_keys.lookup(node)
    return ing.db.conn.execute(f"SELECT {cols} FROM nodes WHERE pseud IN ({','.join('?' * len(pns))})",
                               pns).fetchone()
