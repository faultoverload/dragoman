"""Simulated HPE Aruba Instant On 1930 JL686A (v3.0.0) over SNMPv2c for tests/test_aruba1930.py.

Models the empirical quirks verified on a real JL686A running InstantOn_1930_3.0.0.0 (12):
  - 52 physical ports (1..48 1G PoE+, 49..52 10G SFP+ non-PoE) plus TRK1..16 (1000..1015, ifType 161)
  - 127-byte VLAN bitmaps with trailing TRK bits (0x01fffe) in bytes 124..126
  - Non-LAG ports report dot3adAggPortAttachedAggID equal to their own ifIndex
  - Bare RowStatus=4 returns SNMP error 12 (inconsistentValue); requires Name+Egress+Forbidden+Untagged+RowStatus=4
  - Setting a port untagged in two VLANs simultaneously returns SNMP error 8
  - ifAlias longer than 64 bytes returns SNMP error 8
  - Re-rooted rlPethPsePort (1.3.6.1.4.1.11.2.108.1.1.{5,6}) and rlCopy (1.3.6.1.4.1.11.2.87.2.1.*)
"""
import socket
import threading

import aruba1930 as a
import snmp
from snmp import D1D, D1Q, IF, IFX, LLDP, MAIN_PSE, PSE
from tests.test_snmp import key

PORTS = 52
COPPER = 48
SIZE = 127
TRK_BITS = int.from_bytes(b"\x01\xff\xfe", "big")   # bits 1000..1015 in bytes 124..126


def bitmap(*ports, trk=False):
    val = TRK_BITS if trk else 0
    for p in ports:
        val |= 1 << (SIZE * 8 - p)
    return val.to_bytes(SIZE, "big")


def mib(poe_off=(), vlans=(1, 10, 20, 70), extra_lag=(), env=True, temp=73, fan_state=1, psu_state=1,
        cpu=11, lbd=True, igmp=True):
    """Build a fresh 52-port JL686A MIB table matching real Phase 1 captures (sanitized)."""
    m = {
        f"{snmp.UPTIME}.0": 123456,
        f"{a.DESCR}.0": b"HPE Networking Instant On Switch 48p Gigabit CL4 PoE 4p SFP+ 370W 1930 JL686A, InstantOn_1930_3.0.0.0 (12)",
        f"{a.OBJECT}.0": snmp.ARUBA1930_OID,
        f"{a.COPY_FREE}": 7,
        f"{MAIN_PSE}.2.1": 370,
        f"{MAIN_PSE}.3.1": 1,
        f"{MAIN_PSE}.4.1": 12,
        f"{LLDP}.3.1.0": 4,
        f"{LLDP}.3.2.0": bytes.fromhex("020000000010"),
    }
    if igmp:
        m |= {f"{a.IGMP_ENABLE}.0": 1, f"{a.IGMP_QUERIER_GLOBAL}.0": 1}
        for v in (1, 10, 20, 70):
            m |= {f"{a.IGMP_VLAN_ENABLE}.{v}": 1, f"{a.IGMP_QUERIER_VLAN}.{v}": 1}
    if cpu is not None:
        m |= {f"{a.CPU_ENABLE}.0": 1, f"{a.CPU_1M}.0": cpu}
    if lbd:
        m[f"{a.LBD_ENABLE}.0"] = 1
    if env:
        m |= {
            f"{a.FAN_DESCR}.67109249": b"fan1_unit1", f"{a.FAN_STATE}.67109249": fan_state,
            f"{a.FAN_DESCR}.67109250": b"fan2_unit1", f"{a.FAN_STATE}.67109250": fan_state,
            f"{a.FAN_DESCR}.67109251": b"fan3_unit1", f"{a.FAN_STATE}.67109251": 5,   # notPresent
            f"{a.PSU_DESCR}.67109185": b"ps1_unit1", f"{a.PSU_STATE}.67109185": psu_state,
            f"{a.FAN_TEMP}.1": temp,
        }
        for idx, val, limit in ((68420481, temp - 2, 108), (68420482, temp, 108), (68420483, 39, 116),
                                (68420484, 50, 108)):
            m |= {f"{a.SENSOR_TYPE}.{idx}": 8, f"{a.SENSOR_VALUE}.{idx}": val,
                  f"{a.SENSOR_OPER}.{idx}": 1, f"{a.SENSOR_MAX}.{idx}": limit}
    for i in range(1, PORTS + 1):
        m |= {
            f"{IF}.2.{i}": str(i).encode(),
            f"{IF}.3.{i}": 6,
            f"{IF}.7.{i}": 1,
            f"{IF}.8.{i}": 1 if i in (1, 25, 35, 52) else 2,
            f"{IFX}.1.{i}": str(i).encode(),
            f"{IFX}.15.{i}": 10000 if i > COPPER else 1000,
            f"{IFX}.18.{i}": b"Server" if i == 1 else b"",
            f"{D1D}.1.4.1.2.{i}": i,
            f"{D1D}.2.15.1.3.{i}": 5 if i in (1, 25, 35, 52) else 1,
            f"{D1D}.2.15.1.5.{i}": 2000 if i == 52 else 20000,
            f"{D1Q}.5.1.1.{i}": 70 if i == 35 else 1,
            # Non-LAG ports report their own ifIndex on Instant On 1930.
            f"{snmp.LAG_OF}.{i}": 1000 if i in extra_lag else i,
            f"{a.SW_AUTONEG}.{i}": 2 if i > COPPER else 1,
            f"{a.SW_SPEED}.{i}": 0,
            f"{a.SW_DUPLEX}.{i}": 3,
        }
        if lbd:
            m |= {f"{a.LBD_ADMIN}.{i}": 2, f"{a.LBD_OPER}.{i}": 1}
    for i in range(1000, 1016):
        m |= {f"{IF}.2.{i}": f"TRK{i - 999}".encode(), f"{IF}.3.{i}": 161, f"{IF}.7.{i}": 1, f"{IF}.8.{i}": 6,
              f"{D1D}.1.4.1.2.{i}": i}
    for p in range(1, COPPER + 1):
        active = p in (25, 35) and p not in poe_off
        m |= {
            f"{PSE}.3.1.{p}": a.POE_OFF if p in poe_off else a.POE_ON,
            f"{PSE}.6.1.{p}": 3,
            f"{PSE}.10.1.{p}": 4 if active else 1,
            f"{snmp.ARUBA_PSE}.5.1.{p}": 4400 if p == 25 and active else 2300 if p == 35 and active else 0,
            f"{snmp.ARUBA_PSE}.6.1.{p}": 30000,
        }
    v1_ports = [p for p in range(1, PORTS + 1) if p != 35]
    m |= {
        f"{a.NAME}.1": b"",
        f"{a.EGRESS}.1": bitmap(*v1_ports, trk=True),
        f"{a.FORBIDDEN}.1": bitmap(),
        f"{a.UNTAGGED}.1": bitmap(*v1_ports, trk=True),
        f"{a.ROW}.1": 1,
    }
    for v, eg, un in ((10, (52,), ()), (20, (25, 52), ()), (70, (25, 35, 52), (35,))):
        if v in vlans:
            m |= {
                f"{a.NAME}.{v}": f"VLAN {v}".encode(),
                f"{a.EGRESS}.{v}": bitmap(*eg),
                f"{a.FORBIDDEN}.{v}": bitmap(),
                f"{a.UNTAGGED}.{v}": bitmap(*un),
                f"{a.ROW}.{v}": 1,
            }
    return m


class Switch(threading.Thread):
    """UDP SNMPv2c simulated JL686A switch with realistic error enforcement."""

    def __init__(self, data=None, bad=lambda o, v: None, ro="public", rw="write"):
        super().__init__(daemon=True)
        self.mib = dict(mib() if data is None else data)
        self.bad, self.ro, self.rw = bad, ro, rw
        self.sets, self.saves, self.copy_rows = [], 0, []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.start()

    def _encode_val(self, v):
        if isinstance(v, bytes):
            return snmp.tlv(4, v)
        if isinstance(v, str):
            return snmp.ber_oid(v)
        return snmp.tlv(0x46, v.to_bytes(v.bit_length() // 8 + 1, "big"))

    def _apply_set(self, binds):
        for o, v in binds:
            err = self.bad(o, v)
            if err:
                return err
        oids = {o: v for o, v in binds}

        # Enforce rlCopy save (runningConfig 2 -> startupConfig 3)
        copy_oids = [o for o in oids if o.startswith(a.COPY + ".")]
        if copy_oids:
            row = copy_oids[0].rpartition(".")[2]
            if (oids.get(f"{a.COPY}.3.{row}") == 1 and oids.get(f"{a.COPY}.7.{row}") == 2
                    and oids.get(f"{a.COPY}.8.{row}") == 1 and oids.get(f"{a.COPY}.12.{row}") == 3
                    and oids.get(f"{a.COPY}.17.{row}") == 4):
                self.saves += 1
                self.copy_rows.append(row)
                self.mib[a.COPY_FREE] = self.mib.get(a.COPY_FREE, 1) + 2
                return 0
            return 12

        # Enforce ifAlias max length 64
        for o, v in binds:
            if o.startswith(a.ALIAS + ".") and isinstance(v, bytes) and len(v) > 64:
                return 8

        # Enforce swIfSpeedAdminMode only writable while auto-neg is disabled (error 10 otherwise)
        for o, v in binds:
            if o.startswith(a.SW_SPEED + "."):
                idx = o.rpartition(".")[2]
                auto_val = oids.get(f"{a.SW_AUTONEG}.{idx}", self.mib.get(f"{a.SW_AUTONEG}.{idx}", 1))
                if auto_val != 2 or v not in (0, 10, 100, 1000):
                    return 10

        # Enforce Q-BRIDGE-MIB RowStatus creation & destruction
        for o, v in binds:
            if o.startswith(a.ROW + "."):
                vid = o.rpartition(".")[2]
                if v == 4:
                    need = {f"{a.NAME}.{vid}", f"{a.EGRESS}.{vid}", f"{a.FORBIDDEN}.{vid}", f"{a.UNTAGGED}.{vid}"}
                    if not need <= set(oids):
                        return 12   # real JL686A returns inconsistentValue on bare RowStatus=4
                    self.mib[o] = 1
                elif v == 6:
                    for col in (a.NAME, a.EGRESS, a.FORBIDDEN, a.UNTAGGED, a.ROW):
                        self.mib.pop(f"{col}.{vid}", None)
                    return 0

        # Enforce no port untagged in two VLANs simultaneously (errorStatus=8)
        for o, v in binds:
            if o.startswith(a.UNTAGGED + ".") and isinstance(v, bytes):
                vid = int(o.rpartition(".")[2])
                new_val = int.from_bytes(v, "big")
                for other_o, other_v in self.mib.items():
                    if other_o.startswith(a.UNTAGGED + ".") and other_o != o:
                        other_vid = int(other_o.rpartition(".")[2])
                        if other_vid != vid and (new_val & int.from_bytes(other_v, "big")):
                            return 8

        for o, v in binds:
            if not o.startswith(a.ROW + "."):
                self.mib[o] = v
        return 0

    def run(self):
        while True:
            try:
                data, peer = self.sock.recvfrom(65535)
            except OSError:
                return
            _, body, _ = snmp.read_tlv(data, 0)
            _, comm, pdu = snmp.items(body)
            c = comm[1].decode()
            kind = pdu[0]
            num, _, bulk_or_idx, binds_raw = snmp.items(pdu[1])
            req = [(snmp.text_oid(list(snmp.items(b))[0][1]), snmp.value(*list(snmp.items(b))[1]))
                   for _, b in snmp.items(binds_raw[1])]
            err = 0
            if kind == 0xA0:
                if c != self.ro:
                    continue
                out = b"".join(
                    snmp.tlv(0x30, snmp.ber_oid(o) + (self._encode_val(self.mib[o]) if o in self.mib else snmp.tlv(0x80, b"")))
                    for o, _ in req
                )
            elif kind == 0xA3:
                if c != self.rw:
                    continue
                self.sets.append(req)
                err = self._apply_set(req)
                out = b"".join(snmp.tlv(0x30, snmp.ber_oid(o) + self._encode_val(v)) for o, v in req)
            elif kind == 0xA5:
                if c != self.ro:
                    continue
                ordered = sorted((key(k), k, v) for k, v in self.mib.items())
                after = key(req[0][0])
                found = [(o, v) for k, o, v in ordered if k > after][:snmp.value(*bulk_or_idx)]
                out = b"".join(snmp.tlv(0x30, snmp.ber_oid(o) + self._encode_val(v)) for o, v in found)
                if len(found) < snmp.value(*bulk_or_idx):
                    out += snmp.tlv(0x30, snmp.ber_oid("1.3.9") + snmp.tlv(0x82, b""))
            else:
                continue
            reply = snmp.tlv(0x30, snmp.ber_int(1) + snmp.tlv(4, comm[1]) + snmp.tlv(
                0xA2, snmp.tlv(2, num[1]) + snmp.ber_int(err) + snmp.ber_int(1 if err else 0) + snmp.tlv(0x30, out)))
            self.sock.sendto(reply, peer)
