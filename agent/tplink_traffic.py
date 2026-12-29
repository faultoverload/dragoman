"""Estimated byte counters on access ports only, using matched uplink samples."""

import json
import logging
import math
import os

log = logging.getLogger("dragoman.tplink_traffic")
SIDES = ("rx", "tx")
MOD = 2**32


def enabled():
    return os.environ.get("TPLINK_TRAFFIC_ESTIMATE", "0") == "1"


def packets(old, new, speed, dt):
    delta = new - old
    if delta < 0:
        if old < MOD * 0.95 or new > MOD * 0.05:
            return None
        delta += MOD
    if delta > speed * 1e6 * dt / (64 * 8):
        return None
    return delta


def sample(rows, snmp):

    return {
        "t": snmp["time"],
        "octets": [snmp[k + "_bytes"] for k in SIDES],
        "ports": [[r["speed"] if r["up"] and r["enable"] else 0, r["rx_packets"], r["tx_packets"]] for r in rows],
    }


def step(state, now, window):
    old = state.get("last")
    dt = now["t"] - old["t"] if old else 0
    totals = [pair[:] for pair in state.get("totals", [[0, 0] for _ in range(23)])]
    result = {
        "last": now,
        "totals": totals,
        "history": [],
        "mean": [None, None],
        "source": "estimated_access_only",
        "window": window,
    }
    if not (0 < dt <= 150 and old["ports"][23][0] == now["ports"][23][0] in (10, 100, 1000)):
        return result
    history = [h for h in state["history"] if h[0] > now["t"] - window]
    diffs = []
    for side in range(2):
        inc = now["octets"][side] - old["octets"][side]
        count = packets(old["ports"][23][1 + side], now["ports"][23][1 + side], now["ports"][23][0], dt)
        if count is None or inc < 0 or inc > dt * now["ports"][23][0] * 126000:
            return result
        # Reject unaligned observations. Do not mix invalid input into the mean.
        diffs.append([inc, count] if count and 50 <= inc / count <= 10240 else [0, 0])
    history.append([now["t"], dt, *diffs])
    result["history"] = history
    for side in range(2):
        total = count = 0
        for h in history:
            fraction = min(1.0, (h[0] - now["t"] + window) / h[1])
            total += h[side + 2][0] * fraction
            count += h[side + 2][1] * fraction
        if count:
            result["mean"][side] = round(total / count, 3)
    for i, port in enumerate(now["ports"][:23]):
        speed = port[0]
        if not speed or speed != old["ports"][i][0]:
            continue
        for side in range(2):
            mean = result["mean"][1 - side]
            delta = packets(old["ports"][i][1 + side], port[1 + side], speed, dt)
            if delta and mean:
                totals[i][side] += min(round(delta * mean), math.floor(speed * 125000 * dt))
    return result


def publish(rows, state):
    for i, pair in enumerate(state["totals"]):
        if i >= len(rows) - 1:
            raise ValueError("invalid access port")
        rows[i].update(rx_bytes=pair[0], tx_bytes=pair[1])


def valid_state(state):
    """Check the persisted fields used by step() and publish() before consuming any totals."""

    def counts(values, size):
        return (
            isinstance(values, list)
            and len(values) == size
            and all(type(n) is int and 0 <= n < 2**64 for n in values)
        )

    def positive(n):
        return type(n) in (float, int) and 0 < n < 1e12

    if not isinstance(state, dict) or state.get("uplink") not in range(1, 25):
        return False
    totals = state.get("totals")
    if not isinstance(totals, list) or len(totals) != 23 or not all(counts(pair, 2) for pair in totals):
        return False
    last = state.get("last")
    if last is not None:
        if not isinstance(last, dict) or not positive(last.get("t")) or not counts(last.get("octets"), 2):
            return False
        ports = last.get("ports")
        if not isinstance(ports, list) or len(ports) != 24 or not all(counts(p, 3) for p in ports):
            return False
    history = state.get("history")
    return isinstance(history, list) and all(
        isinstance(h, list)
        and len(h) == 4
        and positive(h[0])
        and positive(h[1])
        and counts(h[2], 2)
        and counts(h[3], 2)
        for h in history
    )


def load_state(path, save):
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        if state == {} or valid_state(state):
            return state
    except FileNotFoundError:
        return {}
    except (ValueError, RecursionError):
        pass
    log.warning("invalid estimates.json, restarting access totals from zero")
    save(path, {})
    return {}


def update(rows, snmp, path, save, uplink):
    # Keep the uplink last in the private sampling format only.
    by_port = {r["port_idx"]: r for r in rows}
    if set(by_port) != set(range(1, 25)) or uplink not in by_port or len(rows) != 24:
        raise ValueError("invalid port table")
    rows = [by_port[i] for i in sorted(by_port) if i != uplink] + [by_port[uplink]]
    state = load_state(path, save)
    if state.get("uplink") != uplink:
        state = {}
    if snmp is not None:
        window = int(os.environ.get("TPLINK_TRAFFIC_WINDOW", "300"))
        state = step(state, sample(rows, snmp), window)
        state["uplink"] = uplink
        save(path, state)

    elif state and state.get("last"):
        state.update(last=None, history=[], mean=[None, None])
        state["uplink"] = uplink
        save(path, state)
    if state:
        publish(rows, state)


def peer(speed):
    """Read the other end of the link. Net-SNMP reads credentials from its own file."""
    import re
    import subprocess
    import time

    host = os.environ["TPLINK_PEER"]
    index = int(os.environ["TPLINK_PEER_INDEX"])
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", host) or not 1 <= index <= 2147483647:
        raise ValueError("invalid SNMP peer")
    # ifName, ifAlias, ifOperStatus, ifHighSpeed, HCOut/InOctets, errors and discards.
    columns = (
        "31.1.1.1.1",
        "31.1.1.1.18",
        "2.2.1.8",
        "31.1.1.1.15",
        "31.1.1.1.10",
        "31.1.1.1.6",
        "2.2.1.20",
        "2.2.1.14",
        "2.2.1.19",
        "2.2.1.13",
    )
    oids = [f".1.3.6.1.2.1.{col}.{index}" for col in columns]
    result = subprocess.run(
        ["snmpget", "-v3", "-l", "authPriv", "-Oqve", "-t", "1", "-r", "1", host, *oids],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=5,
        env={k: os.environ[k] for k in ("PATH", "HOME", "SNMPCONFPATH") if k in os.environ},
    )
    values = [v.strip('"') for v in result.stdout.decode().splitlines()]
    if (
        result.returncode
        or len(values) != 10
        or values[0] != os.environ["TPLINK_PEER_NAME"]
        or values[1] != os.environ.get("TPLINK_PEER_ALIAS", values[1])
        or values[2:4] != ["1", str(speed)]
    ):
        raise ValueError("SNMP peer mismatch")
    keys = ("rx_bytes", "tx_bytes", "peer_tx_errors", "peer_rx_errors", "peer_tx_dropped", "peer_rx_dropped")
    counters = dict(zip(keys, map(int, values[4:])))
    if min(counters.values()) < 0:
        raise ValueError("negative counter")
    return dict(counters, time=time.time())
