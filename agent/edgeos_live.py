"""The live gateway data: what the router is doing now, not what it is configured to do.

The seed (edgeos_seed.py) is the router's configuration: what it would do. This module is the
router's life: which clients are on which network, which leases it hands out, what its routing
table holds, what state its WAN link is in, and how fast the traffic moves.

Everything here is read-only, and every number comes from the readings the backend already takes.
Where a figure cannot be had, the field is left out rather than filled in with a zero: the
controller must not be told "no traffic" when the truth is "not measured".

The figures the first reading does not carry are these:

  * the client count of each network (the leases and the ARP table, per network),
  * the lease table with the pool each lease comes from,
  * the WAN's own state: its address, its link, and the gateway its default route points at,
  * the throughput, worked out from two counter samples.
"""

# The WAN interface of the EdgeRouter. The UXG calls its own WAN port eth1; the EdgeRouter's WAN
# is eth0 (docs/edgeos.md).
WAN_INTERFACE = "eth0"
LAN_INTERFACE = "eth1"


# --- the clients, per network ----------------------------------------------------------

def clients_by_network(reading):
    """{network name: [{mac, ip, vlan, name, source}]}: the clients of each network.

    Two sources, merged as in edgeos.py: the DHCP leases (who asked for an address) and the ARP
    table (who is on which interface now). A MAC in both takes the lease's address and its name.

    The network of a client is the one whose address range holds the client's address; a client
    the router does not place in any network is not counted anywhere.
    """
    out = {name: [] for name in networks_of(reading)}
    for mac, client in _merged_clients(reading).items():
        network = client.get("network")
        if network is None:
            continue
        out.setdefault(network, []).append({
            "mac": mac,
            "ip": client["ip"],
            "vlan": client.get("vlan"),
            "name": client.get("name"),
            "source": client["source"],
        })
    for name in out:
        out[name].sort(key=lambda entry: entry["mac"])
    return out


def _merged_clients(reading):
    """The clients the router knows about: {mac: {ip, vlan, name, source, network}}."""
    from edgeos import _clients, vlan_of     # the reading's own merge, kept in one place
    clients = _clients(reading)
    for mac, client in clients.items():
        client = dict(client)
        client["network"] = network_of(client["ip"], reading)
        clients[mac] = client
    return clients


def networks_of(reading):
    """The names of the networks the router serves: the interfaces and the VLANs."""
    out = []
    for name, info in sorted(reading.get("detail", {}).items()):
        if any("/" in a for a in info.get("addresses", [])):
            out.append(name)
    return out


def network_of(address, reading):
    """The name of the network whose address range holds `address`, or None."""
    import edgeos
    for name, info in sorted(reading.get("detail", {}).items()):
        addresses = [a for a in info.get("addresses", []) if "/" in a and ":" not in a]
        if addresses and edgeos.in_network(address, addresses):
            return name
    return None


def client_counts(reading):
    """{network name: {"clients": n, "leased": n, "arp": n, "dhcp_lease_count": n}}.

    `clients` is the number of clients the router knows about on that network (a lease or an ARP
    entry). `leased` is the number the DHCP server has handed out, from `show dhcp statistics`.
    `dhcp_lease_count` is the field the controller reads for a network's lease count.
    """
    clients = clients_by_network(reading)
    pools = reading.get("pool_stats") or {}
    # Which pool serves which network: the pool's subnet and the network's address range.
    out = {}
    for name, entries in clients.items():
        leased = sum(1 for entry in entries if entry["source"] == "dhcp")
        arp = sum(1 for entry in entries if entry["source"] == "arp")
        out[name] = {
            "clients": len(entries),
            "leased": leased,
            "arp": arp,
            "dhcp_lease_count": leased,
        }
    # The pools of `show dhcp statistics` count the leases the server has, which is not always the
    # number of leases in the table: a lease that has just expired may still be in the table.
    for pool, stats in pools.items():
        subnet = _pool_subnet(reading, pool)
        if subnet is None:
            continue
        out.setdefault(subnet, {"clients": 0, "leased": 0, "arp": 0, "dhcp_lease_count": 0})
        out[subnet]["pool_leased"] = stats.get("leased", 0)
        out[subnet]["pool_size"] = stats.get("size", 0)
        out[subnet]["pool_available"] = stats.get("available", 0)
        out[subnet]["dhcp_lease_count"] = stats.get("leased", 0)
    return out


def _pool_subnet(reading, pool):
    """The network a DHCP pool serves, by the address range of the lease table's pool."""
    for lease in reading.get("leases") or []:
        if lease.get("pool") == pool:
            network = network_of(lease["ip"], reading)
            if network:
                return network
    return None


# --- the lease table -------------------------------------------------------------------

def lease_table(reading):
    """The DHCP leases, with the pool each comes from and the network it belongs to.

    Each entry: mac, ip, hostname, expiry (the epoch seconds, or None), pool, network, vlan.
    """
    out = []
    for lease in reading.get("leases") or []:
        out.append({
            "mac": lease["mac"],
            "ip": lease["ip"],
            "hostname": lease.get("name"),
            "expiry": lease.get("expiry"),
            "pool": lease.get("pool"),
            "network": network_of(lease["ip"], reading),
            "vlan": _vlan_of(reading, lease["ip"]),
        })
    out.sort(key=lambda entry: entry["ip"])
    return out


def _vlan_of(reading, address):
    """The VLAN id of the network that holds `address`."""
    import edgeos
    return edgeos.vlan_of(address, reading)


def arp_clients(reading):
    """{network name: [{mac, ip, flags}]}: the clients the ARP table shows on each network.

    The ARP table is the router's own view of who is on the wire now: a client with no lease (a
    static address, or one whose lease has expired) is in here and in no other table.
    """
    out = {}
    vlans = reading.get("vlans") or {}
    import edgeos
    for iface, entries in sorted((reading.get("arp") or {}).items()):
        if edgeos.on_wan(iface):      # the provider's gateway is not a client
            continue
        for entry in entries:
            network = iface
            out.setdefault(network, []).append({
                "mac": entry["mac"],
                "ip": entry["ip"],
                "flags": entry.get("flags"),
                "vlan": vlans.get(iface),
            })
    for name in out:
        out[name].sort(key=lambda entry: entry["mac"])
    return out


# --- the WAN ---------------------------------------------------------------------------

def wan_state(reading):
    """The WAN's own state: its address, its link, and the gateway its default route points at.

    The address and the gateway come from the router's own readings: the address from the WAN
    interface, the gateway from the default route in `show ip route`. A redacted address (the
    captures have the public one redacted) is reported as None, not as the text "<PUBLIC-IP>":
    the agent does not report an address it cannot name.
    """
    detail = reading.get("detail", {}).get(WAN_INTERFACE) or {}
    addresses = [a for a in detail.get("addresses", []) if "/" in a and ":" not in a]
    address = None
    for cidr in addresses:
        candidate = cidr.split("/")[0]
        if _is_address(candidate):
            address = candidate
            break
    gateway = None
    for route in reading.get("routes") or []:
        if route.get("prefix") == "0.0.0.0/0" and route.get("via"):
            if _is_address(route["via"]):
                gateway = route["via"]
            break
    physical = (reading.get("physical") or {}).get(WAN_INTERFACE) or {}
    return {
        "interface": WAN_INTERFACE,
        "address": address,
        "prefix": addresses[0].split("/")[1] if addresses else None,
        "gateway": gateway,
        "up": bool(detail.get("state") == "up" and detail.get("link")),
        "admin_up": bool(detail.get("admin", True)),
        "speed": physical.get("speed", 0),
        "full_duplex": physical.get("full", True),
        "description": detail.get("description") or "WAN",
        # The router's own default route: where the traffic that is not for a LAN goes.
        "default_route": next((r for r in reading.get("routes") or []
                               if r.get("prefix") == "0.0.0.0/0"), None),
    }


def _is_address(text):
    """Whether the text is an IPv4 address (and not a redaction)."""
    parts = text.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        if not 0 <= int(part) <= 255:
            return False
    return True


# --- the routing table ------------------------------------------------------------------

def routing_table(reading):
    """The router's routing table: [{prefix, via, interface, kind, metric, connected}].

    `connected` says whether the route is for a network the router is on itself (a "C" in the
    router's own notation), which is the difference between a route to a LAN and a route out.
    """
    out = []
    for route in reading.get("routes") or []:
        out.append({
            "prefix": route["prefix"],
            "via": route.get("via"),
            "interface": route.get("intf"),
            "kind": route.get("kind"),
            "metric": route.get("metric"),
            "connected": route.get("kind") == "C",
            "default": route.get("prefix") == "0.0.0.0/0",
        })
    return out


# --- the throughput ----------------------------------------------------------------------

def throughput(previous, current, elapsed):
    """{interface: {"rx_bps": n, "tx_bps": n}} from two counter samples.

    `previous` and `current` are two readings of the counters (edgeos.build's output), and
    `elapsed` the seconds between them. The rate is the change in the byte counters divided by
    that time.

    A counter that went backwards (the interface was reset, or the router rebooted) gives no rate:
    the figure would be nonsense, so the interface is left out of the result rather than given a
    number that never happened.
    """
    if not elapsed or elapsed <= 0:
        return {}
    out = {}
    old = (previous or {}).get("detail") or {}
    new = (current or {}).get("detail") or {}
    for name, info in new.items():
        was = (old.get(name) or {}).get("counters") or {}
        now = info.get("counters") or {}
        rx, tx = now.get("rx_bytes"), now.get("tx_bytes")
        old_rx, old_tx = was.get("rx_bytes"), was.get("tx_bytes")
        if not all(isinstance(v, int) for v in (rx, tx, old_rx, old_tx)):
            continue
        if rx < old_rx or tx < old_tx:
            continue        # the counters were reset: no rate can be told from this pair
        out[name] = {
            "rx_bps": (rx - old_rx) / elapsed,
            "tx_bps": (tx - old_tx) / elapsed,
            "rx_bytes": rx - old_rx,
            "tx_bytes": tx - old_tx,
        }
    return out


class Rates:
    """The throughput, from one reading to the next.

    The agent reads the router every READ_EVERY seconds, so the second sample comes from the
    next reading. The first sample gives no rate: there is nothing to divide by yet.
    """

    def __init__(self):
        self.last = None      # the counters of the last reading
        self.last_time = None
        self.rates = {}       # interface -> {"rx_bps": ..., "tx_bps": ...}

    def apply(self, reading, now=None, stale=False):
        """The rates, and the new baseline. `stale`: the reading failed and the old reading is
        being reported again, so the rates are repeated and the baseline is kept."""
        import time
        now = time.time() if now is None else now
        if stale:
            return dict(self.rates)
        if self.last is not None and self.last_time is not None and now > self.last_time:
            self.rates = throughput(self.last, reading, now - self.last_time)
        # The baseline is the whole reading: the counters of every interface are in it.
        self.last = reading
        self.last_time = now
        return dict(self.rates)
