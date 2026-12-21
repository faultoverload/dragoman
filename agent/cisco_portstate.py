"""Port alerts and live aggregation state from the Catalyst's CLI (docs/cisco.md, "Alerts and aggregation state").

Read once a minute in the same SSH session as `show spanning-tree` (CiscoBackend._stp_ports):

  show interfaces status err-disabled   error_disabled + error_disabled_reason, only for the two causes UniFi has
                                        an alert for: bpduguard (2, "detected a network loop") and loopback (1,
                                        IOS's keepalive loop detection, UniFi's "Loop Protection"). A port down
                                        for any other cause (storm-control, psecure-violation, link-flap, ...) is
                                        only logged: the controller reads error_disabled without a reason as
                                        loop protection and raises that alert, which would be false.
  show storm-control                    anomalies 1 / 2 while IOS filters a broadcast / multicast storm on the port
                                        (Filter State "Blocking"); 4 for unknown unicast ("UU"), which the agent
                                        never configures. IOS's "U" is all unicast, not UniFi's unknown unicast.
  show port-security                    anomalies 256 (MAC locking) when a port's violation count grew since the
                                        last read (the agent uses violation restrict: drop and count)
  show etherchannel summary             which mapped ports are in which channel and which are bundled (P)
  show lacp neighbor                    the LACP partner's system id per member

Nothing is guessed: before the first read, or for a part whose command IOS refused, nothing is reported. The
anomaly bits follow disunified's reading of the controller's table (MIT; NOTICE) and were checked in the lab.
"""

import logging
import re

log = logging.getLogger("fakeswitch.cisco")

ERRDISABLED = "show interfaces status err-disabled"
STORM = "show storm-control"
PORT_SECURITY = "show port-security"
ETHERCHANNEL = "show etherchannel summary"
LACP_NEIGHBORS = "show lacp neighbor"
SHOWS = [ERRDISABLED, STORM, PORT_SECURITY, ETHERCHANNEL, LACP_NEIGHBORS]

# port_table[].anomalies: what the switch itself detected; each bit raises its alert in the controller.
ANOMALY_BROADCAST_STORM = 1
ANOMALY_MULTICAST_STORM = 2
ANOMALY_UNICAST_STORM = 4
ANOMALY_MAC_LOCKING = 256
STORM_BITS = {"B": ANOMALY_BROADCAST_STORM, "M": ANOMALY_MULTICAST_STORM, "UU": ANOMALY_UNICAST_STORM}

# error_disabled_reason, sent with error_disabled true.
ERRDIS_LOOP_PROTECTION = 1
ERRDIS_BPDU_GUARD = 2
ERRDIS_REASONS = {"bpduguard": ERRDIS_BPDU_GUARD, "loopback": ERRDIS_LOOP_PROTECTION}

SHORT = {"Gi": "GigabitEthernet", "Te": "TenGigabitEthernet", "Tw": "TwoGigabitEthernet",
         "Fi": "FiveGigabitEthernet", "Twe": "TwentyFiveGigE", "Fo": "FortyGigabitEthernet",
         "Hu": "HundredGigE", "Po": "Port-channel"}
SHORT_RE = re.compile(r"^(Twe|Gi|Te|Tw|Fi|Fo|Hu|Po)(\d+(?:/\d+)*)$")
FLAGS_RE = re.compile(r"^(\S+?)\(([A-Za-z]+)\)$")


def long_name(short):
    """'Te2/0/1' -> 'TenGigabitEthernet2/0/1'; a name that is already long (or unknown) is returned as is."""
    m = SHORT_RE.match(short)
    return SHORT[m.group(1)] + m.group(2) if m else short


def refused(text):
    """IOS refused the command (an older release without it): that part keeps its last reading."""
    return text is None or "% Invalid input" in text or "% Incomplete command" in text


def parse_errdisabled(text):
    """`show interfaces status err-disabled` -> {long name: cause}. The Name column may be empty or hold spaces,
    so a row is read as port, then 'err-disabled', then the cause."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and SHORT_RE.match(parts[0]) and "err-disabled" in parts:
            i = parts.index("err-disabled")
            if i + 1 < len(parts):
                out[long_name(parts[0])] = parts[i + 1].lower()
    return out


def parse_storm(text):
    """`show storm-control` -> {long name: {type: filter state}}, e.g. {'TenGigabitEthernet2/0/9': {'B': 'Link
    Down', 'M': 'Link Down'}}. Row: port, filter state (one or two words), upper, lower, current, action, type."""
    out = {}
    row = re.compile(r"^(\S+)\s+(Forwarding|Blocking|Link Down|Inactive|Error|\S+)\s+.*\s(B|M|U|UU)\s*$")
    for line in text.splitlines():
        m = row.match(line.strip())
        if m and SHORT_RE.match(m.group(1)):
            out.setdefault(long_name(m.group(1)), {})[m.group(3)] = m.group(2)
    return out


def parse_port_security(text):
    """`show port-security` -> {long name: violation count}."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 5 and SHORT_RE.match(parts[0]) and all(p.isdigit() for p in parts[1:4]):
            out[long_name(parts[0])] = int(parts[3])
    return out


def parse_etherchannel(text):
    """`show etherchannel summary` -> {group: {long member name: flags}}; a member's flags are IOS's letters (P
    bundled, D down, s suspended, I stand-alone, H hot-standby, ...). Long groups wrap onto further lines that
    hold only member ports."""
    out, group = {}, None
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0].isdigit() and len(parts) >= 2 and parts[1].startswith("Po"):
            group = int(parts[0])
            out[group] = {}
            parts = parts[2:]
        elif not all(FLAGS_RE.match(p) for p in parts):
            group = None
        if group is None:
            continue
        for p in parts:
            m = FLAGS_RE.match(p)
            if m and SHORT_RE.match(m.group(1)):
                out[group][long_name(m.group(1))] = m.group(2)
    return out


def parse_lacp_neighbors(text):
    """`show lacp neighbor` -> {long member name: partner system id as aa:bb:cc:dd:ee:ff}. A row: port, flags,
    LACP priority, Dev ID (0011.2233.4455), age, keys, port number, state."""
    out = {}
    for line in text.splitlines():
        m = re.match(r"^\s*(\S+)\s+\S+\s+\d+\s+([0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})\s", line)
        if m and SHORT_RE.match(m.group(1)):
            h = m.group(2).replace(".", "").lower()
            out[long_name(m.group(1))] = ":".join(h[i:i + 2] for i in range(0, 12, 2))
    return out


class PortState:
    """The minute's reading; port_fields() and lag_groups() turn it into port-table fields."""

    def __init__(self):
        self.errdisabled = {}      # long name -> cause
        self.storm = {}            # long name -> {type: filter state}
        self.violations = None     # long name -> count; None before the first read
        self.grown = set()         # ports whose violation count grew at the last read
        self.channels = None       # group -> {long name: flags}; None before the first read
        self.partners = {}         # long name -> partner system id
        self._logged = {}

    def update(self, outputs):
        """outputs: {command: its text} for the commands that ran; a missing or refused one keeps its last part."""
        def text(cmd):
            t = outputs.get(cmd)
            return None if refused(t) else t
        if (t := text(ERRDISABLED)) is not None:
            self.errdisabled = parse_errdisabled(t)
            for name, cause in self.errdisabled.items():
                if cause not in ERRDIS_REASONS and self._logged.get(name) != cause:
                    log.info("%s is err-disabled (%s): not reported to the controller, which has no alert for that "
                             "cause; IOS recovers it if 'errdisable recovery cause %s' is on, or by hand", name,
                             cause, cause)
            self._logged = dict(self.errdisabled)
        if (t := text(STORM)) is not None:
            self.storm = parse_storm(t)
        if (t := text(PORT_SECURITY)) is not None:
            counts = parse_port_security(t)
            before = self.violations
            # A count that went down was cleared: it is the new baseline, not a detection.
            self.grown = {n for n, c in counts.items() if before is not None and c > before.get(n, c)}
            self.violations = counts
        if (t := text(ETHERCHANNEL)) is not None:
            self.channels = parse_etherchannel(t)
        if (t := text(LACP_NEIGHBORS)) is not None:
            self.partners = parse_lacp_neighbors(t)

    def port_fields(self, name):
        """anomalies, and error_disabled + error_disabled_reason when IOS holds the port for a cause UniFi knows."""
        bits = 0
        for kind, state in self.storm.get(name, {}).items():
            if state == "Blocking":
                bits |= STORM_BITS.get(kind, 0)
        if name in self.grown:
            bits |= ANOMALY_MAC_LOCKING
        out = {"anomalies": bits}
        reason = ERRDIS_REASONS.get(self.errdisabled.get(name))
        if reason:
            out.update({"error_disabled": True, "error_disabled_reason": reason})
        return out

    def lag_groups(self, port_names):
        """{group: {"members": [port idx], "bundled": {port idx}, "partner": id or None}} for channels with mapped
        members, or None before the first read."""
        if self.channels is None:
            return None
        out = {}
        for group, members in self.channels.items():
            idxs = sorted(port_names.index(n) + 1 for n in members if n in port_names)
            if not idxs:
                continue
            bundled = {port_names.index(n) + 1 for n, f in members.items() if n in port_names and "P" in f}
            partner = next((self.partners[port_names[i - 1]] for i in idxs if port_names[i - 1] in self.partners),
                           None)
            out[group] = {"members": idxs, "bundled": bundled, "partner": partner}
        return out
