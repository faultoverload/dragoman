"""The UniFi model the WS-C3750G-24T-S poses as, and why that one (docs/cisco12.md, "The model").

The controller draws a device's faceplate from the `model` field of its inform, and offers it only the
features that model has. So the model is a choice with consequences, and it is made here, in one place,
with its reasons, so that the rest of the backend can ask what the model is.

The choice: **USW-Pro-24** (`US24PRO2`, system id 60215).

Why this one, and not the others the 10.6.x controller accepts:

  * **It is the closest 24-port UniFi switch without PoE.** The WS-C3750G-24T-S has 24 10/100/1000Base-T
    copper ports and no PoE at all: `show power inline` answers "n/a" for the module and lists no port.
    Every UniFi 24-port model that carries PoE (`US24PRO` = USW Pro 24 PoE, `US24P250`/`US24P500` =
    US-24-250W/500W, `US24PL2`, `USPM24P`, ...) would put PoE controls in the controller for ports that
    cannot do PoE. The agent would have to answer every PoE request with "not possible".
  * **It has 2 SFP+ cages, and this switch has none.** The 3750G-24T-S has no SFP cage at all (the
    -24T-S is the copper-only model; the -24TS-S is the one with fibre). The cages are the model's, and
    the controller draws them: the two ports the switch does not have are left out of the inform's
    port table, so the controller draws them empty. The state is the switch's; the faceplate is the
    model's.
  * **It is the model the project already uses for gigabit Catalysts.** `docs/testing.md` names
    `US24PRO2` (sysid 60215) for a 24-copper + 2-SFP+ Catalyst, and `docs/cisco.md` uses it for the
    3850-24T. The controller accepts it on Network 10.6.x (the project's tested line) and draws it as
    24 gigabit ports and 2 SFP+ cages.
  * **What it is not:** `US24` (USW 24 G1) and `USL24` (USW 24 G2) are also 24-port switches without
    PoE, but they are the older G1/G2 models with 2 SFP (1G) cages and fewer features; `USXG24` is the
    Enterprise XG 24 with 25G cages; `US24PRO2` is the closest match for a 24-gigabit-port switch with
    no PoE that the 10.6.x controller draws with the port features this backend claims.

The model's own limits (the counts the controller reads) are what the switch can do, not what the model can do: a
3750G has 48 port-channel numbers and runs 2 SPAN sessions at a time (cisco12.py's `limits`).
"""

MODEL = "US24PRO2"
MODEL_DISPLAY = "USW-Pro-24"
SYSID = 60215

# The model's ports: 24 copper and 2 SFP+ cages. The copper ports are the switch's own GigabitEthernet
# ports; the cages are the model's, and the switch has none (a 3750G-24T-S has no SFP cage).
COPPER_PORTS = 24
SFP_PORTS = 2

# What a port of the model reports for its media and its caps, as a real USW Pro 24 does: the copper
# ports are gigabit (media "GE", caps 1048623) and the cages are SFP+ (media "SFP+", caps 1048928).
# These are the same numbers the Catalyst backend uses (agent/cisco.py), so the controller draws the
# port the same way for both.
GE_CAPS, SFP_CAPS = 1048623, 1048928

# The model's port count as the controller sees it: the switch's own copper ports plus the model's
# empty cages. The cages are reported down and disabled: there is nothing behind them.
TOTAL_PORTS = COPPER_PORTS + SFP_PORTS


def port_media(idx):
    """(media, speed_caps) for UniFi port `idx` (1-based): the copper ports first, then the cages."""
    if idx <= COPPER_PORTS:
        return "GE", GE_CAPS
    return "SFP+", SFP_CAPS
