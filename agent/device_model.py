"""The device's identity in the controller's catalog: the model it poses as (docs/protocol.md, "Identity").

The controller draws a device's faceplate from the `model` field of its inform and offers it only the
features that model has, so the model is a property of the switch, not of the operator's settings.

These are the defaults of the agent: the simulated switch and the backends that do not care pose as a
USW-Pro-24-PoE, and the operator may change them with DEVICE_MODEL, DEVICE_MODEL_DISPLAY and
DEVICE_SYSID (agent/settings.py). A backend whose switch has its own model returns it from
`Backend.model()` (agent/backend.py) and these defaults do not apply to it: the Catalyst on classic
IOS 12.2 poses as a USW-Pro-24, which has no PoE (agent/cisco12_model.py).
"""

import os

MODEL = os.environ.get("DEVICE_MODEL", "US24PRO")
MODEL_DISPLAY = os.environ.get("DEVICE_MODEL_DISPLAY", "USW-Pro-24-PoE")
SYSID = int(os.environ.get("DEVICE_SYSID", "0") or 0) or None   # the catalog's systemIdHexadecimal, as a number
