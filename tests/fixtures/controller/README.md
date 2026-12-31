# The controller's own fixtures

`udapi-net-cfg.json` is the udapi document a UniFi Network controller sends a UniFi OS gateway
(UXG): the configuration the controller holds for the device, in the "udapi" shape, with the
`versionDetail` table that says which udapi features the device claims.

It is **not** a capture of the EdgeRouter. It was taken off a UniFi OS gateway, so it is kept
here and not in `tests/fixtures/edgeos/`, which holds the EdgeRouter's own recorded `show` output
and is checked against the captures by `tests/test_edgeos.py`.

The document is redacted the way the captures are: the tokens and the secrets are `<REDACTED>`.
The only MAC address in it is the all-zero loopback address, which identifies no client.

The document is used as the controller's config in `tests/test_edgeos_adopt.py`, trimmed there to
the EdgeRouter's own three ports and its own networks. The parts a UXG would send that the
EdgeRouter cannot do (the Teleport section, the RADIUS profile) are left in, so that the
refusals are exercised too.

**What this proves and what it does not.** It proves that the agent reads a document of the shape
a controller sends. It does **not** prove that a 10.6.x controller sends exactly this document:
the document a real controller sends this agent has not been compared with it. See `docs/edgeos.md`.
