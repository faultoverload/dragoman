# EdgeOS: the design

**This page has moved.** The design of the EdgeOS backend — which UniFi model the agent presents and why,
what the controller expects in the inform, and the mapping from every EdgeOS command to every inform field with
each row marked measured or assumed — is now part of **[edgeos.md](edgeos.md)**, together with the write path,
the capability matrix and the honest state.

    docs/edgeos.md#what-was-measured-and-on-what
    docs/edgeos.md#which-unifi-model-to-present
    docs/edgeos.md#the-mapping-table
    docs/edgeos.md#the-read-path

Nothing was dropped: the text of this page is in that one, and the mapping table's row count is still checked by
`tools/count-edgeos-mapping.py`, which reads the merged document now.
