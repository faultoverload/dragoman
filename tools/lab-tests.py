#!/usr/bin/env python3
"""Tests against a lab controller and the simulated switch (docs/testing.md).

Environment: LAB_URL (the lab controller, https://host:8443), U and P (its admin login), LAB_SSH (user@host of the
Docker host running the stack; sudo without a password there), STACK_DIR (the stack's compose directory on that
host), STATE_DIR (the simulated switch's state directory there) and SIM_CONTAINER (its container name).
    python3 -I tools/lab-tests.py models|actions|actions2|resilience [outdir]
    python3 -I tools/lab-tests.py adopt <model>

models      adopt the simulated switch as each candidate model and record what the controller makes of it
actions     on the current model, send every switch setting/command and record what reaches the switch
resilience  switch offline and back, controller restart

Results go to outdir (default ./lab-results) as JSON plus a summary on stdout. Only lab systems are touched.
Never prints secrets: device records are reduced to chosen fields, messages come from the simulated switch's
redacted log, config diffs pass through redact_text.
"""

import difflib
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import http.cookiejar

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "agent"))
from redact import redact_text  # noqa: E402

BASE = os.environ["LAB_URL"].rstrip("/")
VM = os.environ["LAB_SSH"]
MAC = os.environ.get("DEVICE_MAC", "02:4e:49:43:00:01")   # the simulated switch
STACK = os.environ["STACK_DIR"]
STATE = os.environ["STATE_DIR"]
SIM_CONTAINER = os.environ["SIM_CONTAINER"]

COPPER_25G = {"DEVICE_COPPER_MEDIA": "2P5GE", "DEVICE_COPPER_CAPS": "1048687", "DEVICE_COPPER_SPEED": "2500"}
MODELS = {
    "pro-hd-24-poe": dict(DEVICE_MODEL="USPH24P", DEVICE_MODEL_DISPLAY="USW-Pro-HD-24-PoE", DEVICE_SYSID="60786",
                          DEVICE_VERSION="7.4.12.1073", DEVICE_COPPER_PORTS="24", DEVICE_SFP_PORTS="2", **COPPER_25G),
    "pro-hd-24-poe-28": dict(DEVICE_MODEL="USPH24P", DEVICE_MODEL_DISPLAY="USW-Pro-HD-24-PoE",
                             DEVICE_SYSID="60786",
                             DEVICE_VERSION="7.4.12.1073", DEVICE_COPPER_PORTS="24", DEVICE_SFP_PORTS="4", **COPPER_25G),
    "pro-xg-24-poe": dict(DEVICE_MODEL="USWPXG24P", DEVICE_MODEL_DISPLAY="USW-Pro-XG-24-PoE", DEVICE_SYSID="60740",
                          DEVICE_VERSION="7.4.12.1073", DEVICE_COPPER_PORTS="24", DEVICE_SFP_PORTS="2", **COPPER_25G),
    "pro-max-24-poe": dict(DEVICE_MODEL="USPM24P", DEVICE_MODEL_DISPLAY="USW-Pro-Max-24-PoE", DEVICE_SYSID="60763",
                           DEVICE_VERSION="7.4.12.1073", DEVICE_COPPER_PORTS="24", DEVICE_SFP_PORTS="2", **COPPER_25G),
}
DEVICE_FIELDS = ("model", "name", "state", "adopted", "version", "upgradable", "upgrade_to_firmware",
                 "required_version", "model_in_lts", "model_in_eol", "unsupported", "unsupported_reason",
                 "model_incompatible", "adoptable_when_upgraded", "total_max_power", "num_port", "cfgversion",
                 "port_overrides", "stp_priority", "locating")


class Lab:
    def __init__(self):
        ctx = ssl._create_unverified_context()
        self.op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                              urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.login()

    def login(self):
        self.call("/api/login", {"username": os.environ["U"], "password": os.environ["P"]})

    def call(self, path, body=None, method=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(BASE + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with self.op.open(req, timeout=60) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            return {"meta": {"rc": "error", "http": e.code, "msg": e.read()[:200].decode("utf-8", "replace")}}
        except OSError as e:
            return {"meta": {"rc": "error", "msg": str(e)}}

    def device(self):
        for d in self.call("/api/s/default/stat/device").get("data", []):
            if d.get("mac") == MAC:
                return d
        return None

    def wait_state(self, want, timeout=240):
        t0 = time.time()
        while time.time() - t0 < timeout:
            d = self.device()
            if d and d.get("state") == want:
                return d, round(time.time() - t0)
            time.sleep(5)
        return self.device(), None

    def devmgr(self, cmd, **kw):
        return self.call("/api/s/default/cmd/devmgr", dict(cmd=cmd, mac=MAC, **kw))["meta"]

    def put_device(self, body):
        d = self.device()
        return self.call(f"/api/s/default/rest/device/{d['_id']}", body, method="PUT")["meta"]


def ssh(cmd, check=True):
    r = subprocess.run(["ssh", VM, cmd], capture_output=True, text=True, timeout=300)
    if check and r.returncode:
        raise RuntimeError(f"ssh failed: {r.stderr.strip()[:300]}")
    return r.stdout


def summary(d):
    if not d:
        return None
    out = {k: d.get(k) for k in DEVICE_FIELDS if k in d}
    pt = d.get("port_table", [])
    out["ports_reported"] = len(pt)
    out["port_media_speeds"] = sorted({(p.get("media"), p.get("speed_caps"), p.get("port_poe", False)) for p in pt},
                                      key=str)
    out["port1"] = {k: pt[0].get(k) for k in ("media", "speed", "speed_caps", "poe_caps", "port_poe", "up")} if pt else None
    for k, v in d.items():
        if any(w in k for w in ("support", "incompat", "unknown")) and k not in out:
            out[k] = v
    return out


def messages(since_line=0):
    raw = ssh(f"sudo cat {STATE}/messages.jsonl 2>/dev/null || true")
    lines = [json.loads(x) for x in raw.splitlines() if x.strip()]
    return lines[since_line:], len(lines)


def cfg_files():
    return ssh(f"sudo ls {STATE}/cfg 2>/dev/null || true").split()


def cfg_diff(a, b):
    ta = ssh(f"sudo cat {STATE}/cfg/{a}").splitlines()
    tb = ssh(f"sudo cat {STATE}/cfg/{b}").splitlines()
    diff = [l for l in difflib.unified_diff(ta, tb, lineterm="", n=0) if l[:1] in "+-" and l[:3] not in ("+++", "---")]
    return [redact_text(l) for l in diff]


def reset_and_adopt(lab, env):
    """Delete the device, restart the simulated switch as `env`, adopt it, wait until connected."""
    # Stop the old simulated switch first: while it informs, a deleted device comes straight back, and an Adopt
    # sent while the container restarts finds no SSH server and leaves the device ADOPT_FAILED.
    ssh(f"cd {STACK} && sudo docker-compose stop sim >/dev/null 2>&1")
    if lab.device():
        lab.call("/api/s/default/cmd/sitemgr", {"cmd": "delete-device", "mac": MAC})
        for _ in range(12):
            time.sleep(5)
            if not lab.device():
                break
    text = "".join(f"{k}={v}\n" for k, v in env.items())
    ssh(f"printf '%s' '{text}' | sudo tee {STACK}/sim.env >/dev/null; "
        f"sudo rm -rf {STATE}/state.json {STATE}/messages.jsonl {STATE}/cfg {STATE}/*_cfg.txt; "
        f"cd {STACK} && sudo docker-compose up -d --force-recreate sim >/dev/null 2>&1; "
        f"for i in $(seq 1 30); do sudo docker logs {SIM_CONTAINER} 2>&1 | grep -q 'ssh listening' && break; "
        f"sleep 2; done")
    t0 = time.time()
    while time.time() - t0 < 120:
        d = lab.device()
        if d and d.get("state") == 2 and not d.get("adopted"):
            break
        time.sleep(5)
    else:
        return {"error": "never pending", "device": summary(lab.device())}
    t_pending = round(time.time() - t0)
    time.sleep(5)
    lab.devmgr("adopt")
    d, t_conn = lab.wait_state(1, 240)
    return {"pending_after_s": t_pending, "connected_after_s": t_conn, "device": summary(d)}


def test_models(lab, out):
    results = {}
    for name, env in MODELS.items():
        print(f"== model {name}", flush=True)
        r = reset_and_adopt(lab, env)
        time.sleep(40)  # let a few informs land
        r["device_after_40s"] = summary(lab.device())
        msgs, _ = messages()
        r["messages"] = [m["reply"].get("_type") for m in msgs]
        results[name] = r
        d = r["device_after_40s"] or {}
        print(json.dumps({k: d.get(k) for k in ("name", "state", "version", "upgradable", "upgrade_to_firmware",
                                               "ports_reported", "port1")}), flush=True)
    json.dump(results, open(os.path.join(out, "models.json"), "w"), indent=1)


def act(lab, label, fn, wait=45):
    """Run one action, wait for the switch to hear about it, record messages and config changes."""
    before_cfg = cfg_files()
    _, n0 = messages()
    meta = fn()
    time.sleep(wait)
    msgs, _ = messages(n0)
    after_cfg = cfg_files()
    diff = cfg_diff(before_cfg[-1], after_cfg[-1]) if before_cfg and after_cfg and after_cfg[-1] != before_cfg[-1] else []
    d = lab.device()
    rec = {"action": label, "api": meta, "messages": [m["reply"] for m in msgs], "cfg_diff": diff,
           "state_after": d.get("state") if d else None}
    kinds = [m["reply"].get("_type") + (":" + str(m["reply"].get("cmd")) if m["reply"].get("cmd") else "") for m in msgs]
    print(f"-- {label}: api={meta.get('rc')} {meta.get('msg', '')} msgs={kinds} cfg_lines={len(diff)} "
          f"state={rec['state_after']}", flush=True)
    for line in diff[:12]:
        print("     " + line, flush=True)
    return rec


def test_actions(lab, out):
    d = lab.device()
    nets = {n["name"]: n["_id"] for n in lab.call("/api/s/default/rest/networkconf")["data"]}
    if "lab-vlan30" not in nets:
        r = lab.call("/api/s/default/rest/networkconf", {"name": "lab-vlan30", "purpose": "vlan-only",
                                                         "vlan_enabled": True, "vlan": 30, "enabled": True})
        nets["lab-vlan30"] = r["data"][0]["_id"]
    v30 = nets["lab-vlan30"]
    po = []

    def override(port_idx, **kw):
        nonlocal po
        po = [p for p in po if p["port_idx"] != port_idx] + [dict(port_idx=port_idx, **kw)]
        return lambda: lab.put_device({"port_overrides": po})

    recs = [
        act(lab, "rename device to lab-switch", lambda: lab.put_device({"name": "lab-switch"})),
        act(lab, "port 3 disabled", override(3, forward="disabled")),
        act(lab, "port 4 native VLAN 30, no tagged", override(4, forward="customize", native_networkconf_id=v30,
                                                              tagged_vlan_mgmt="block_all")),
        act(lab, "port 5 PoE off", override(5, poe_mode="off")),
        act(lab, "port 7 forced 2500 full duplex", override(7, autoneg=False, speed=2500, full_duplex=True)),
        act(lab, "port 8 name 'Office AP'", override(8, name="Office AP")),
        act(lab, "ports 9-10 link aggregation", override(9, op_mode="aggregate", aggregate_num_ports=2)),
        act(lab, "port 11 mirrors port 12", override(11, op_mode="mirror", mirror_port_idx=12)),
        act(lab, "port 13 storm control + isolation", override(13, stormctrl_bcast_enabled=True,
                                                               stormctrl_bcast_rate=100, isolation=True)),
        act(lab, "STP priority 4096", lambda: lab.put_device({"stp_priority": "4096"})),
        act(lab, "jumbo frames on", lambda: lab.put_device({"jumboframe_enabled": True})),
        act(lab, "port 6 PoE power-cycle", lambda: lab.devmgr("power-cycle", port_idx=6), wait=30),
        act(lab, "locate on", lambda: lab.devmgr("set-locate"), wait=30),
        act(lab, "locate off", lambda: lab.devmgr("unset-locate"), wait=30),
        act(lab, "force provision", lambda: lab.devmgr("force-provision"), wait=40),
        act(lab, "restart", lambda: lab.devmgr("restart", reboot_type="soft"), wait=60),
        act(lab, "firmware upgrade", lambda: lab.devmgr("upgrade"), wait=90),
    ]
    json.dump(recs, open(os.path.join(out, "actions.json"), "w"), indent=1)


def test_actions2(lab, out):
    """Second pass, with the field names the first pass got wrong on 10.6.109: aggregation takes a member list
    (api.err.InvalidAggregateMember otherwise), and jumbo frames are a site setting, not a device one."""
    d = lab.device()
    po = [p for p in d.get("port_overrides", []) if p.get("op_mode") in (None, "switch")]

    def with_override(entry):
        def run():
            nonlocal po
            po = [p for p in po if p["port_idx"] != entry["port_idx"]] + [entry]
            return lab.put_device({"port_overrides": po})
        return run

    def site_setting(key, body):
        for s in lab.call("/api/s/default/get/setting")["data"]:
            if s.get("key") == key:
                return lab.call(f"/api/s/default/set/setting/{key}/{s['_id']}", body)["meta"]
        return {"rc": "error", "msg": f"no setting {key}"}

    recs = [
        act(lab, "port 3 disabled (enable false)", with_override({"port_idx": 3, "forward": "disabled", "enable": False})),
        act(lab, "ports 9-10 link aggregation (members)", with_override(
            {"port_idx": 9, "op_mode": "aggregate", "aggregate_members": [9, 10], "lag_idx": 1})),
        act(lab, "port 11 mirrors port 12", with_override({"port_idx": 11, "op_mode": "mirror", "mirror_port_idx": 12})),
        act(lab, "port 13 storm control + isolation", with_override(
            {"port_idx": 13, "stormctrl_bcast_enabled": True, "stormctrl_bcast_rate": 100, "isolation": True})),
        act(lab, "site: jumbo frames on", lambda: site_setting("global_switch", {"jumboframe_enabled": True})),
        act(lab, "site: jumbo frames off", lambda: site_setting("global_switch", {"jumboframe_enabled": False})),
    ]
    json.dump(recs, open(os.path.join(out, "actions2.json"), "w"), indent=1)


def test_resilience(lab, out):
    recs = {}
    print("== switch offline 150 s", flush=True)
    ssh(f"cd {STACK} && sudo docker-compose stop sim >/dev/null 2>&1")
    states = []
    for _ in range(10):
        time.sleep(15)
        d = lab.device()
        states.append(d.get("state") if d else None)
    ssh(f"cd {STACK} && sudo docker-compose start sim >/dev/null 2>&1")
    d, t = lab.wait_state(1, 180)
    recs["offline"] = {"states_every_15s": states, "reconnected_after_s": t}
    print(json.dumps(recs["offline"]), flush=True)
    print("== controller restart", flush=True)
    ssh(f"cd {STACK} && sudo docker-compose restart controller >/dev/null 2>&1")
    for _ in range(60):
        time.sleep(5)
        try:
            lab.login()
            if lab.device():
                break
        except Exception:
            pass
    d, t = lab.wait_state(1, 240)
    recs["controller_restart"] = {"connected_after_login_s": t, "device": summary(d)}
    print(json.dumps({"connected_after_login_s": t, "state": d.get("state") if d else None}), flush=True)
    json.dump(recs, open(os.path.join(out, "resilience.json"), "w"), indent=1)


def main():
    what = sys.argv[1]
    lab = Lab()
    if what == "adopt":   # adopt <model name from MODELS>: leave the simulated switch as that model
        r = reset_and_adopt(lab, MODELS[sys.argv[2]])
        print(json.dumps({k: r.get(k) for k in ("pending_after_s", "connected_after_s", "error")}))
        return
    out = sys.argv[2] if len(sys.argv) > 2 else "lab-results"
    os.makedirs(out, exist_ok=True)
    {"models": test_models, "actions": test_actions, "actions2": test_actions2,
     "resilience": test_resilience}[what](lab, out)


if __name__ == "__main__":
    main()
