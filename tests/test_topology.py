"""Multi-switch topology, LLDP-MIB, coupled links, STP loop protection, multi-hop FDB,
v2 scenario export/import, and real multi-IP Net-SNMP SNMPv3 integration tests."""
import asyncio
import copy
import json
import shutil
import socket

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from switchlab.api import create_app
from switchlab.engine import Engine
from switchlab.mib import LLDP, Projection
from switchlab.models import initial_configuration
from switchlab.snmp import SnmpAdapter
from switchlab.storage import Store, split_configuration
from switchlab.topology import Topology, compute_stp
from test_api import change, revision, sign_in


def free_udp_port_on(hosts):
    """Find a UDP port free across all specified local IPv4 addresses."""
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((hosts[0], 0))
            port = probe.getsockname()[1]
        sockets = []
        try:
            for host in hosts:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind((host, port))
                sockets.append(s)
            return port
        except OSError:
            continue
        finally:
            for s in sockets:
                s.close()
    raise RuntimeError("No common free UDP port found")


def switch_change(client, path, body=None, method="POST", switch_id=None, rev=None):
    q = f"?switch_id={switch_id}" if switch_id and switch_id != "default" else ""
    if rev is None:
        rev = client.get(f"/api/v1/state{q}").json()["configuration_revision"]
    return client.request(method, f"/api/v1{path}{q}", json={**(body or {}), "expected_configuration_revision": rev})


def test_legacy_v5_db_loads_and_multi_switch_persists_across_restart(tmp_path):
    db_path = str(tmp_path / "topo.db")
    key = Fernet.generate_key()
    store = Store(db_path, key)
    try:
        # Simulate a pre-topology v5 split database missing additive LLDP/mgmt fields.
        cfg = initial_configuration(4)
        cfg.paused = True
        cfg.switch.name = "Core-SW1"
        lab, startup = split_configuration(cfg)
        startup["switch"].pop("management_ip")
        startup["switch"].pop("lldp_enabled")
        for p in startup["ports"].values():
            p.pop("lldp_mode")
        with store.transaction():
            store.put("configuration_format", 2)
            store.put("lab_configuration", lab)
            store.put("startup_configuration", startup)
            store.put("startup_revision", 1)
            store.put("configuration_revision", 1)
            store.put("revision", 1)

        loaded = store.load()
        assert loaded.switch.name == "Core-SW1"
        assert loaded.switch.management_ip is None
        assert loaded.switch.lldp_enabled is True
        assert all(p.lldp_mode == "txAndRx" for p in loaded.ports.values())

        with TestClient(create_app(store)) as c:
            sign_in(c, store)
            sw2 = change(c, "/switches", {
                "id": "sw-2", "name": "Access-SW2", "port_count": 4,
                "management_ip": "127.0.0.2", "snmp_host": "127.0.0.2",
            })
            assert sw2.status_code == 200, sw2.text
            assert sw2.json()["id"] == "sw-2"

            sw3 = change(c, "/switches", {"name": "Edge-SW3", "port_count": 4, "management_ip": "127.0.0.3"})
            assert sw3.status_code == 200, sw3.text
            sw3_id = sw3.json()["id"]

            topo = c.get("/api/v1/topology").json()
            assert [s["id"] for s in topo["switches"]] == ["default", "sw-2", "sw-3"]
            assert len({s["base_mac"] for s in topo["switches"]}) == 3

            p1 = next(iter(c.get("/api/v1/switches/default").json()["ports"]))
            p2 = next(iter(c.get("/api/v1/switches/sw-2").json()["ports"]))
            link = change(c, "/links", {
                "a_switch_id": "default", "a_port_id": p1,
                "b_switch_id": "sw-2", "b_port_id": p2, "speed_mbps": 10000,
            })
            assert link.status_code == 200, link.text
            link_id = link.json()["id"]
            assert link.json()["operational_up"] is True
            assert link.json()["stp_state"] == "forwarding"

            # Primary switch cannot be deleted.
            assert change(c, "/switches/default", method="DELETE").status_code == 409
    finally:
        store.close()

    # Reopen from disk and confirm all switches, links, and LLDP restore cleanly.
    reopened = Store(db_path, key)
    try:
        with TestClient(create_app(reopened)) as c:
            r = c.post("/api/v1/auth/login", json={"password": "fixture-password-123"})
            assert r.status_code == 200
            c.headers["X-CSRF-Token"] = r.json()["csrf_token"]
            topo = c.get("/api/v1/topology").json()
            assert [s["id"] for s in topo["switches"]] == ["default", "sw-2", "sw-3"]
            assert len(topo["links"]) == 1 and topo["links"][0]["id"] == link_id
            assert topo["links"][0]["operational_up"] is True
            lldp1 = c.get("/api/v1/switches/default/lldp").json()
            assert len(lldp1["neighbors"]) == 1
            assert lldp1["neighbors"][0]["sys_name"] == "Access-SW2"
            assert lldp1["neighbors"][0]["management_ip"] == "127.0.0.2"

            # Deleting sw-2 cleans up the link, peer carrier, LLDP, and scoped SQLite rows.
            deleted = change(c, "/switches/sw-2", method="DELETE")
            assert deleted.status_code == 200, deleted.text
            assert deleted.json()["removed_links"] == [link_id]
            assert c.get("/api/v1/switches/sw-2").status_code == 404
            assert c.get("/api/v1/switches/default/lldp").json()["neighbors"] == []
            assert c.get("/api/v1/switches/default").json()["ports"][p1]["operational_up"] is False
            leftover = reopened.db.execute("SELECT key FROM kv WHERE key LIKE 'sw:sw-2:%'").fetchall()
            assert leftover == []
    finally:
        reopened.close()


def test_coupled_carrier_double_booking_and_lldp_modes(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW-A"
    cfg.switch.management_ip = "127.0.0.1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {
            "id": "sw-b", "name": "SW-B", "port_count": 4, "management_ip": "127.0.0.2",
        }).status_code == 200
        ports_a = list(c.get("/api/v1/switches/default").json()["ports"])
        ports_b = list(c.get("/api/v1/switches/sw-b").json()["ports"])

        # Same-switch link rejected.
        assert change(c, "/links", {
            "a_switch_id": "default", "a_port_id": ports_a[0],
            "b_switch_id": "default", "b_port_id": ports_a[1],
        }).status_code == 422

        # Endpoint on port blocks link creation.
        ep = change(c, "/endpoints", {"name": "Host1", "sources": [{"mac": "02:00:00:00:00:11"}]}).json()["id"]
        assert change(c, f"/endpoints/{ep}/attachment", {"port_id": ports_a[1]}, "PUT").status_code == 200
        assert change(c, "/links", {
            "a_switch_id": "default", "a_port_id": ports_a[1],
            "b_switch_id": "sw-b", "b_port_id": ports_b[1],
        }).status_code == 409

        # Connect ports_a[0] <-> ports_b[0].
        link = change(c, "/links", {
            "a_switch_id": "default", "a_port_id": ports_a[0],
            "b_switch_id": "sw-b", "b_port_id": ports_b[0],
        }).json()
        lid = link["id"]

        # Linked port cannot accept an endpoint or a second link.
        assert change(c, f"/endpoints/{ep}/attachment", {"port_id": ports_a[0]}, "PUT").status_code == 409
        assert change(c, "/links", {
            "a_switch_id": "default", "a_port_id": ports_a[0],
            "b_switch_id": "sw-b", "b_port_id": ports_b[2],
        }).status_code == 409

        # Both sides operationally up and bidirectional LLDP active.
        assert c.get("/api/v1/switches/default").json()["ports"][ports_a[0]]["operational_up"] is True
        assert c.get("/api/v1/switches/sw-b").json()["ports"][ports_b[0]]["operational_up"] is True
        assert c.get("/api/v1/switches/default/lldp").json()["neighbors"][0]["sys_name"] == "SW-B"
        assert c.get("/api/v1/switches/sw-b/lldp").json()["neighbors"][0]["sys_name"] == "SW-A"

        # Disabling TX on SW-B (rxOnly) removes SW-B from SW-A's lldpRemTable while SW-B keeps SW-A.
        assert switch_change(c, f"/ports/{ports_b[0]}", {"lldp_mode": "rxOnly"}, "PATCH", switch_id="sw-b").status_code == 200
        lldp_a = c.get("/api/v1/switches/default/lldp").json()
        lldp_b = c.get("/api/v1/switches/sw-b/lldp").json()
        assert lldp_a["neighbors"] == [] and lldp_a["stats"]["deletes"] == 1
        assert len(lldp_b["neighbors"]) == 1 and lldp_b["neighbors"][0]["sys_name"] == "SW-A"

        # Restore txAndRx -> SW-A rediscovers SW-B.
        assert switch_change(c, f"/ports/{ports_b[0]}", {"lldp_mode": "txAndRx"}, "PATCH", switch_id="sw-b").status_code == 200
        lldp_a = c.get("/api/v1/switches/default/lldp").json()
        assert len(lldp_a["neighbors"]) == 1 and lldp_a["stats"]["inserts"] == 2

        # Admin-down on SW-B drops carrier on SW-A immediately and emits linkDown on SW-A.
        assert switch_change(c, f"/ports/{ports_b[0]}", {"admin_up": False}, "PATCH", switch_id="sw-b").status_code == 200
        assert c.get("/api/v1/switches/default").json()["ports"][ports_a[0]]["operational_up"] is False
        assert c.get("/api/v1/switches/default/lldp").json()["neighbors"] == []
        a_events = c.get("/api/v1/switches/default/events").json()["events"]
        assert any(e["kind"] == "linkDown" and e.get("port_id") == ports_a[0] for e in a_events)

        # Admin-up restores both sides; link admin_up=False drops both sides.
        assert switch_change(c, f"/ports/{ports_b[0]}", {"admin_up": True}, "PATCH", switch_id="sw-b").status_code == 200
        assert c.get("/api/v1/switches/default").json()["ports"][ports_a[0]]["operational_up"] is True
        assert change(c, f"/links/{lid}", {"admin_up": False}, "PATCH").status_code == 200
        assert c.get("/api/v1/switches/default").json()["ports"][ports_a[0]]["operational_up"] is False
        assert c.get("/api/v1/switches/sw-b").json()["ports"][ports_b[0]]["operational_up"] is False


def test_multihop_fdb_vlan_trunk_propagation_and_aging(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        for sid, name in (("sw-2", "SW2"), ("sw-3", "SW3")):
            assert change(c, "/switches", {"id": sid, "name": name, "port_count": 4}).status_code == 200

        # Create VLAN 10 and VLAN 20 on all three switches.
        for sid in ("default", "sw-2", "sw-3"):
            for vid in (10, 20):
                assert switch_change(c, "/vlans", {"vid": vid, "name": f"VLAN{vid}"}, "POST", switch_id=sid).status_code == 200

        p1 = list(c.get("/api/v1/switches/default").json()["ports"])
        p2 = list(c.get("/api/v1/switches/sw-2").json()["ports"])
        p3 = list(c.get("/api/v1/switches/sw-3").json()["ports"])

        # Access port p1[0] on SW1 carries untagged VLAN 10 + tagged VLAN 20.
        assert switch_change(c, f"/ports/{p1[0]}", {"pvid": 10, "admitted": [10, 20], "untagged": [10]}, "PATCH").status_code == 200
        # Trunk SW1:p1[3] <-> SW2:p2[3] carries VLANs 1 (untagged), 10, 20.
        assert switch_change(c, f"/ports/{p1[3]}", {"pvid": 1, "admitted": [1, 10, 20], "untagged": [1]}, "PATCH").status_code == 200
        assert switch_change(c, f"/ports/{p2[3]}", {"pvid": 1, "admitted": [1, 10, 20], "untagged": [1]}, "PATCH", switch_id="sw-2").status_code == 200
        # Trunk SW2:p2[2] <-> SW3:p3[2] carries ONLY VLAN 1 (untagged) and 10 (NOT 20!).
        assert switch_change(c, f"/ports/{p2[2]}", {"pvid": 1, "admitted": [1, 10, 20], "untagged": [1]}, "PATCH", switch_id="sw-2").status_code == 200
        assert switch_change(c, f"/ports/{p3[2]}", {"pvid": 1, "admitted": [1, 10], "untagged": [1]}, "PATCH", switch_id="sw-3").status_code == 200

        assert change(c, "/links", {"a_switch_id": "default", "a_port_id": p1[3], "b_switch_id": "sw-2", "b_port_id": p2[3]}).status_code == 200
        assert change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[2], "b_switch_id": "sw-3", "b_port_id": p3[2]}).status_code == 200

        ep = change(c, "/endpoints", {
            "name": "Dual-VLAN host",
            "sources": [
                {"mac": "02:aa:00:00:00:10", "tag": "untagged"},
                {"mac": "02:aa:00:00:00:20", "tag": 20},
            ],
        }).json()["id"]
        assert change(c, f"/endpoints/{ep}/attachment", {"port_id": p1[0]}, "PUT").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200

        fdb1 = {(r["vid"], r["mac"]): r["port_id"] for r in c.get("/api/v1/switches/default").json()["fdb"]}
        fdb2 = {(r["vid"], r["mac"]): r["port_id"] for r in c.get("/api/v1/switches/sw-2").json()["fdb"]}
        fdb3 = {(r["vid"], r["mac"]): r["port_id"] for r in c.get("/api/v1/switches/sw-3").json()["fdb"]}

        assert fdb1 == {(10, "02:aa:00:00:00:10"): p1[0], (20, "02:aa:00:00:00:20"): p1[0]}
        assert fdb2 == {(10, "02:aa:00:00:00:10"): p2[3], (20, "02:aa:00:00:00:20"): p2[3]}
        assert fdb3 == {(10, "02:aa:00:00:00:10"): p3[2]}
        assert c.get("/api/v1/switches/sw-3").json()["ports"][p3[2]]["counters"]["in_discards"] == 1

        # Removing VLAN 10 from SW2's trunk flushes VLAN 10 on SW3's uplink.
        assert switch_change(c, f"/ports/{p2[2]}", {"pvid": 1, "admitted": [1, 20], "untagged": [1]}, "PATCH", switch_id="sw-2").status_code == 200
        assert c.get("/api/v1/switches/sw-3").json()["fdb"] == []

        # Deactivate endpoint and age out on SW1 and SW2 simultaneously.
        assert change(c, f"/endpoints/{ep}", {"active": False}, "PATCH").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 300000}).status_code == 200
        assert c.get("/api/v1/switches/default").json()["fdb"] == []
        assert c.get("/api/v1/switches/sw-2").json()["fdb"] == []


def test_ring_topology_stp_loop_protection_and_failover(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "Root-SW1"
    cfg.switch.base_mac = "02:00:00:00:00:01"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4, "base_mac": "02:00:00:00:00:02"}).status_code == 200
        assert change(c, "/switches", {"id": "sw-3", "name": "SW3", "port_count": 4, "base_mac": "02:00:00:00:00:03"}).status_code == 200
        p1 = list(c.get("/api/v1/switches/default").json()["ports"])
        p2 = list(c.get("/api/v1/switches/sw-2").json()["ports"])
        p3 = list(c.get("/api/v1/switches/sw-3").json()["ports"])

        # Triangle ring: SW1-SW2, SW1-SW3, SW2-SW3.
        l12 = change(c, "/links", {"a_switch_id": "default", "a_port_id": p1[0], "b_switch_id": "sw-2", "b_port_id": p2[0]}).json()["id"]
        l13 = change(c, "/links", {"a_switch_id": "default", "a_port_id": p1[1], "b_switch_id": "sw-3", "b_port_id": p3[0]}).json()["id"]
        l23 = change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3[1]}).json()["id"]

        links = {l["id"]: l for l in c.get("/api/v1/links").json()["links"]}
        assert links[l12]["stp_state"] == "forwarding"
        assert links[l13]["stp_state"] == "forwarding"
        assert links[l23]["stp_state"] == "blocking" and links[l23]["auto_stp_blocked"] is True

        # LLDP still discovers BOTH neighbors on every switch in the ring!
        for sid in ("default", "sw-2", "sw-3"):
            assert len(c.get(f"/api/v1/switches/{sid}/lldp").json()["neighbors"]) == 2

        # Endpoint on SW2 propagates cleanly without loops or flapping: SW3 learns via SW1 (p3[0]), NOT blocked p3[1].
        ep2 = switch_change(c, "/endpoints", {"name": "RingHost", "sources": [{"mac": "02:bb:00:00:00:02"}]}, "POST", switch_id="sw-2").json()["id"]
        assert switch_change(c, f"/endpoints/{ep2}/attachment", {"port_id": p2[2]}, "PUT", switch_id="sw-2").status_code == 200
        for _ in range(3):
            assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert c.get("/api/v1/switches/default").json()["fdb"][0]["port_id"] == p1[0]
        assert c.get("/api/v1/switches/sw-3").json()["fdb"][0]["port_id"] == p3[0]
        assert not any(e["kind"] == "mac-move" for e in c.get("/api/v1/switches/sw-3/events").json()["events"])

        # Fail link SW1-SW2 -> SW2-SW3 unblocks automatically and traffic reconverges via SW3!
        assert change(c, f"/links/{l12}", {"admin_up": False}, "PATCH").status_code == 200
        links = {l["id"]: l for l in c.get("/api/v1/links").json()["links"]}
        assert links[l12]["stp_state"] == "down"
        assert links[l23]["stp_state"] == "forwarding"
        assert c.get("/api/v1/switches/default").json()["fdb"] == []

        assert change(c, "/clock/advance", {"duration_ms": 30000}).status_code == 200
        assert c.get("/api/v1/switches/sw-3").json()["fdb"][0]["port_id"] == p3[1]
        assert c.get("/api/v1/switches/default").json()["fdb"][0]["port_id"] == p1[1]


def test_individual_switch_reboot_and_v2_scenario_roundtrip(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "Core-1"
    cfg.switch.identity.sys_object_id = "2.999.10"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switch/save").status_code == 200
        assert change(c, "/switches", {
            "id": "sw-2", "name": "Edge-2", "port_count": 4,
            "management_ip": "127.0.0.2", "sys_object_id": "2.999.20",
        }).status_code == 200
        p1 = list(c.get("/api/v1/switches/default").json()["ports"])
        p2 = list(c.get("/api/v1/switches/sw-2").json()["ports"])
        link_id = change(c, "/links", {"a_switch_id": "default", "a_port_id": p1[0], "b_switch_id": "sw-2", "b_port_id": p2[0]}).json()["id"]

        ep1 = change(c, "/endpoints", {"name": "CoreHost", "sources": [{"mac": "02:cc:00:00:00:01"}]}).json()["id"]
        assert change(c, f"/endpoints/{ep1}/attachment", {"port_id": p1[1]}, "PUT").status_code == 200
        ep2 = switch_change(c, "/endpoints", {"name": "EdgeHost", "sources": [{"mac": "02:cc:00:00:00:02"}]}, "POST", switch_id="sw-2").json()["id"]
        assert switch_change(c, f"/endpoints/{ep2}/attachment", {"port_id": p2[1]}, "PUT", switch_id="sw-2").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200

        # Unsaved rename on sw-2, then reboot ONLY sw-2.
        assert switch_change(c, "/switch", {"name": "Edge-2-Unsaved"}, "PATCH", switch_id="sw-2").status_code == 200
        assert c.get("/api/v1/switches/default/lldp").json()["neighbors"][0]["sys_name"] == "Edge-2-Unsaved"

        sw1_epoch_before = c.get("/api/v1/switches/default").json()["epoch"]
        sw2_rev = c.get("/api/v1/switches/sw-2").json()["configuration_revision"]
        rb = c.post("/api/v1/switches/sw-2/reboot", json={"expected_configuration_revision": sw2_rev})
        assert rb.status_code == 200, rb.text

        # SW1 kept its own epoch and local host FDB, flushed SW2's MAC on uplink, and refreshed LLDP!
        s1 = c.get("/api/v1/switches/default").json()
        s2 = c.get("/api/v1/switches/sw-2").json()
        assert s1["epoch"] == sw1_epoch_before
        assert [r["mac"] for r in s1["fdb"]] == ["02:cc:00:00:00:01"]
        assert s2["fdb"] == [] and s2["switch"]["name"] == "Edge-2"
        assert s1["lldp_neighbors"][0]["sys_name"] == "Edge-2"
        assert s1["lldp_stats"]["deletes"] >= 1 and s1["lldp_stats"]["inserts"] >= 2

        # Advancing after SW2's independent reboot still propagates SW2's host to SW1 cleanly.
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert {r["mac"] for r in c.get("/api/v1/switches/default").json()["fdb"]} == {"02:cc:00:00:00:01", "02:cc:00:00:00:02"}

        # Export v2 scenario: no secrets/identity, contains both switches and link.
        v2 = c.get("/api/v1/scenarios/export").json()
        assert v2["schema_version"] == 2
        assert set(v2["switches"]) == {"default", "sw-2"}
        assert link_id in v2["links"]
        assert "credentials" not in json.dumps(v2) and "sys_object_id" not in json.dumps(v2)

        # Delete link and sw-2, then re-import v2 -> restores full topology while keeping default's sys_object_id!
        assert change(c, "/switches/sw-2", method="DELETE").status_code == 200
        assert len(c.get("/api/v1/topology").json()["switches"]) == 1
        assert change(c, "/scenarios/import", {"scenario": v2}).status_code == 200
        restored = c.get("/api/v1/topology").json()
        assert [s["id"] for s in restored["switches"]] == ["default", "sw-2"]
        assert len(restored["links"]) == 1 and restored["links"][0]["operational_up"] is True
        assert c.get("/api/v1/switches/default").json()["switch"]["identity"]["sys_object_id"] == "2.999.10"


async def test_multi_switch_idle_automatic_advance_has_zero_sqlite_writes(monkeypatch):
    store = Store(":memory:", Fernet.generate_key())
    try:
        cfg = initial_configuration(4)
        cfg.paused = False
        eng1 = Engine(cfg, store)
        ad1 = SnmpAdapter(eng1, store)
        topo = Topology(eng1, ad1, store)
        await topo.create_switch({"id": "sw-2", "name": "SW2", "port_count": 4})
        await topo.create_switch({"id": "sw-3", "name": "SW3", "port_count": 4})
        p1 = next(iter(topo.engines["default"].state.cfg.ports))
        p2 = list(topo.engines["sw-2"].state.cfg.ports)
        p3 = next(iter(topo.engines["sw-3"].state.cfg.ports))
        await topo.create_link({"a_switch_id": "default", "a_port_id": p1, "b_switch_id": "sw-2", "b_port_id": p2[0]})
        await topo.create_link({"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3})

        commits = []
        for sid, eng in topo.engines.items():
            orig = eng.store.commit
            def counted(*args, _sid=sid, _orig=orig, **kwargs):
                commits.append(_sid)
                return _orig(*args, **kwargs)
            monkeypatch.setattr(eng.store, "commit", counted)

        for _ in range(10):
            await topo.execute_clock("default", "advance", {"duration_ms": 100, "automatic": True})
        assert commits == []
        assert all(eng.state.sim_ms == 1000 for eng in topo.engines.values())
    finally:
        for ad in topo.adapters.values():
            ad.close()
        store.close()


@pytest.mark.skipif(shutil.which("snmpwalk") is None, reason="Net-SNMP required; run Docker test stage")
async def test_netsnmp_three_switches_distinct_loopback_ips_v3_lldp_set_and_reboot():
    """Real Net-SNMP v3 authPriv walks and SETs against 127.0.0.1, 127.0.0.2, 127.0.0.3 simultaneously."""
    async def cmd(*args):
        proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        stdout, stderr = await asyncio.wait_for(proc.communicate(), 10)
        assert proc.returncode == 0, f"{args}\nstderr={stderr.decode()}\nstdout={stdout.decode()}"
        return stdout.decode()

    ips = ("127.0.0.1", "127.0.0.2", "127.0.0.3")
    port = free_udp_port_on(ips)
    store = Store(":memory:", Fernet.generate_key())
    cfg1 = initial_configuration(4)
    cfg1.paused = True
    cfg1.switch.name = "Core-SW1"
    cfg1.switch.base_mac = "02:00:00:00:00:01"
    cfg1.switch.management_ip = ips[0]
    cfg1.switch.identity.sys_object_id = "1.3.999.101"
    eng1 = Engine(cfg1, store)
    ad1 = SnmpAdapter(eng1, store)
    topo = Topology(eng1, ad1, store)
    try:
        # Configure SNMPv3 authPriv read+write on primary switch, then copy to SW2 and SW3.
        gid = (await eng1.execute("group-save", {
            "label": "LabAdmins",
            "minimum_security_level": "authPriv",
            "polling": {"enabled": True, "view_id": "all", "networks": []},
            "writing": {"enabled": True, "view_id": "all", "networks": []},
        }))["id"]
        await eng1.execute("credential-save", {
            "label": "LabUser", "version": "3", "username": "topo-v3",
            "security_level": "authPriv", "auth_protocol": "sha256", "priv_protocol": "aes128",
            "auth_key": "topo-auth-secret", "priv_key": "topo-priv-secret", "group_id": gid,
        })
        await eng1.execute("snmp-settings", {"enabled": True, "host": ips[0], "port": port})
        await eng1.execute("save-startup")
        await ad1.reconcile()
        assert ad1.listening, ad1.status()

        # Create SW2 on 127.0.0.2:port and SW3 on 127.0.0.3:port sharing the same UDP port!
        await topo.create_switch({
            "id": "sw-2", "name": "Dist-SW2", "port_count": 4,
            "base_mac": "02:00:00:00:00:02", "management_ip": ips[1],
            "sys_object_id": "1.3.999.102", "snmp_host": ips[1], "snmp_port": port, "snmp_enabled": True,
            "copy_snmp_access_from": "default",
        })
        await topo.create_switch({
            "id": "sw-3", "name": "Access-SW3", "port_count": 4,
            "base_mac": "02:00:00:00:00:03", "management_ip": ips[2],
            "sys_object_id": "1.3.999.103", "snmp_host": ips[2], "snmp_port": port, "snmp_enabled": True,
            "copy_snmp_access_from": "default",
        })
        assert all(topo.adapters[sid].listening for sid in ("default", "sw-2", "sw-3"))
        assert len({topo.adapters[sid].engine_id for sid in ("default", "sw-2", "sw-3")}) == 3

        # Wire SW1:Eth1 <-> SW2:Eth1 and SW2:Eth2 <-> SW3:Eth1
        p1 = list(topo.engines["default"].state.cfg.ports)
        p2 = list(topo.engines["sw-2"].state.cfg.ports)
        p3 = list(topo.engines["sw-3"].state.cfg.ports)
        await topo.create_link({"a_switch_id": "default", "a_port_id": p1[0], "b_switch_id": "sw-2", "b_port_id": p2[0]})
        await topo.create_link({"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3[0]})

        def v3_base(ip):
            return [
                "-v3", "-u", "topo-v3", "-l", "authPriv",
                "-a", "SHA-256", "-A", "topo-auth-secret",
                "-x", "AES", "-X", "topo-priv-secret",
                "-On", "-t", "1", "-r", "1", f"{ip}:{port}",
            ]

        # Walk sysName & sysObjectID on all 3 IPs concurrently!
        sys_outputs = await asyncio.gather(
            cmd("snmpget", *v3_base(ips[0]), "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.2.0"),
            cmd("snmpget", *v3_base(ips[1]), "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.2.0"),
            cmd("snmpget", *v3_base(ips[2]), "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.2.0"),
        )
        assert "Core-SW1" in sys_outputs[0] and "1.3.999.101" in sys_outputs[0]
        assert "Dist-SW2" in sys_outputs[1] and "1.3.999.102" in sys_outputs[1]
        assert "Access-SW3" in sys_outputs[2] and "1.3.999.103" in sys_outputs[2]

        # Full real snmpwalk of LLDP-MIB (1.0.8802.1.1.2) on all 3 switches!
        lldp1, lldp2, lldp3 = await asyncio.gather(
            cmd("snmpwalk", *v3_base(ips[0]), "1.0.8802.1.1.2"),
            cmd("snmpwalk", *v3_base(ips[1]), "1.0.8802.1.1.2"),
            cmd("snmpwalk", *v3_base(ips[2]), "1.0.8802.1.1.2"),
        )
        # SW1 sees Dist-SW2 on bridgePort 1 with management IP 127.0.0.2
        assert '.1.0.8802.1.1.2.1.4.1.1.9.0.1.1 = STRING: "Dist-SW2"' in lldp1
        assert ".1.0.8802.1.1.2.1.4.2.1.3.0.1.1.1.4.127.0.0.2 = INTEGER: 1" in lldp1
        assert ".1.0.8802.1.1.2.1.2.2.0 = Gauge32: 1" in lldp1  # lldpStatsRemTablesInserts
        # SW2 sees BOTH Core-SW1 (port 1 -> 127.0.0.1) and Access-SW3 (port 2 -> 127.0.0.3)!
        assert '.1.0.8802.1.1.2.1.4.1.1.9.0.1.1 = STRING: "Core-SW1"' in lldp2
        assert '.1.0.8802.1.1.2.1.4.1.1.9.0.2.1 = STRING: "Access-SW3"' in lldp2
        assert ".1.0.8802.1.1.2.1.4.2.1.3.0.1.1.1.4.127.0.0.1 = INTEGER: 1" in lldp2
        assert ".1.0.8802.1.1.2.1.4.2.1.3.0.2.1.1.4.127.0.0.3 = INTEGER: 1" in lldp2
        # SW3 sees Dist-SW2 on port 1 -> 127.0.0.2
        assert '.1.0.8802.1.1.2.1.4.1.1.9.0.1.1 = STRING: "Dist-SW2"' in lldp3
        assert ".1.0.8802.1.1.2.1.4.2.1.3.0.1.1.1.4.127.0.0.2 = INTEGER: 1" in lldp3

        # Real SNMP SET admin-down on SW2's Ethernet1 (ifIndex 101) drops SW1's Ethernet1 and removes LLDP!
        await cmd("snmpset", *v3_base(ips[1]), "1.3.6.1.2.1.2.2.1.7.101", "i", "2")
        oper1 = await cmd("snmpget", *v3_base(ips[0]), "1.3.6.1.2.1.2.2.1.8.101")
        assert "INTEGER: 2" in oper1
        lldp1_down = await cmd("snmpwalk", *v3_base(ips[0]), "1.0.8802.1.1.2")
        assert "Dist-SW2" not in lldp1_down
        assert ".1.0.8802.1.1.2.1.2.3.0 = Gauge32: 1" in lldp1_down  # lldpStatsRemTablesDeletes

        # Bring SW2's Ethernet1 back up via SNMP SET -> SW1 recovers link & LLDP!
        await cmd("snmpset", *v3_base(ips[1]), "1.3.6.1.2.1.2.2.1.7.101", "i", "1")
        assert "INTEGER: 1" in await cmd("snmpget", *v3_base(ips[0]), "1.3.6.1.2.1.2.2.1.8.101")
        assert "Dist-SW2" in await cmd("snmpwalk", *v3_base(ips[0]), "1.0.8802.1.1.2.1.4.1.1")

        # Reboot ONLY SW2 -> SW2 boots increments, SW1 boots unchanged, SW1 still discovers SW2!
        sw1_boots = topo.adapters["default"].boots
        sw2_boots = topo.adapters["sw-2"].boots
        await topo.reboot_switch("sw-2")
        assert topo.adapters["default"].boots == sw1_boots
        assert topo.adapters["sw-2"].boots == sw2_boots + 1
        assert "Dist-SW2" in await cmd("snmpget", *v3_base(ips[1]), "1.3.6.1.2.1.1.5.0")
        assert "Dist-SW2" in await cmd("snmpwalk", *v3_base(ips[0]), "1.0.8802.1.1.2.1.4.1.1")
    finally:
        for ad in topo.adapters.values():
            ad.close()
        store.close()


def test_bulk_port_edit_is_atomic_and_reconciles_topology(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/vlans", {"vid": 100, "name": "Staff"}).status_code == 200
        ports = list(c.get("/api/v1/state").json()["ports"])
        r = change(c, "/ports/bulk", {
            "port_ids": ports[:2],
            "speed": 10_000_000_000,
            "lldp_mode": "txOnly",
            "pvid": 100,
            "admitted": [100],
            "untagged": [100],
            "forbidden": [],
        })
        assert r.status_code == 200, r.text
        assert r.json()["updated"] == 2
        st = c.get("/api/v1/state").json()
        for pid in ports[:2]:
            assert st["ports"][pid]["speed"] == 10_000_000_000
            assert st["ports"][pid]["lldp_mode"] == "txOnly"
            assert st["ports"][pid]["pvid"] == 100
            assert st["ports"][pid]["admitted"] == [100]
            assert st["ports"][pid]["untagged"] == [100]
        # Untouched port keeps defaults.
        assert st["ports"][ports[2]]["pvid"] == 1
        # Atomic failure: invalid VLAN rolls back ALL ports in the request.
        before = st["ports"]
        bad = change(c, "/ports/bulk", {"port_ids": [ports[0], ports[2]], "pvid": 999, "admitted": [999], "untagged": [999]})
        assert bad.status_code == 422
        assert c.get("/api/v1/state").json()["ports"] == before
        # Unknown port rolls back ALL ports in the request.
        missing = change(c, "/ports/bulk", {"port_ids": [ports[0], "nonexistent"], "admin_up": False})
        assert missing.status_code == 404
        assert c.get("/api/v1/state").json()["ports"] == before


def test_secondary_switch_default_snmp_host_respects_bridge_vs_host_mode(store, monkeypatch):
    cfg = initial_configuration(4)
    cfg.paused = True
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)

        # Docker bridge runtime sets SWITCHLAB_SNMP_DEFAULT_HOST=0.0.0.0 (and COA=0.0.0.0).
        # Leaving snmp_host blank must default to 0.0.0.0 instead of management_ip so published
        # container ports are reachable and do not fail with EADDRNOTAVAIL on a host IP.
        monkeypatch.setenv("SWITCHLAB_SNMP_DEFAULT_HOST", "0.0.0.0")
        monkeypatch.setenv("SWITCHLAB_COA_DEFAULT_HOST", "0.0.0.0")
        r_bridge = change(c, "/switches", {
            "id": "sw-bridge",
            "name": "Bridge-SW2",
            "port_count": 4,
            "management_ip": "192.0.2.11",
            "snmp_port": 1162,
        })
        assert r_bridge.status_code == 200, r_bridge.text
        st_bridge = c.get("/api/v1/state?switch_id=sw-bridge").json()
        assert st_bridge["snmp"]["host"] == "0.0.0.0"
        assert st_bridge["snmp"]["port"] == 1162
        assert st_bridge["switch"]["management_ip"] == "192.0.2.11"
        assert st_bridge["radius"]["dynamic_authorization"]["host"] == "0.0.0.0"

        # Explicit snmp_host is still honored in bridge mode.
        r_explicit = change(c, "/switches", {
            "id": "sw-explicit",
            "name": "Explicit-SW3",
            "port_count": 2,
            "management_ip": "192.0.2.12",
            "snmp_host": "127.0.0.1",
            "snmp_port": 1163,
        })
        assert r_explicit.status_code == 200, r_explicit.text
        assert c.get("/api/v1/state?switch_id=sw-explicit").json()["snmp"]["host"] == "127.0.0.1"

        # Host-network mode sets SWITCHLAB_SNMP_DEFAULT_HOST to a concrete host bind IP;
        # leaving snmp_host blank preserves defaulting to management_ip.
        monkeypatch.setenv("SWITCHLAB_SNMP_DEFAULT_HOST", "192.0.2.10")
        r_host = change(c, "/switches", {
            "id": "sw-host",
            "name": "Host-SW4",
            "port_count": 2,
            "management_ip": "192.0.2.13",
        })
        assert r_host.status_code == 200, r_host.text
        assert c.get("/api/v1/state?switch_id=sw-host").json()["snmp"]["host"] == "192.0.2.13"

        # Native mode (env unset) also preserves defaulting to management_ip.
        monkeypatch.delenv("SWITCHLAB_SNMP_DEFAULT_HOST", raising=False)
        r_native = change(c, "/switches", {
            "id": "sw-native",
            "name": "Native-SW5",
            "port_count": 2,
            "management_ip": "192.0.2.14",
        })
        assert r_native.status_code == 200, r_native.text
        assert c.get("/api/v1/state?switch_id=sw-native").json()["snmp"]["host"] == "192.0.2.14"

        # v2 scenario import in Docker bridge mode also keeps snmp.host=0.0.0.0 for new switches.
        exported = c.get("/api/v1/scenarios/export").json()
        assert change(c, "/switches/sw-bridge", method="DELETE").status_code == 200
        monkeypatch.setenv("SWITCHLAB_SNMP_DEFAULT_HOST", "0.0.0.0")
        assert change(c, "/scenarios/import", {"scenario": exported}).status_code == 200
        reimported = c.get("/api/v1/state?switch_id=sw-bridge").json()
        assert reimported["snmp"]["host"] == "0.0.0.0"
        assert reimported["switch"]["management_ip"] == "192.0.2.11"
