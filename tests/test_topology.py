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
from switchlab.mib import LLDP, Projection
from switchlab.models import initial_configuration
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


def lab_change(client, path, body=None, method="POST", rev=None):
    if rev is None:
        rev = client.get("/api/v1/topology").json()["configuration_revision"]
    return client.request(method, f"/api/v1{path}", json={**(body or {}), "expected_configuration_revision": rev})


def switch_change(client, path, body=None, method="POST", switch_id=None, rev=None):
    q = f"?switch_id={switch_id}" if switch_id else ""
    if rev is None:
        rev = client.get("/api/v1/topology").json()["configuration_revision"]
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
            assert [s["id"] for s in topo["switches"]] == ["sw-1", "sw-2", "sw-3"]
            assert len({s["base_mac"] for s in topo["switches"]}) == 3

            p1 = next(iter(c.get("/api/v1/switches/sw-1").json()["ports"]))
            p2 = next(iter(c.get("/api/v1/switches/sw-2").json()["ports"]))
            link = change(c, "/links", {
                "a_switch_id": "sw-1", "a_port_id": p1,
                "b_switch_id": "sw-2", "b_port_id": p2, "speed_mbps": 10000,
            })
            assert link.status_code == 200, link.text
            link_id = link.json()["id"]
            assert link.json()["operational_up"] is True
            assert link.json()["stp_state"] == "forwarding"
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
            assert [s["id"] for s in topo["switches"]] == ["sw-1", "sw-2", "sw-3"]
            assert len(topo["links"]) == 1 and topo["links"][0]["id"] == link_id
            assert topo["links"][0]["operational_up"] is True
            lldp1 = c.get("/api/v1/switches/sw-1/lldp").json()
            assert len(lldp1["neighbors"]) == 1
            assert lldp1["neighbors"][0]["sys_name"] == "Access-SW2"
            assert lldp1["neighbors"][0]["management_ip"] == "127.0.0.2"

            # Deleting sw-2 cleans up the link, peer carrier, LLDP, and scoped SQLite rows.
            deleted = change(c, "/switches/sw-2", method="DELETE")
            assert deleted.status_code == 200, deleted.text
            assert deleted.json()["removed_links"] == [link_id]
            assert c.get("/api/v1/switches/sw-2").status_code == 404
            assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"] == []
            assert c.get("/api/v1/switches/sw-1").json()["ports"][p1]["operational_up"] is False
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
        ports_a = list(c.get("/api/v1/switches/sw-1").json()["ports"])
        ports_b = list(c.get("/api/v1/switches/sw-b").json()["ports"])

        # Same-switch link rejected.
        assert change(c, "/links", {
            "a_switch_id": "sw-1", "a_port_id": ports_a[0],
            "b_switch_id": "sw-1", "b_port_id": ports_a[1],
        }).status_code == 422

        # Endpoint on port blocks link creation.
        ep = change(c, "/endpoints", {"name": "Host1", "sources": [{"mac": "02:00:00:00:00:11"}]}).json()["id"]
        assert change(c, f"/endpoints/{ep}/attachment", {"port_id": ports_a[1]}, "PUT").status_code == 200
        assert change(c, "/links", {
            "a_switch_id": "sw-1", "a_port_id": ports_a[1],
            "b_switch_id": "sw-b", "b_port_id": ports_b[1],
        }).status_code == 409

        # Connect ports_a[0] <-> ports_b[0].
        link = change(c, "/links", {
            "a_switch_id": "sw-1", "a_port_id": ports_a[0],
            "b_switch_id": "sw-b", "b_port_id": ports_b[0],
        }).json()
        lid = link["id"]

        # Linked port cannot accept an endpoint or a second link.
        assert change(c, f"/endpoints/{ep}/attachment", {"port_id": ports_a[0]}, "PUT").status_code == 409
        assert change(c, "/links", {
            "a_switch_id": "sw-1", "a_port_id": ports_a[0],
            "b_switch_id": "sw-b", "b_port_id": ports_b[2],
        }).status_code == 409

        # Both sides operationally up and bidirectional LLDP active.
        assert c.get("/api/v1/switches/sw-1").json()["ports"][ports_a[0]]["operational_up"] is True
        assert c.get("/api/v1/switches/sw-b").json()["ports"][ports_b[0]]["operational_up"] is True
        assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"][0]["sys_name"] == "SW-B"
        assert c.get("/api/v1/switches/sw-b/lldp").json()["neighbors"][0]["sys_name"] == "SW-A"

        # Disabling TX on SW-B (rxOnly) removes SW-B from SW-A's lldpRemTable while SW-B keeps SW-A.
        assert switch_change(c, f"/ports/{ports_b[0]}", {"lldp_mode": "rxOnly"}, "PATCH", switch_id="sw-b").status_code == 200
        lldp_a = c.get("/api/v1/switches/sw-1/lldp").json()
        lldp_b = c.get("/api/v1/switches/sw-b/lldp").json()
        assert lldp_a["neighbors"] == [] and lldp_a["stats"]["deletes"] == 1
        assert len(lldp_b["neighbors"]) == 1 and lldp_b["neighbors"][0]["sys_name"] == "SW-A"

        # Restore txAndRx -> SW-A rediscovers SW-B.
        assert switch_change(c, f"/ports/{ports_b[0]}", {"lldp_mode": "txAndRx"}, "PATCH", switch_id="sw-b").status_code == 200
        lldp_a = c.get("/api/v1/switches/sw-1/lldp").json()
        assert len(lldp_a["neighbors"]) == 1 and lldp_a["stats"]["inserts"] == 2

        # Admin-down on SW-B drops carrier on SW-A immediately and emits linkDown on SW-A.
        assert switch_change(c, f"/ports/{ports_b[0]}", {"admin_up": False}, "PATCH", switch_id="sw-b").status_code == 200
        assert c.get("/api/v1/switches/sw-1").json()["ports"][ports_a[0]]["operational_up"] is False
        assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"] == []
        a_events = c.get("/api/v1/switches/sw-1/events").json()["events"]
        assert any(e["kind"] == "linkDown" and e.get("port_id") == ports_a[0] for e in a_events)

        # Admin-up restores both sides; link admin_up=False drops both sides.
        assert switch_change(c, f"/ports/{ports_b[0]}", {"admin_up": True}, "PATCH", switch_id="sw-b").status_code == 200
        assert c.get("/api/v1/switches/sw-1").json()["ports"][ports_a[0]]["operational_up"] is True
        assert change(c, f"/links/{lid}", {"admin_up": False}, "PATCH").status_code == 200
        assert c.get("/api/v1/switches/sw-1").json()["ports"][ports_a[0]]["operational_up"] is False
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
        for sid in ("sw-1", "sw-2", "sw-3"):
            for vid in (10, 20):
                assert switch_change(c, "/vlans", {"vid": vid, "name": f"VLAN{vid}"}, "POST", switch_id=sid).status_code == 200

        p1 = list(c.get("/api/v1/switches/sw-1").json()["ports"])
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

        assert change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[3], "b_switch_id": "sw-2", "b_port_id": p2[3]}).status_code == 200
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

        fdb1 = {(r["vid"], r["mac"]): r["port_id"] for r in c.get("/api/v1/switches/sw-1").json()["fdb"]}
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
        assert c.get("/api/v1/switches/sw-1").json()["fdb"] == []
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
        p1 = list(c.get("/api/v1/switches/sw-1").json()["ports"])
        p2 = list(c.get("/api/v1/switches/sw-2").json()["ports"])
        p3 = list(c.get("/api/v1/switches/sw-3").json()["ports"])

        # Triangle ring: SW1-SW2, SW1-SW3, SW2-SW3.
        l12 = change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[0], "b_switch_id": "sw-2", "b_port_id": p2[0]}).json()["id"]
        l13 = change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[1], "b_switch_id": "sw-3", "b_port_id": p3[0]}).json()["id"]
        l23 = change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3[1]}).json()["id"]

        links = {l["id"]: l for l in c.get("/api/v1/links").json()["links"]}
        assert links[l12]["stp_state"] == "forwarding"
        assert links[l13]["stp_state"] == "forwarding"
        assert links[l23]["stp_state"] == "blocking" and links[l23]["auto_stp_blocked"] is True

        # LLDP still discovers BOTH neighbors on every switch in the ring!
        for sid in ("sw-1", "sw-2", "sw-3"):
            assert len(c.get(f"/api/v1/switches/{sid}/lldp").json()["neighbors"]) == 2

        # Endpoint on SW2 propagates cleanly without loops or flapping: SW3 learns via SW1 (p3[0]), NOT blocked p3[1].
        ep2 = switch_change(c, "/endpoints", {"name": "RingHost", "sources": [{"mac": "02:bb:00:00:00:02"}]}, "POST", switch_id="sw-2").json()["id"]
        assert switch_change(c, f"/endpoints/{ep2}/attachment", {"port_id": p2[2]}, "PUT", switch_id="sw-2").status_code == 200
        for _ in range(3):
            assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert c.get("/api/v1/switches/sw-1").json()["fdb"][0]["port_id"] == p1[0]
        assert c.get("/api/v1/switches/sw-3").json()["fdb"][0]["port_id"] == p3[0]
        assert not any(e["kind"] == "mac-move" for e in c.get("/api/v1/switches/sw-3/events").json()["events"])

        # Fail link SW1-SW2 -> SW2-SW3 unblocks automatically and traffic reconverges via SW3!
        assert change(c, f"/links/{l12}", {"admin_up": False}, "PATCH").status_code == 200
        links = {l["id"]: l for l in c.get("/api/v1/links").json()["links"]}
        assert links[l12]["stp_state"] == "down"
        assert links[l23]["stp_state"] == "forwarding"
        assert c.get("/api/v1/switches/sw-1").json()["fdb"] == []

        assert change(c, "/clock/advance", {"duration_ms": 30000}).status_code == 200
        assert c.get("/api/v1/switches/sw-3").json()["fdb"][0]["port_id"] == p3[1]
        assert c.get("/api/v1/switches/sw-1").json()["fdb"][0]["port_id"] == p1[1]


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
        p1 = list(c.get("/api/v1/switches/sw-1").json()["ports"])
        p2 = list(c.get("/api/v1/switches/sw-2").json()["ports"])
        link_id = change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[0], "b_switch_id": "sw-2", "b_port_id": p2[0]}).json()["id"]

        ep1 = change(c, "/endpoints", {"name": "CoreHost", "sources": [{"mac": "02:cc:00:00:00:01"}]}).json()["id"]
        assert change(c, f"/endpoints/{ep1}/attachment", {"port_id": p1[1]}, "PUT").status_code == 200
        ep2 = switch_change(c, "/endpoints", {"name": "EdgeHost", "sources": [{"mac": "02:cc:00:00:00:02"}]}, "POST", switch_id="sw-2").json()["id"]
        assert switch_change(c, f"/endpoints/{ep2}/attachment", {"port_id": p2[1]}, "PUT", switch_id="sw-2").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200

        # Unsaved rename on sw-2, then reboot ONLY sw-2.
        assert switch_change(c, "/switch", {"name": "Edge-2-Unsaved"}, "PATCH", switch_id="sw-2").status_code == 200
        assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"][0]["sys_name"] == "Edge-2-Unsaved"

        sw1_epoch_before = c.get("/api/v1/switches/sw-1").json()["epoch"]
        sw2_rev = c.get("/api/v1/switches/sw-2").json()["configuration_revision"]
        rb = c.post("/api/v1/switches/sw-2/reboot", json={"expected_configuration_revision": sw2_rev})
        assert rb.status_code == 200, rb.text

        # SW1 kept its own epoch and local host FDB, flushed SW2's MAC on uplink, and refreshed LLDP!
        s1 = c.get("/api/v1/switches/sw-1").json()
        s2 = c.get("/api/v1/switches/sw-2").json()
        assert s1["epoch"] == sw1_epoch_before
        assert [r["mac"] for r in s1["fdb"]] == ["02:cc:00:00:00:01"]
        assert s2["fdb"] == [] and s2["switch"]["name"] == "Edge-2"
        assert s1["lldp_neighbors"][0]["sys_name"] == "Edge-2"
        assert s1["lldp_stats"]["deletes"] >= 1 and s1["lldp_stats"]["inserts"] >= 2

        # Advancing after SW2's independent reboot still propagates SW2's host to SW1 cleanly.
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert {r["mac"] for r in c.get("/api/v1/switches/sw-1").json()["fdb"]} == {"02:cc:00:00:00:01", "02:cc:00:00:00:02"}

        # Export v2 scenario: no secrets/identity, contains both switches and link.
        v2 = c.get("/api/v1/scenarios/export").json()
        assert v2["schema_version"] == 2
        assert set(v2["switches"]) == {"sw-1", "sw-2"}
        assert link_id in v2["links"]
        assert "credentials" not in json.dumps(v2) and "sys_object_id" not in json.dumps(v2)

        # Delete link and sw-2, then re-import v2 -> restores full topology while keeping default's sys_object_id!
        assert change(c, "/switches/sw-2", method="DELETE").status_code == 200
        assert len(c.get("/api/v1/topology").json()["switches"]) == 1
        assert change(c, "/scenarios/import", {"scenario": v2}).status_code == 200
        restored = c.get("/api/v1/topology").json()
        assert [s["id"] for s in restored["switches"]] == ["sw-1", "sw-2"]
        assert len(restored["links"]) == 1 and restored["links"][0]["operational_up"] is True
        assert c.get("/api/v1/switches/sw-1").json()["switch"]["identity"]["sys_object_id"] == "2.999.10"


async def test_multi_switch_idle_automatic_advance_has_zero_sqlite_writes(monkeypatch):
    store = Store(":memory:", Fernet.generate_key())
    try:
        cfg = initial_configuration(4)
        cfg.paused = False
        topo = Topology(store, initial_config=cfg)
        await topo.create_switch({"id": "sw-2", "name": "SW2", "port_count": 4})
        await topo.create_switch({"id": "sw-3", "name": "SW3", "port_count": 4})
        p1 = next(iter(topo.engines["sw-1"].state.cfg.ports))
        p2 = list(topo.engines["sw-2"].state.cfg.ports)
        p3 = next(iter(topo.engines["sw-3"].state.cfg.ports))
        await topo.create_link({"a_switch_id": "sw-1", "a_port_id": p1, "b_switch_id": "sw-2", "b_port_id": p2[0]})
        await topo.create_link({"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3})

        commits = []
        for sid, eng in topo.engines.items():
            orig = eng.store.commit
            def counted(*args, _sid=sid, _orig=orig, **kwargs):
                commits.append(_sid)
                return _orig(*args, **kwargs)
            monkeypatch.setattr(eng.store, "commit", counted)

        for _ in range(10):
            await topo.execute_clock("advance", {"duration_ms": 100, "automatic": True})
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
    topo = Topology(store, initial_config=cfg1)
    eng1 = topo.get_engine("sw-1")
    ad1 = topo.get_adapter("sw-1")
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
            "copy_snmp_access_from": "sw-1",
        })
        await topo.create_switch({
            "id": "sw-3", "name": "Access-SW3", "port_count": 4,
            "base_mac": "02:00:00:00:00:03", "management_ip": ips[2],
            "sys_object_id": "1.3.999.103", "snmp_host": ips[2], "snmp_port": port, "snmp_enabled": True,
            "copy_snmp_access_from": "sw-1",
        })
        assert all(topo.adapters[sid].listening for sid in ("sw-1", "sw-2", "sw-3"))
        assert len({topo.adapters[sid].engine_id for sid in ("sw-1", "sw-2", "sw-3")}) == 3

        # Wire SW1:Eth1 <-> SW2:Eth1 and SW2:Eth2 <-> SW3:Eth1
        p1 = list(topo.engines["sw-1"].state.cfg.ports)
        p2 = list(topo.engines["sw-2"].state.cfg.ports)
        p3 = list(topo.engines["sw-3"].state.cfg.ports)
        await topo.create_link({"a_switch_id": "sw-1", "a_port_id": p1[0], "b_switch_id": "sw-2", "b_port_id": p2[0]})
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
        sw1_boots = topo.adapters["sw-1"].boots
        sw2_boots = topo.adapters["sw-2"].boots
        await topo.reboot_switch("sw-2")
        assert topo.adapters["sw-1"].boots == sw1_boots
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


def _make_test_ca_and_sign_csr(csr_pem: str | None = None):
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    ca_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lab Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode()
    if csr_pem is None:
        return ca_pem, ca_cert, ca_key
    csr = x509.load_pem_x509_csr(csr_pem.encode())
    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    return ca_pem, cert.public_bytes(serialization.Encoding.PEM).decode()


def test_shared_lab_library_cross_switch_sync_move_delete_and_legacy_migration(tmp_path):
    db_path = str(tmp_path / "shared.db")
    key = Fernet.generate_key()
    store = Store(db_path, key)
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4}).status_code == 200
        p1 = list(c.get("/api/v1/switches/sw-1").json()["ports"])
        p2 = list(c.get("/api/v1/switches/sw-2").json()["ports"])

        # Create endpoint on SW1 -> visible on SW2 immediately.
        ep1 = change(c, "/endpoints", {"name": "Workstation-A", "sources": [{"mac": "02:aa:00:00:00:01"}]}).json()["id"]
        assert ep1 in c.get("/api/v1/switches/sw-2").json()["endpoints"]

        # Create CA cert & supplicant template on SW2 -> visible on SW1 immediately.
        ca_pem, _, _ = _make_test_ca_and_sign_csr()
        ca_id = switch_change(c, "/radius/materials", {"kind": "ca", "label": "Shared CA", "certificate": ca_pem}, switch_id="sw-2").json()["id"]
        assert ca_id in c.get("/api/v1/switches/sw-1").json()["radius"]["materials"]
        tpl_id = switch_change(c, "/radius/templates", {
            "label": "Shared TLS Template",
            "profile": {"method": "tls", "identity": "host/ws.corp.example", "trust_id": ca_id},
        }, switch_id="sw-2").json()["id"]
        assert tpl_id in c.get("/api/v1/switches/sw-1").json()["radius"]["templates"]

        # Generate CSR on SW1 -> visible pending on SW2; import signed cert on SW2 -> promoted to ready on SW1!
        csr_res = change(c, "/radius/materials/csr", {
            "label": "ws-a-cert", "common_name": "ws-a.corp.example", "key_type": "ec256", "endpoint_id": ep1,
        }).json()
        csr_id = csr_res["id"]
        assert c.get("/api/v1/switches/sw-2").json()["radius"]["materials"][csr_id]["status"] == "pending_csr"
        _, signed_pem = _make_test_ca_and_sign_csr(csr_res["csr"])
        imp = switch_change(c, f"/radius/materials/{csr_id}/certificate", {"certificate": signed_pem}, switch_id="sw-2")
        assert imp.status_code == 200, imp.text
        assert c.get("/api/v1/switches/sw-1").json()["radius"]["materials"][csr_id]["status"] == "ready"

        # Assign supplicant on SW2 -> visible on SW1; delete protection for cert works from SW1!
        src_id = c.get("/api/v1/switches/sw-1").json()["endpoints"][ep1]["sources"][0]["id"]
        sup = switch_change(c, f"/endpoints/{ep1}/supplicant", {
            "source_id": src_id,
            "profile": {"method": "tls", "identity": "ws-a.corp.example", "trust_id": ca_id, "client_identity_id": csr_id},
        }, switch_id="sw-2")
        assert sup.status_code == 200, sup.text
        assert c.get("/api/v1/switches/sw-1").json()["endpoints"][ep1]["sources"][0]["supplicant"]["client_identity_id"] == csr_id
        assert change(c, f"/radius/materials/{csr_id}", method="DELETE").status_code == 422

        # Attach ep1 on SW1 -> topology.endpoint_attachments shows SW1; move to SW2 -> detaches SW1 cleanly!
        assert change(c, f"/endpoints/{ep1}/attachment", {"port_id": p1[1]}, "PUT").status_code == 200
        assert c.get("/api/v1/topology").json()["endpoint_attachments"][ep1]["switch_id"] == "sw-1"
        assert switch_change(c, f"/endpoints/{ep1}/attachment", {"port_id": p2[1]}, "PUT", switch_id="sw-2").status_code == 200
        assert ep1 not in c.get("/api/v1/switches/sw-1").json()["attachments"]
        assert c.get("/api/v1/switches/sw-2").json()["attachments"][ep1] == p2[1]
        assert c.get("/api/v1/topology").json()["endpoint_attachments"][ep1]["switch_id"] == "sw-2"

        # Deleting ep1 from SW1 is rejected while attached on SW2!
        del_blocked = change(c, f"/endpoints/{ep1}", method="DELETE")
        assert del_blocked.status_code == 409 and "SW2" in del_blocked.text

        # v2 scenario import rejects duplicate attachment of the same endpoint across two switches.
        exported = c.get("/api/v1/topology/export").json()
        dup = copy.deepcopy(exported)
        dup["switches"]["sw-1"]["attachments"][ep1] = p1[1]
        assert change(c, "/scenarios/import", {"scenario": dup}).status_code == 422

        # Deleting SW2 preserves ep1 in the shared library (now detached).
        assert change(c, "/switches/sw-2", method="DELETE").status_code == 200
        s1 = c.get("/api/v1/switches/sw-1").json()
        assert ep1 in s1["endpoints"]
        assert ep1 not in s1["attachments"]
        assert ca_id in s1["radius"]["materials"]
        assert tpl_id in s1["radius"]["templates"]

        # Re-create SW2, attach ep1 on SW2, and test cross-switch detach from SW1 + legacy DB merge on restart.
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4}).status_code == 200
        p2_new = list(c.get("/api/v1/switches/sw-2").json()["ports"])
        assert switch_change(c, f"/endpoints/{ep1}/attachment", {"port_id": p2_new[1]}, "PUT", switch_id="sw-2").status_code == 200
        # Detach from SW1 API detaches from SW2 cleanly!
        assert change(c, f"/endpoints/{ep1}/attachment", method="DELETE").status_code == 200
        assert ep1 not in c.get("/api/v1/switches/sw-2").json()["attachments"]
        # Reboot SW2 preserves shared library.
        rb = c.post("/api/v1/switches/sw-2/reboot", json={"expected_configuration_revision": c.get("/api/v1/switches/sw-2").json()["configuration_revision"]})
        assert rb.status_code == 200
        assert ep1 in c.get("/api/v1/switches/sw-2").json()["endpoints"]
    store.close()

    # Restart from disk and confirm shared lab_catalog persists and syncs to all switches.
    store3 = Store(db_path, key)
    try:
        with TestClient(create_app(store3)) as c2:
            login = c2.post("/api/v1/auth/login", json={"password": "fixture-password-123"})
            assert login.status_code == 200, login.text
            c2.headers["x-csrf-token"] = login.json()["csrf_token"]
            for sid in ("sw-1", "sw-2"):
                st = c2.get(f"/api/v1/switches/{sid}").json()
                assert ep1 in st["endpoints"]
                assert ca_id in st["radius"]["materials"]
                assert csr_id in st["radius"]["materials"]
                assert tpl_id in st["radius"]["templates"]
    finally:
        store3.close()


def test_copy_radius_and_snmp_settings_on_create_and_existing_switches(store, monkeypatch):
    # Test native/host-mode default IP inheritance explicitly (Docker test stage sets 0.0.0.0).
    monkeypatch.delenv("SWITCHLAB_SNMP_DEFAULT_HOST", raising=False)
    monkeypatch.delenv("SWITCHLAB_COA_DEFAULT_HOST", raising=False)
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "Core-1"
    cfg.switch.management_ip = "192.0.2.10"
    cfg.switch.identity.sys_object_id = "2.999.1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        # Configure SNMPv2c + RADIUS auth/accounting/dynamic CoA on SW1.
        assert change(c, "/snmp/credentials", {
            "label": "LabRO", "version": "2c", "community": "lab-secret", "enabled": True,
            "polling": {"enabled": True, "view_id": "all", "networks": []},
            "writing": {"enabled": False, "view_id": None, "networks": []},
        }).status_code == 200
        assert change(c, "/radius/settings", {
            "nas_identifier": "core-nas-1", "nas_ip_address": "192.0.2.10", "attempts": 4,
        }, "PATCH").status_code == 200
        assert change(c, "/radius/servers", {
            "label": "NPS-1", "address": "198.51.100.10", "port": 1812,
            "source_address": "192.0.2.10", "secret": "rad-auth-secret", "enabled": True,
        }).status_code == 200
        assert change(c, "/radius/accounting", {"enabled": True, "attempts": 5}, "PATCH").status_code == 200
        assert change(c, "/radius/accounting/targets", {
            "label": "Acct-1", "address": "198.51.100.11", "port": 1813,
            "source_address": "192.0.2.10", "secret": "rad-acct-secret", "enabled": True,
        }).status_code == 200
        assert change(c, "/radius/dynamic", {"enabled": True, "host": "127.0.0.1", "port": 3799}, "PATCH").status_code == 200
        assert change(c, "/radius/dynamic/senders", {
            "label": "CoA-1", "address": "198.51.100.10", "secret": "coa-secret", "enabled": True,
        }).status_code == 200
        assert change(c, "/switch/save").status_code == 200

        # 1. Create SW2 copying BOTH SNMP access and RADIUS settings.
        r2 = change(c, "/switches", {
            "id": "sw-2", "name": "Edge-2", "port_count": 4,
            "management_ip": "192.0.2.20", "snmp_port": 1162,
            "copy_snmp_access_from": "sw-1", "copy_radius_settings_from": "sw-1",
        })
        assert r2.status_code == 200, r2.text
        s2 = c.get("/api/v1/switches/sw-2").json()
        assert len(s2["credentials"]) == 1
        assert s2["switch"]["identity"]["sys_object_id"] == "2.999.1"
        assert s2["radius"]["attempts"] == 4
        assert s2["radius"]["nas_identifier"] is None  # uses SW2's own name
        assert s2["radius"]["nas_ip_address"] is None  # does not copy SW1's specific NAS-IP
        assert len(s2["radius"]["servers"]) == 1 and s2["radius"]["servers"][0]["label"] == "NPS-1"
        assert s2["radius"]["servers"][0]["source_address"] is None  # cleared SW1's specific source IP
        assert s2["radius"]["accounting"]["enabled"] is True and len(s2["radius"]["accounting"]["targets"]) == 1
        assert s2["radius"]["dynamic_authorization"]["enabled"] is True
        assert s2["radius"]["dynamic_authorization"]["host"] == "192.0.2.20"  # preserved SW2's own CoA host!
        assert len(s2["radius"]["dynamic_authorization"]["senders"]) == 1

        # 2. Create blank SW3, then copy settings onto existing SW3 via /switches/sw-3/copy-settings.
        r3 = change(c, "/switches", {
            "id": "sw-3", "name": "Edge-3", "port_count": 4,
            "management_ip": "192.0.2.30", "snmp_port": 1163,
        })
        assert r3.status_code == 200
        assert switch_change(c, "/radius/dynamic", {"host": "127.0.0.1", "port": 13799}, "PATCH", switch_id="sw-3").status_code == 200
        assert switch_change(c, "/switch/save", {}, "POST", switch_id="sw-3").status_code == 200
        s3_before = c.get("/api/v1/switches/sw-3").json()
        assert s3_before["configuration_status"]["unsaved"] is False
        assert s3_before["radius"]["servers"] == [] and s3_before["credentials"] == {}

        # Invalid requests: neither snmp nor radius, or copying onto self.
        rev3 = s3_before["configuration_revision"]
        assert c.post("/api/v1/switches/sw-3/copy-settings", json={
            "source_switch_id": "sw-1", "snmp": False, "radius": False, "expected_configuration_revision": rev3,
        }).status_code == 422
        assert c.post("/api/v1/switches/sw-3/copy-settings", json={
            "source_switch_id": "sw-3", "snmp": True, "radius": False, "expected_configuration_revision": rev3,
        }).status_code == 422

        cp = c.post("/api/v1/switches/sw-3/copy-settings", json={
            "source_switch_id": "sw-1", "snmp": True, "radius": True, "expected_configuration_revision": rev3,
        })
        assert cp.status_code == 200, cp.text
        s3 = c.get("/api/v1/switches/sw-3").json()
        assert s3["configuration_status"]["unsaved"] is True
        assert len(s3["credentials"]) == 1
        assert s3["switch"]["identity"]["sys_object_id"] == "2.999.1"
        assert len(s3["radius"]["servers"]) == 1 and s3["radius"]["servers"][0]["label"] == "NPS-1"
        assert s3["radius"]["dynamic_authorization"]["port"] == 13799  # preserved SW3's own CoA port!
        assert s3["radius"]["dynamic_authorization"]["enabled"] is True

        # 3. Docker bridge env (0.0.0.0 defaults) must preserve 0.0.0.0 on copied CoA settings.
        monkeypatch.setenv("SWITCHLAB_SNMP_DEFAULT_HOST", "0.0.0.0")
        monkeypatch.setenv("SWITCHLAB_COA_DEFAULT_HOST", "0.0.0.0")
        r4 = change(c, "/switches", {
            "id": "sw-4", "name": "Edge-4", "port_count": 4,
            "management_ip": "192.0.2.40", "snmp_port": 1164,
            "copy_snmp_access_from": "sw-1", "copy_radius_settings_from": "sw-1",
        })
        assert r4.status_code == 200, r4.text
        s4 = c.get("/api/v1/switches/sw-4").json()
        assert s4["snmp"]["host"] == "0.0.0.0"
        assert s4["radius"]["dynamic_authorization"]["host"] == "0.0.0.0"
        assert s4["radius"]["dynamic_authorization"]["enabled"] is True


def test_randomized_non_overlapping_switch_macs_and_port_macs(store):
    from switchlab.models import port_mac

    with TestClient(create_app(store)) as c:
        sign_in(c, store)
        for i in range(2, 7):
            assert change(c, "/switches", {"id": f"sw-{i}", "name": f"SW{i}", "port_count": 24}).status_code == 200
        topo = c.get("/api/v1/topology").json()
        seen = set()
        for sw in topo["switches"]:
            base = sw["base_mac"]
            # Locally administered unicast, aligned to a 65,536-MAC block.
            first_octet = int(base.split(":")[0], 16)
            assert (first_octet & 0x03) == 0x02
            assert base.endswith(":00:00")
            assert base not in seen
            seen.add(base)
            st = c.get(f"/api/v1/switches/{sw['id']}").json()
            for p in st["ports"].values():
                pm = port_mac(base, p["bridge_port"])
                assert pm not in seen, f"MAC collision {pm} on {sw['id']}"
                seen.add(pm)


def test_dot1d_stp_mib_link_speed_and_outbound_counters_across_switches(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "Root-SW1"
    cfg.switch.base_mac = "02:10:00:00:00:00"
    app = create_app(store, cfg)
    with TestClient(app) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "Mid-SW2", "port_count": 4, "base_mac": "02:20:00:00:00:00"}).status_code == 200
        assert change(c, "/switches", {"id": "sw-3", "name": "Leaf-SW3", "port_count": 4, "base_mac": "02:30:00:00:00:00"}).status_code == 200
        p1 = list(c.get("/api/v1/switches/sw-1").json()["ports"])
        p2 = list(c.get("/api/v1/switches/sw-2").json()["ports"])
        p3 = list(c.get("/api/v1/switches/sw-3").json()["ports"])

        # Build 3-switch ring: SW1-SW2 is 10 Gbps (cost 2000), others 1 Gbps (cost 20000).
        l12 = change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[0], "b_switch_id": "sw-2", "b_port_id": p2[0], "speed_mbps": 10000}).json()["id"]
        change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[1], "b_switch_id": "sw-3", "b_port_id": p3[0], "speed_mbps": 1000})
        change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3[1], "speed_mbps": 1000})

        topo = app.state.topology
        m1 = Projection(topo.engines["sw-1"].state, ["1.3.6.1.2.1"])
        m2 = Projection(topo.engines["sw-2"].state, ["1.3.6.1.2.1"])
        root_bridge_id = (32768).to_bytes(2, "big") + bytes.fromhex("021000000000")

        # SW1 is STP root; SW2 has root cost 2000 via bridge port 1, and port 2 is STP blocking(2)!
        assert m1.get("1.3.6.1.2.1.17.2.5.0")[1].asOctets() == root_bridge_id
        assert int(m1.get("1.3.6.1.2.1.17.2.6.0")[1]) == 0
        assert int(m1.get("1.3.6.1.2.1.17.2.7.0")[1]) == 0
        assert m2.get("1.3.6.1.2.1.17.2.5.0")[1].asOctets() == root_bridge_id
        assert int(m2.get("1.3.6.1.2.1.17.2.6.0")[1]) == 2000
        assert int(m2.get("1.3.6.1.2.1.17.2.7.0")[1]) == 1
        assert int(m2.get("1.3.6.1.2.1.17.2.15.1.3.1")[1]) == 5  # forwarding
        assert int(m2.get("1.3.6.1.2.1.17.2.15.1.3.2")[1]) == 2  # blocking
        # 10 Gbps link reflects in ifSpeed (RFC 2863 max 2**32 - 1) and ifHighSpeed (10000 Mbps).
        assert int(m1.get("1.3.6.1.2.1.2.2.1.5.101")[1]) == 2**32 - 1
        assert int(m1.get("1.3.6.1.2.1.31.1.1.1.15.101")[1]) == 10000

        # Attach endpoint on SW1 -> advance -> egress link port on SW1 increments out counters and SW2 learns endpoint MAC (and NOT peer port MACs!).
        ep = change(c, "/endpoints", {"name": "Host1", "sources": [{"mac": "02:cc:00:00:00:99", "octets": 128}]}).json()["id"]
        assert change(c, f"/endpoints/{ep}/attachment", {"port_id": p1[2]}, "PUT").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200

        m1_after = Projection(topo.engines["sw-1"].state, ["1.3.6.1.2.1"])
        assert int(m1_after.get("1.3.6.1.2.1.2.2.1.16.101")[1]) == 128  # ifOutOctets
        assert int(m1_after.get("1.3.6.1.2.1.2.2.1.17.101")[1]) == 1    # ifOutUcastPkts
        assert int(m1_after.get("1.3.6.1.2.1.31.1.1.1.10.101")[1]) == 128
        assert int(m1_after.get("1.3.6.1.2.1.31.1.1.1.11.101")[1]) == 1
        sw2_fdb = [r["mac"] for r in c.get("/api/v1/switches/sw-2").json()["fdb"]]
        assert sw2_fdb == ["02:cc:00:00:00:99"]

        # Fail SW1-SW2 link -> SW2's port 2 unblocks to forwarding(5) and dot1dStpTopChanges increments.
        top_before = int(m2.get("1.3.6.1.2.1.17.2.4.0")[1])
        assert change(c, f"/links/{l12}", {"admin_up": False}, "PATCH").status_code == 200
        m2_fail = Projection(topo.engines["sw-2"].state, ["1.3.6.1.2.1"])
        assert int(m2_fail.get("1.3.6.1.2.1.17.2.15.1.3.2")[1]) == 5  # forwarding
        assert int(m2_fail.get("1.3.6.1.2.1.17.2.4.0")[1]) > top_before


async def test_fdb_propagation_bugs_a_b_c_d():
    store = Store(":memory:", Fernet.generate_key())
    cfg1 = initial_configuration(4)
    cfg1.paused = True
    cfg1.switch.name = "SW1"
    cfg1.switch.base_mac = "02:41:00:00:00:00"
    topo = Topology(store, initial_config=cfg1)
    eng1 = topo.get_engine("sw-1")
    ad1 = topo.get_adapter("sw-1")
    try:
        await topo.create_switch({"id": "sw-2", "name": "SW2", "port_count": 4, "base_mac": "02:42:00:00:00:00"})
        eng2 = topo.engines["sw-2"]
        p1 = list(eng1.state.cfg.ports)
        p2 = list(eng2.state.cfg.ports)

        # Bug C + D: Create VLAN 20 on both switches, learn tagged & untagged MACs on SW1 BEFORE linking,
        # then link with admit_common_vlans=True while PAUSED -> SW2 learns BOTH MACs immediately without advancing clock!
        await eng1.execute("vlan-create", {"vid": 20, "name": "Voice"})
        await eng2.execute("vlan-create", {"vid": 20, "name": "Voice"})
        await eng1.execute("port-edit", {"id": p1[1], "patch": {"admitted": [1, 20], "untagged": [1]}})
        ep_id = (await topo.execute_mutation("sw-1", "endpoint-create", {
            "name": "DualHost",
            "sources": [
                {"mac": "02:dd:00:00:00:01", "tag": "untagged"},
                {"mac": "02:dd:00:00:00:02", "tag": 20},
            ],
        }))["id"]
        await topo.execute_mutation("sw-1", "attach", {"id": ep_id, "port_id": p1[1]})
        await topo.execute_clock("advance", {"duration_ms": 1000})
        assert {(r["vid"], r["mac"]) for r in eng1.state.fdb.values()} == {
            (1, "02:dd:00:00:00:01"), (20, "02:dd:00:00:00:02"),
        }
        assert eng2.state.fdb == {}

        await topo.create_link({
            "a_switch_id": "sw-1", "a_port_id": p1[0],
            "b_switch_id": "sw-2", "b_port_id": p2[0],
            "admit_common_vlans": True,
        })
        assert 20 in eng1.state.cfg.ports[p1[0]].admitted
        assert 20 in eng2.state.cfg.ports[p2[0]].admitted
        assert {(r["vid"], r["mac"]) for r in eng2.state.fdb.values()} == {
            (1, "02:dd:00:00:00:01"), (20, "02:dd:00:00:00:02"),
        }
        # Bug C immediate propagation must not double-count link traffic counters.
        assert eng1.state.counters[p1[0]]["out_ucast"] == 0
        assert eng2.state.counters[p2[0]]["in_ucast"] == 0

        # Bug B: If SW2 has a waiting advance operation, automatic advance (when running) must NOT raise 409
        # and must still propagate emitted frames from SW1 to SW2!
        await topo.execute_clock("resume")
        await eng2.execute("clear", {})
        eng2.state.advance_operation = {
            "id": "adv-wait", "epoch": eng2.state.epoch, "status": "waiting",
            "start_ms": eng2.state.sim_ms, "target_ms": eng2.state.sim_ms + 5000,
            "reached_ms": eng2.state.sim_ms, "waiting_reason": "authentication",
        }
        res_auto = await topo.execute_clock("advance", {"duration_ms": 30000, "automatic": True})
        assert res_auto is not None
        assert res_auto["advance"]["status"] == "waiting"
        assert {(r["vid"], r["mac"]) for r in eng2.state.fdb.values()} == {
            (1, "02:dd:00:00:00:01"), (20, "02:dd:00:00:00:02"),
        }
        eng2.state.advance_operation = None
        await topo.execute_clock("pause")

        # Bug A: Frames emitted during Engine.continue_advance() (advance-continue) must propagate to peer switches!
        await eng2.execute("clear", {})
        eng1.state.advance_operation = {
            "id": "adv-cont", "epoch": eng1.state.epoch, "status": "waiting",
            "start_ms": eng1.state.sim_ms, "target_ms": eng1.state.sim_ms + 30000,
            "reached_ms": eng1.state.sim_ms, "waiting_reason": "authentication",
        }
        await topo.background_tick(100, 10.0, 10.0)
        assert eng1.state.advance_operation["status"] == "completed"
        assert {(r["vid"], r["mac"]) for r in eng2.state.fdb.values()} == {
            (1, "02:dd:00:00:00:01"), (20, "02:dd:00:00:00:02"),
        }
    finally:
        for ad in topo.adapters.values():
            ad.close()
        store.close()


def test_fresh_db_seeds_equal_peer_sw1_with_no_primary_field(store):
    with TestClient(create_app(store)) as c:
        sign_in(c, store)

        topo = c.get("/api/v1/topology").json()
        assert [s["id"] for s in topo["switches"]] == ["sw-1"]
        assert topo["switches"][0]["name"] == "Switch 1"
        assert "primary" not in topo["switches"][0]
        assert "primary" not in topo
        for key in (
            "revision", "configuration_revision", "paused", "simulation_ms", "advance",
            "fixed_ports", "endpoints", "radius", "switches", "links",
            "endpoint_attachments", "endpoint_communications",
        ):
            assert key in topo
        assert "materials" in topo["radius"] and "templates" in topo["radius"]

        sw_list = c.get("/api/v1/switches").json()["switches"]
        assert len(sw_list) == 1
        assert sw_list[0]["id"] == "sw-1"
        assert sw_list[0]["name"] == "Switch 1"
        assert "primary" not in sw_list[0]

        saved_meta = store.get("topology")
        assert saved_meta["schema_version"] == 2
        assert saved_meta["initialized"] is True
        assert saved_meta["switches"] == ["sw-1"]


async def test_delete_first_seeded_switch_sw1_keeps_sw2_serving_and_persists(tmp_path):
    from puresnmp import Client as SnmpClient, V2C
    from x690.types import ObjectIdentifier as OID

    db_path = str(tmp_path / "delete_sw1.db")
    key = Fernet.generate_key()
    port1 = free_udp_port_on(["127.0.0.1"])
    port2 = free_udp_port_on(["127.0.0.1"])
    while port2 == port1:
        port2 = free_udp_port_on(["127.0.0.1"])
    coa_port1 = free_udp_port_on(["127.0.0.1"])
    while coa_port1 in (port1, port2):
        coa_port1 = free_udp_port_on(["127.0.0.1"])

    store = Store(db_path, key)
    try:
        cfg = initial_configuration(4)
        cfg.paused = True
        cfg.switch.name = "First-SW1"
        cfg.switch.base_mac = "02:71:00:00:00:00"
        cfg.switch.management_ip = "192.0.2.1"
        cfg.switch.identity.sys_object_id = "1.3.6.1.4.1.99999.1"
        app = create_app(store, cfg)
        with TestClient(app) as c:
            sign_in(c, store)
            # Enable SNMP & CoA on sw-1.
            assert switch_change(c, "/snmp/credentials", {
                "label": "sw1-ro", "community": "comm-1", "polling": {"enabled": True},
            }, switch_id="sw-1").status_code == 200
            assert switch_change(c, "/snmp/settings", {
                "enabled": True, "host": "127.0.0.1", "port": port1,
            }, "PATCH", switch_id="sw-1").status_code == 200
            assert switch_change(c, "/radius/dynamic", {
                "enabled": True, "host": "127.0.0.1", "port": coa_port1,
            }, "PATCH", switch_id="sw-1").status_code == 200

            # Create sw-2 with SNMP enabled and polling credential.
            r2 = lab_change(c, "/switches", {
                "id": "sw-2", "name": "Peer-SW2", "port_count": 4,
                "base_mac": "02:72:00:00:00:00", "management_ip": "192.0.2.2",
                "sys_object_id": "1.3.6.1.4.1.99999.2",
                "snmp_host": "127.0.0.1", "snmp_port": port2, "snmp_enabled": True,
            })
            assert r2.status_code == 200, r2.text
            assert switch_change(c, "/snmp/credentials", {
                "label": "sw2-ro", "community": "comm-2", "polling": {"enabled": True},
            }, switch_id="sw-2").status_code == 200

            topo_obj = app.state.topology
            ad1 = topo_obj.adapters["sw-1"]
            eng1 = topo_obj.engines["sw-1"]
            ad2 = topo_obj.adapters["sw-2"]
            assert ad1.listening is True
            assert eng1.dynamic.status()["ready"] is True
            assert ad2.listening is True

            # Link sw-1 <-> sw-2 and attach endpoint on sw-1 targeting sw-2 management IP.
            p1 = list(c.get("/api/v1/switches/sw-1").json()["ports"])
            p2 = list(c.get("/api/v1/switches/sw-2").json()["ports"])
            link_id = lab_change(c, "/links", {
                "a_switch_id": "sw-1", "a_port_id": p1[0],
                "b_switch_id": "sw-2", "b_port_id": p2[0],
            }).json()["id"]

            ep1 = lab_change(c, "/endpoints", {
                "name": "SW1Host",
                "sources": [{
                    "mac": "02:71:00:00:00:11", "ip_address": "10.10.1.11",
                    "target_ip": "192.0.2.2", "initial_delay_ms": 1000, "interval_ms": 5000,
                }],
            }).json()["id"]
            assert switch_change(c, f"/endpoints/{ep1}/attachment", {"port_id": p1[1]}, "PUT", switch_id="sw-1").status_code == 200
            assert lab_change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200

            # Confirm sw-2 learned sw-1 via LLDP, plus ep1 FDB & ARP, and sw-1 is STP root.
            assert c.get("/api/v1/switches/sw-2/lldp").json()["neighbors"][0]["sys_name"] == "First-SW1"
            sw2_before = c.get("/api/v1/switches/sw-2").json()
            assert any(r["mac"] == "02:71:00:00:00:11" for r in sw2_before["fdb"])
            assert any(r["ip_address"] == "10.10.1.11" for r in sw2_before["arp"])
            topo_before = {s["id"]: s for s in c.get("/api/v1/topology").json()["switches"]}
            assert topo_before["sw-2"]["stp_root_switch_id"] == "sw-1"

            # Delete sw-1!
            deleted = lab_change(c, "/switches/sw-1", method="DELETE")
            assert deleted.status_code == 200, deleted.text
            assert deleted.json()["removed_links"] == [link_id]

            # sw-1 SNMP and CoA stopped; sw-1 removed from topology and SQLite.
            assert ad1.listening is False
            assert eng1.dynamic.status()["ready"] is False
            assert "sw-1" not in topo_obj.engines and "sw-1" not in topo_obj.adapters
            assert c.get("/api/v1/switches/sw-1").status_code == 404
            assert store.db.execute("SELECT key FROM kv WHERE key LIKE 'sw:sw-1:%'").fetchall() == []

            # sw-2 neighbor LLDP, STP, FDB, ARP, and link carrier cleaned up.
            assert c.get("/api/v1/switches/sw-2/lldp").json()["neighbors"] == []
            sw2_after = c.get("/api/v1/switches/sw-2").json()
            assert sw2_after["ports"][p2[0]]["operational_up"] is False
            assert sw2_after["fdb"] == []
            assert sw2_after["arp"] == []
            topo_after = c.get("/api/v1/topology").json()
            assert [s["id"] for s in topo_after["switches"]] == ["sw-2"]
            assert topo_after["links"] == []
            assert topo_after["switches"][0]["stp_root_switch_id"] == "sw-2"
            assert topo_after["switches"][0]["is_stp_root"] is True

            # sw-2 continues serving live SNMP and clock advance seamlessly!
            assert ad2.listening is True
            snmp_client = SnmpClient("127.0.0.1", V2C("comm-2"), port=port2)
            snmp_client.configure(timeout=0.5, retries=1)
            assert (await snmp_client.get(OID("1.3.6.1.2.1.1.5.0"))).pythonize() == b"Peer-SW2"

            # Attach existing lab endpoint ep1 onto sw-2 and advance clock -> sw-2 learns it!
            assert switch_change(c, f"/endpoints/{ep1}/attachment", {"port_id": p2[1]}, "PUT", switch_id="sw-2").status_code == 200
            adv = lab_change(c, "/clock/advance", {"duration_ms": 5000})
            assert adv.status_code == 200, adv.text
            assert adv.json()["simulation_ms"] == 6000
            assert any(r["mac"] == "02:71:00:00:00:11" for r in c.get("/api/v1/switches/sw-2").json()["fdb"])
            assert switch_change(c, "/switch/save", {}, "POST", switch_id="sw-2").status_code == 200
    finally:
        store.close()

    # Full Store + create_app restart persists ONLY sw-2 (never recreates sw-1).
    reopened = Store(db_path, key)
    try:
        with TestClient(create_app(reopened)) as c2:
            login = c2.post("/api/v1/auth/login", json={"password": "fixture-password-123"})
            assert login.status_code == 200, login.text
            c2.headers["X-CSRF-Token"] = login.json()["csrf_token"]
            topo_reopened = c2.get("/api/v1/topology").json()
            assert [s["id"] for s in topo_reopened["switches"]] == ["sw-2"]
            assert topo_reopened["switches"][0]["name"] == "Peer-SW2"
            assert c2.get("/api/v1/switches/sw-1").status_code == 404
    finally:
        reopened.close()


def test_zero_switches_full_lifecycle_persistence_and_switch_scoped_404s(tmp_path):
    db_path = str(tmp_path / "zero_sw.db")
    key = Fernet.generate_key()
    store = Store(db_path, key)
    try:
        cfg = initial_configuration(4)
        cfg.paused = True
        with TestClient(create_app(store, cfg)) as c:
            sign_in(c, store)

            # Delete the only switch down to 0 switches.
            del_r = lab_change(c, "/switches/sw-1", method="DELETE")
            assert del_r.status_code == 200, del_r.text
            assert c.get("/api/v1/topology").json()["switches"] == []
            assert c.get("/api/v1/switches").json() == {"switches": []}
            assert c.get("/api/v1/links").json() == {"links": []}

            # All switch-scoped endpoints return clean HTTP 404 (not 500) at 0 switches.
            for get_path in (
                "/api/v1/state",
                "/api/v1/ports",
                "/api/v1/vlans",
                "/api/v1/fdb",
                "/api/v1/arp",
                "/api/v1/events",
                "/api/v1/snmp/status",
                "/api/v1/switch",
            ):
                resp = c.get(get_path)
                assert resp.status_code == 404, f"Expected 404 for GET {get_path}, got {resp.status_code}: {resp.text}"
            rad_patch = lab_change(c, "/radius/settings", {"attempts": 3}, "PATCH")
            assert rad_patch.status_code == 404, rad_patch.text

            # Lab-level read endpoints work at 0 switches.
            assert c.get("/api/v1/endpoints").status_code == 200
            assert c.get("/api/v1/radius/materials").status_code == 200
            assert c.get("/api/v1/radius/templates").status_code == 200

            # Lab clock pause/resume/advance work at 0 switches.
            assert lab_change(c, "/clock/resume").status_code == 200
            assert c.get("/api/v1/topology").json()["paused"] is False
            assert lab_change(c, "/clock/pause").status_code == 200
            assert c.get("/api/v1/topology").json()["paused"] is True
            adv = lab_change(c, "/clock/advance", {"duration_ms": 2500})
            assert adv.status_code == 200, adv.text
            assert adv.json()["simulation_ms"] == 2500
            assert c.get("/api/v1/topology").json()["simulation_ms"] == 2500

            # Endpoint CRUD (create, edit, clone, delete) at 0 switches.
            ep_create = lab_change(c, "/endpoints", {
                "name": "ZeroHost",
                "sources": [{"mac": "02:80:00:00:00:01", "ip_address": "10.10.1.50"}],
            })
            assert ep_create.status_code == 200, ep_create.text
            ep_id = ep_create.json()["id"]
            assert lab_change(c, f"/endpoints/{ep_id}", {"name": "ZeroHost-Edited"}, "PATCH").status_code == 200
            ep_clone = lab_change(c, f"/endpoints/{ep_id}/clone", {"name": "ZeroHost-Clone"})
            assert ep_clone.status_code == 200, ep_clone.text
            clone_id = ep_clone.json()["id"]
            assert lab_change(c, f"/endpoints/{clone_id}", method="DELETE").status_code == 200
            assert clone_id not in c.get("/api/v1/endpoints").json()["data"]

            # CA cert save, client CSR generate + complete CSR at 0 switches.
            ca_pem, _, _ = _make_test_ca_and_sign_csr()
            ca_res = lab_change(c, "/radius/materials", {"kind": "ca", "label": "Zero-CA", "certificate": ca_pem})
            assert ca_res.status_code == 200, ca_res.text
            ca_id = ca_res.json()["id"]

            csr_res = lab_change(c, "/radius/materials/csr", {
                "label": "zero-client-cert", "common_name": "zero.corp.example", "key_type": "ec256", "endpoint_id": ep_id,
            })
            assert csr_res.status_code == 200, csr_res.text
            csr_id = csr_res.json()["id"]
            _, signed_pem = _make_test_ca_and_sign_csr(csr_res.json()["csr"])
            comp_res = lab_change(c, f"/radius/materials/{csr_id}/certificate", {"certificate": signed_pem})
            assert comp_res.status_code == 200, comp_res.text
            assert c.get("/api/v1/radius/materials").json()["data"][csr_id]["status"] == "ready"

            # Supplicant assignment on endpoint at 0 switches.
            src_id = c.get(f"/api/v1/endpoints/{ep_id}").json()["data"]["sources"][0]["id"]
            sup_res = lab_change(c, f"/endpoints/{ep_id}/supplicant", {
                "source_id": src_id,
                "profile": {"method": "tls", "identity": "zero.corp.example", "trust_id": ca_id, "client_identity_id": csr_id},
            })
            assert sup_res.status_code == 200, sup_res.text

            # Supplicant template CRUD at 0 switches.
            tpl_keep = lab_change(c, "/radius/templates", {
                "label": "Zero-TLS-Template",
                "profile": {"method": "tls", "identity": "host/zero.corp.example", "trust_id": ca_id},
            })
            assert tpl_keep.status_code == 200, tpl_keep.text
            tpl_id = tpl_keep.json()["id"]
            assert lab_change(c, "/radius/templates", {
                "id": tpl_id,
                "label": "Zero-TLS-Template-Updated",
                "profile": {"method": "tls", "identity": "host/zero2.corp.example", "trust_id": ca_id},
            }).status_code == 200
            tpl_tmp = lab_change(c, "/radius/templates", {
                "label": "Temp-Template",
                "profile": {"method": "tls", "identity": "host/tmp.corp.example", "trust_id": ca_id},
            }).json()["id"]
            assert lab_change(c, f"/radius/templates/{tpl_tmp}", method="DELETE").status_code == 200
            assert tpl_tmp not in c.get("/api/v1/radius/templates").json()["data"]

            # Viewer management works at 0 switches.
            v_before = c.get("/api/v1/management/viewer").json()
            v_upd = c.put("/api/v1/management/viewer", json={
                "expected_generation": v_before["generation"],
                "enabled": True,
                "password": "viewer-password-123",
            })
            assert v_upd.status_code == 200, v_upd.text
            assert v_upd.json()["enabled"] is True

            # Scenario export at 0 switches includes endpoints and empty switches/links.
            exported_zero = c.get("/api/v1/scenarios/export").json()
            assert exported_zero["schema_version"] == 2
            assert exported_zero["switches"] == {}
            assert exported_zero["links"] == {}
            assert ep_id in exported_zero["endpoints"]
            assert exported_zero["endpoints"][ep_id]["name"] == "ZeroHost-Edited"
    finally:
        store.close()

    # Full Store + create_app restart stays at 0 switches and preserves all lab-level state!
    reopened = Store(db_path, key)
    try:
        with TestClient(create_app(reopened)) as c2:
            login = c2.post("/api/v1/auth/login", json={"password": "fixture-password-123"})
            assert login.status_code == 200, login.text
            c2.headers["X-CSRF-Token"] = login.json()["csrf_token"]

            topo2 = c2.get("/api/v1/topology").json()
            assert topo2["switches"] == []
            assert topo2["links"] == []
            assert topo2["paused"] is True
            assert ep_id in topo2["endpoints"]
            assert topo2["endpoints"][ep_id]["name"] == "ZeroHost-Edited"
            assert ca_id in topo2["radius"]["materials"]
            assert topo2["radius"]["materials"][csr_id]["status"] == "ready"
            assert topo2["radius"]["templates"][tpl_id]["label"] == "Zero-TLS-Template-Updated"
            assert c2.get("/api/v1/management/viewer").json()["enabled"] is True

            # Import 0-switch scenario at 0 switches -> succeeds and keeps 0 switches.
            imp0 = lab_change(c2, "/scenarios/import", {"scenario": exported_zero})
            assert imp0.status_code == 200, imp0.text
            assert c2.get("/api/v1/topology").json()["switches"] == []
            assert ep_id in c2.get("/api/v1/endpoints").json()["data"]

            # Import 2-switch scenario from 0 switches -> builds both switches and link cleanly!
            sw_a_cfg = initial_configuration(4)
            sw_b_cfg = initial_configuration(4)
            pa = next(iter(sw_a_cfg.ports))
            pb = next(iter(sw_b_cfg.ports))
            ports_a = {k: {pk: pv for pk, pv in v.model_dump(mode="json").items() if pk != "authentication"} for k, v in sw_a_cfg.ports.items()}
            ports_b = {k: {pk: pv for pk, pv in v.model_dump(mode="json").items() if pk != "authentication"} for k, v in sw_b_cfg.ports.items()}
            scenario_two = {
                "schema_version": 2,
                "paused": True,
                "endpoints": exported_zero["endpoints"],
                "switches": {
                    "sw-a": {
                        "name": "Imported-A", "description": "", "contact": "", "location": "",
                        "base_mac": "02:81:00:00:00:00", "management_ip": None, "lldp_enabled": True,
                        "lab_settings": {"legacy_vlan": 1, "aging_seconds": 300, "arp_aging_seconds": 300},
                        "ports": ports_a,
                        "vlans": {str(k): v.model_dump(mode="json") for k, v in sw_a_cfg.vlans.items()},
                        "attachments": {},
                    },
                    "sw-b": {
                        "name": "Imported-B", "description": "", "contact": "", "location": "",
                        "base_mac": "02:82:00:00:00:00", "management_ip": None, "lldp_enabled": True,
                        "lab_settings": {"legacy_vlan": 1, "aging_seconds": 300, "arp_aging_seconds": 300},
                        "ports": ports_b,
                        "vlans": {str(k): v.model_dump(mode="json") for k, v in sw_b_cfg.vlans.items()},
                        "attachments": {},
                    },
                },
                "links": {
                    "link-ab": {
                        "id": "link-ab",
                        "a_switch_id": "sw-a", "a_port_id": pa,
                        "b_switch_id": "sw-b", "b_port_id": pb,
                        "speed_mbps": 1000, "admin_up": True, "stp_blocked": False, "label": "",
                    }
                },
            }
            imp2 = lab_change(c2, "/scenarios/import", {"scenario": scenario_two})
            assert imp2.status_code == 200, imp2.text
            topo_two = c2.get("/api/v1/topology").json()
            assert [s["id"] for s in topo_two["switches"]] == ["sw-a", "sw-b"]
            assert len(topo_two["links"]) == 1 and topo_two["links"][0]["operational_up"] is True

            # Import 0-switch scenario again -> removes both switches cleanly back to 0!
            imp0_again = lab_change(c2, "/scenarios/import", {"scenario": exported_zero})
            assert imp0_again.status_code == 200, imp0_again.text
            assert c2.get("/api/v1/topology").json()["switches"] == []
            assert c2.get("/api/v1/state").status_code == 404
    finally:
        reopened.close()


def test_add_switch_from_zero_inherits_lab_clock_and_catalog(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)

        # Delete sw-1 down to 0 switches.
        assert lab_change(c, "/switches/sw-1", method="DELETE").status_code == 200
        assert c.get("/api/v1/topology").json()["switches"] == []

        # Advance lab clock and populate catalog while at 0 switches.
        assert lab_change(c, "/clock/advance", {"duration_ms": 5000}).status_code == 200
        ep_id = lab_change(c, "/endpoints", {
            "name": "PreExistingHost",
            "sources": [{"mac": "02:90:00:00:00:01", "initial_delay_ms": 1000, "interval_ms": 5000}],
        }).json()["id"]
        ca_pem, _, _ = _make_test_ca_and_sign_csr()
        ca_id = lab_change(c, "/radius/materials", {"kind": "ca", "label": "Lab-CA", "certificate": ca_pem}).json()["id"]
        tpl_id = lab_change(c, "/radius/templates", {
            "label": "Lab-Template",
            "profile": {"method": "tls", "identity": "host/pre.corp.example", "trust_id": ca_id},
        }).json()["id"]

        # Add a new switch from 0 switches -> inherits sim_ms, paused, endpoints, materials, templates.
        created = lab_change(c, "/switches", {"name": "Reborn-SW1", "port_count": 4})
        assert created.status_code == 200, created.text
        new_sid = created.json()["id"]
        assert new_sid == "sw-1"

        st = c.get(f"/api/v1/switches/{new_sid}").json()
        assert st["switch"]["name"] == "Reborn-SW1"
        assert st["simulation_ms"] == 5000
        assert st["paused"] is True
        assert ep_id in st["endpoints"]
        assert ca_id in st["radius"]["materials"]
        assert tpl_id in st["radius"]["templates"]
        # Boot event on the newly added switch must record the current lab clock, not 00:00:00.
        boot_events = [e for e in c.get(f"/api/v1/events?switch_id={new_sid}").json()["events"] if e["kind"] == "boot"]
        assert len(boot_events) == 1
        assert boot_events[0]["simulation_ms"] == 5000

        # Attach existing lab endpoint right away and advance clock -> FDB learns it!
        p0 = next(iter(st["ports"]))
        assert switch_change(c, f"/endpoints/{ep_id}/attachment", {"port_id": p0}, "PUT", switch_id=new_sid).status_code == 200
        assert lab_change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        st_after = c.get(f"/api/v1/switches/{new_sid}").json()
        assert st_after["simulation_ms"] == 6000
        assert [r["mac"] for r in st_after["fdb"]] == ["02:90:00:00:00:01"]


def test_v1_multi_switch_database_migrates_automatically_to_v2(tmp_path):
    """Existing v1 multi-switch SQLite DBs must auto-migrate cleanly without bricking startup."""
    from switchlab.management import Management
    from switchlab.models import Endpoint, RadiusMaterial, SupplicantTemplate
    from switchlab.storage import split_configuration

    db_path = str(tmp_path / "v1_multi.db")
    key = Fernet.generate_key()
    ca_pem, _, _ = _make_test_ca_and_sign_csr()

    # Build a genuine pre-v2 multi-switch database:
    # - root kv holds 'default' switch config (configuration_format=2), engine_identity, engine_boots, admin_hash
    # - root events & radius_das tables hold 'default' rows
    # - sw:sw-2:* holds secondary switch config
    # - root kv 'topology' has schema_version=1 and switches=['default', 'sw-2'] with a link between them
    s1 = Store(db_path, key)
    try:
        cfg_default = initial_configuration(4)
        cfg_default.switch.name = "Legacy-Core"
        cfg_default.switch.base_mac = "02:a1:00:00:00:01"
        cfg_default.paused = True
        p_def = next(iter(cfg_default.ports))
        cfg_default.endpoints["ep-legacy"] = Endpoint.model_validate({
            "id": "ep-legacy",
            "name": "Legacy-PC",
            "sources": [{"id": "src-1", "mac": "02:a1:00:00:00:99", "initial_delay_ms": 1000, "interval_ms": 5000}],
        })
        cfg_default.attachments["ep-legacy"] = p_def
        cfg_default.radius.materials["ca-legacy"] = RadiusMaterial.model_validate({
            "id": "ca-legacy", "kind": "ca", "label": "Legacy-CA", "certificate": ca_pem,
        })
        cfg_default.radius.templates["tpl-legacy"] = SupplicantTemplate.model_validate({
            "id": "tpl-legacy",
            "label": "Legacy-Tpl",
            "profile": {"method": "tls", "identity": "host/legacy.example", "trust_id": "ca-legacy"},
        })

        cfg_sw2 = initial_configuration(4)
        cfg_sw2.switch.name = "Legacy-Edge"
        cfg_sw2.switch.base_mac = "02:a2:00:00:00:02"
        p_sw2 = next(iter(cfg_sw2.ports))

        lab_def, start_def = split_configuration(cfg_default)
        lab_sw2, start_sw2 = split_configuration(cfg_sw2)
        with s1.transaction():
            s1.put("configuration_format", 2)
            s1.put("lab_configuration", lab_def)
            s1.put("startup_configuration", start_def)
            s1.put("startup_revision", 7)
            s1.put("revision", 12)
            s1.put("configuration_revision", 7)
            s1.put("engine_identity", "40112233445566778899aabb")
            s1.put("engine_boots", 4)
            s1.db.execute("INSERT INTO events VALUES (1, ?)", ('{"id": 1, "kind": "boot", "simulation_ms": 0, "summary": "Legacy boot"}',))
            das_fp = "a" * 64
            das_rec = json.dumps({
                "generation": "gen-1",
                "sender_id": "srv-1",
                "expires_wall": 2000000000.0,
                "expires_elapsed": 100.0,
                "clock_origin": "boot-1",
            }).encode()
            s1.db.execute("INSERT INTO radius_das VALUES (?, ?)", (das_fp, s1.cipher.encrypt(das_rec)))

            sc2 = s1.scoped("sw-2")
            sc2.put("configuration_format", 2)
            sc2.put("lab_configuration", lab_sw2)
            sc2.put("startup_configuration", start_sw2)
            sc2.put("startup_revision", 3)

            s1.put("topology", {
                "schema_version": 1,
                "switches": ["default", "sw-2"],
                "links": {
                    "link-1": {
                        "id": "link-1",
                        "a_switch_id": "default", "a_port_id": p_def,
                        "b_switch_id": "sw-2", "b_port_id": p_sw2,
                        "speed_mbps": 1000, "admin_up": True, "stp_blocked": False, "label": "uplink",
                    }
                },
            })
        s1.create_administrator(asyncio.run(Management(s1).hash_password("legacy-admin-pass-123")))
    finally:
        s1.close()

    # Boot current v2 app against the v1 DB: must migrate cleanly without error!
    s2 = Store(db_path, key)
    try:
        with TestClient(create_app(s2)) as c:
            login = c.post("/api/v1/auth/login", json={"password": "legacy-admin-pass-123"})
            assert login.status_code == 200, login.text
            c.headers["X-CSRF-Token"] = login.json()["csrf_token"]

            topo = c.get("/api/v1/topology").json()
            assert [sw["id"] for sw in topo["switches"]] == ["sw-1", "sw-2"]
            assert all("primary" not in sw for sw in topo["switches"])
            assert topo["switches"][0]["name"] == "Legacy-Core"
            assert topo["switches"][1]["name"] == "Legacy-Edge"
            assert topo["paused"] is True
            assert len(topo["links"]) == 1
            assert topo["links"][0]["a_switch_id"] == "sw-1"
            assert topo["links"][0]["b_switch_id"] == "sw-2"
            assert topo["links"][0]["operational_up"] is True
            assert "ep-legacy" in topo["endpoints"]
            assert "ca-legacy" in topo["radius"]["materials"]
            assert "tpl-legacy" in topo["radius"]["templates"]

            # Migrated engine_identity, engine_boots, events, and radius_das preserved on scoped('sw-1').
            assert s2.scoped("sw-1").get("engine_identity") == "40112233445566778899aabb"
            assert s2.scoped("sw-1").get("engine_boots") >= 4
            assert any(e.get("summary") == "Legacy boot" for e in s2.scoped("sw-1").events())
            assert ("a" * 64) in s2.scoped("sw-1").radius_decisions()
            assert s2.get("topology")["schema_version"] == 2
            assert s2.get("topology")["initialized"] is True

            # Migrated switch is now an equal peer and can be deleted cleanly!
            del_res = lab_change(c, "/switches/sw-1", method="DELETE")
            assert del_res.status_code == 200, del_res.text
            assert [sw["id"] for sw in c.get("/api/v1/topology").json()["switches"]] == ["sw-2"]
    finally:
        s2.close()

    # Restart after migration persists v2 cleanly.
    s3 = Store(db_path, key)
    try:
        with TestClient(create_app(s3)) as c3:
            login = c3.post("/api/v1/auth/login", json={"password": "legacy-admin-pass-123"})
            assert login.status_code == 200
            c3.headers["X-CSRF-Token"] = login.json()["csrf_token"]
            assert [sw["id"] for sw in c3.get("/api/v1/topology").json()["switches"]] == ["sw-2"]
    finally:
        s3.close()


def test_v1_single_switch_database_without_topology_key_migrates_to_v2(tmp_path):
    """An older single-switch DB with no 'topology' key must migrate its switch rather than overwrite it."""
    from switchlab.management import Management
    from switchlab.storage import split_configuration

    db_path = str(tmp_path / "v1_single.db")
    key = Fernet.generate_key()
    s1 = Store(db_path, key)
    try:
        cfg = initial_configuration(4)
        cfg.switch.name = "Solo-Legacy-Switch"
        lab, start = split_configuration(cfg)
        with s1.transaction():
            s1.put("configuration_format", 2)
            s1.put("lab_configuration", lab)
            s1.put("startup_configuration", start)
            s1.put("startup_revision", 2)
        s1.create_administrator(asyncio.run(Management(s1).hash_password("solo-admin-pass-123")))
    finally:
        s1.close()

    s2 = Store(db_path, key)
    try:
        with TestClient(create_app(s2)) as c:
            login = c.post("/api/v1/auth/login", json={"password": "solo-admin-pass-123"})
            assert login.status_code == 200
            c.headers["X-CSRF-Token"] = login.json()["csrf_token"]
            topo = c.get("/api/v1/topology").json()
            assert [sw["id"] for sw in topo["switches"]] == ["sw-1"]
            assert topo["switches"][0]["name"] == "Solo-Legacy-Switch"
    finally:
        s2.close()


def test_corrupt_topology_metadata_still_rejected(tmp_path):
    db_path = str(tmp_path / "corrupt.db")
    key = Fernet.generate_key()
    s = Store(db_path, key)
    try:
        with s.transaction():
            s.put("topology", {"schema_version": 99, "switches": []})
        with pytest.raises(ValueError, match="Invalid stored topology metadata"):
            Topology(s)
    finally:
        s.close()
