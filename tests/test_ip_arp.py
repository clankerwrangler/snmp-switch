"""Comprehensive tests for endpoint IPs, L2/L3 ARP mechanics, IP/ARP SNMP MIBs,
VLAN copying, inter-switch trunk mismatch hints, and per-switch shutdown/power-on."""
import socket
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from puresnmp import Client as SnmpClient, V2C
from puresnmp.exc import Timeout as SnmpTimeout
from pysnmp.proto import rfc1902
from x690.types import ObjectIdentifier as OID

from switchlab.api import create_app
from switchlab.mib import Projection, oid
from switchlab.models import initial_configuration
from switchlab.storage import Store
from switchlab.topology import Topology
from test_api import change, sign_in
from test_topology import switch_change


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def v2_client(port: int, community: str = "lab-poll", *, timeout: float = 2.0, retries: int = 3) -> SnmpClient:
    c = SnmpClient("127.0.0.1", V2C(community), port=port)
    c.configure(timeout=timeout, retries=retries)
    return c


def _ports(client: TestClient, switch_id: str = "sw-1") -> list[str]:
    return list(client.get(f"/api/v1/switches/{switch_id}").json()["ports"])


def _fdb_macs(client: TestClient, switch_id: str = "sw-1") -> set[tuple[int, str]]:
    return {(r["vid"], r["mac"]) for r in client.get(f"/api/v1/switches/{switch_id}").json()["fdb"]}


def _arp_rows(client: TestClient, switch_id: str = "sw-1") -> list[dict]:
    return client.get(f"/api/v1/switches/{switch_id}").json()["arp"]


def _arp_keys(client: TestClient, switch_id: str = "sw-1") -> dict[tuple[int, str], dict]:
    return {(r["vid"], r["ip_address"]): r for r in _arp_rows(client, switch_id)}


# ---------------------------------------------------------------------------
# 1. Default Editable Fake IPs on Endpoints & Backward-Compatible Imports
# ---------------------------------------------------------------------------


def test_default_fake_ips_allocation_editing_cloning_and_validation(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    cfg.switch.management_ip = "10.10.1.10"  # Occupies first default host IP on VLAN 1
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4}).status_code == 200
        assert switch_change(c, "/vlans", {"vid": 20, "name": "Voice"}, "POST").status_code == 200

        # Auto-assign collision-free 10.10.<vid>.<host> IPs skipping occupied switch management IP.
        r1 = change(c, "/endpoints", {
            "name": "Host-A",
            "sources": [
                {"mac": "02:10:00:00:00:01", "tag": "untagged"},
                {"mac": "02:10:00:00:00:02", "tag": 20},
            ],
        })
        assert r1.status_code == 200, r1.text
        ep1_id = r1.json()["id"]
        ep1 = c.get("/api/v1/switches/sw-1").json()["endpoints"][ep1_id]
        ip1_v1 = ep1["sources"][0]["ip_address"]
        ip1_v20 = ep1["sources"][1]["ip_address"]
        assert ip1_v1.startswith("10.10.1.") and ip1_v1 != "10.10.1.10"
        assert ip1_v20.startswith("10.10.20.")

        # Creating another endpoint on sw-2 allocates distinct non-colliding IP across switches.
        r2 = switch_change(c, "/endpoints", {
            "name": "Host-B",
            "sources": [{"mac": "02:10:00:00:00:03", "tag": "untagged"}],
        }, "POST", switch_id="sw-2")
        assert r2.status_code == 200, r2.text
        ep2_id = r2.json()["id"]
        ep2 = c.get("/api/v1/switches/sw-2").json()["endpoints"][ep2_id]
        ip2_v1 = ep2["sources"][0]["ip_address"]
        assert ip2_v1.startswith("10.10.1.")
        assert len({ip1_v1, ip2_v1, "10.10.1.10"}) == 3

        # Edit endpoint IP to a custom IPv4.
        src2 = ep2["sources"][0]
        edit_custom = change(c, f"/endpoints/{ep2_id}", {
            "sources": [{**src2, "ip_address": "198.51.100.42"}],
        }, "PATCH")
        assert edit_custom.status_code == 200, edit_custom.text
        ep2 = c.get("/api/v1/switches/sw-1").json()["endpoints"][ep2_id]
        assert ep2["sources"][0]["ip_address"] == "198.51.100.42"

        # Pure L2-only endpoint via ip_address="" or None (no auto-reassignment).
        r_l2_empty = change(c, "/endpoints", {
            "name": "L2-Empty",
            "sources": [{"mac": "02:10:00:00:00:04", "ip_address": ""}],
        })
        assert r_l2_empty.status_code == 200, r_l2_empty.text
        l2_empty_id = r_l2_empty.json()["id"]
        assert c.get("/api/v1/switches/sw-1").json()["endpoints"][l2_empty_id]["sources"][0]["ip_address"] is None

        r_l2_none = change(c, "/endpoints", {
            "name": "L2-None",
            "sources": [{"mac": "02:10:00:00:00:05", "ip_address": None}],
        })
        assert r_l2_none.status_code == 200, r_l2_none.text
        l2_none_id = r_l2_none.json()["id"]
        assert c.get("/api/v1/switches/sw-1").json()["endpoints"][l2_none_id]["sources"][0]["ip_address"] is None

        # Clearing an existing endpoint's ip_address to "" makes it pure L2-only without auto-reassignment.
        clear_ip = change(c, f"/endpoints/{ep2_id}", {
            "sources": [{**ep2["sources"][0], "ip_address": ""}],
        }, "PATCH")
        assert clear_ip.status_code == 200, clear_ip.text
        assert c.get("/api/v1/switches/sw-1").json()["endpoints"][ep2_id]["sources"][0]["ip_address"] is None

        # Setting target_ip without ip_address fails validation (422) on create and edit.
        bad_create = change(c, "/endpoints", {
            "name": "BadTarget",
            "sources": [{"mac": "02:10:00:00:00:06", "ip_address": None, "target_ip": "10.10.1.10"}],
        })
        assert bad_create.status_code == 422

        bad_edit = change(c, f"/endpoints/{l2_none_id}", {
            "sources": [{
                **c.get("/api/v1/switches/sw-1").json()["endpoints"][l2_none_id]["sources"][0],
                "ip_address": None,
                "target_ip": "10.10.1.10",
            }],
        }, "PATCH")
        assert bad_edit.status_code == 422

        # Cloning allocates fresh non-colliding IPv4s while respecting preserve_macs policy.
        clone_new_mac = change(c, f"/endpoints/{ep1_id}/clone", {"name": "Host-A-Clone1", "preserve_macs": False})
        assert clone_new_mac.status_code == 200, clone_new_mac.text
        c1 = c.get("/api/v1/switches/sw-1").json()["endpoints"][clone_new_mac.json()["id"]]
        assert c1["sources"][0]["ip_address"] != ip1_v1
        assert c1["sources"][1]["ip_address"] != ip1_v20
        assert c1["sources"][0]["mac"] != ep1["sources"][0]["mac"]

        clone_keep_mac = change(c, f"/endpoints/{ep1_id}/clone", {"name": "Host-A-Clone2", "preserve_macs": True})
        assert clone_keep_mac.status_code == 200, clone_keep_mac.text
        c2 = c.get("/api/v1/switches/sw-1").json()["endpoints"][clone_keep_mac.json()["id"]]
        assert c2["sources"][0]["ip_address"] not in {ip1_v1, c1["sources"][0]["ip_address"]}
        assert c2["sources"][1]["ip_address"] not in {ip1_v20, c1["sources"][1]["ip_address"]}
        assert c2["sources"][0]["mac"] == ep1["sources"][0]["mac"]
        assert c2["sources"][1]["mac"] == ep1["sources"][1]["mac"]


def test_v2_scenario_optional_ip_arp_fields_and_legacy_v1_rejected(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        # Single-switch export is unified schema_version 2 with top-level endpoints.
        v2_single = c.get("/api/v1/scenarios/export").json()
        assert v2_single["schema_version"] == 2
        assert set(v2_single["switches"]) == {"sw-1"}
        for sw_data in v2_single["switches"].values():
            sw_data["lab_settings"].pop("arp_aging_seconds", None)
            for v in sw_data["vlans"].values():
                v.pop("svi_ip", None)
        v2_single["endpoints"]["ep-legacy"] = {
            "id": "ep-legacy",
            "name": "LegacyHost",
            "metadata": {},
            "active": True,
            "revision": 0,
            "sources": [{"id": "src-legacy", "mac": "02:99:00:00:00:01", "tag": "untagged"}],
        }
        imp_single = change(c, "/scenarios/import", {"scenario": v2_single})
        assert imp_single.status_code == 200, imp_single.text
        st = c.get("/api/v1/switches/sw-1").json()
        assert "ep-legacy" in st["endpoints"]
        assert st["endpoints"]["ep-legacy"]["sources"][0]["ip_address"] is None
        assert st["endpoints"]["ep-legacy"]["sources"][0]["target_ip"] is None

        # Legacy v1 scenario format is rejected cleanly with 422.
        v1_legacy = {
            "schema_version": 1,
            "paused": True,
            "lab_settings": {"legacy_vlan": 1, "aging_seconds": 300},
            "ports": st["ports"],
            "vlans": st["vlans"],
            "endpoints": {},
            "attachments": {},
        }
        assert change(c, "/scenarios/import", {"scenario": v1_legacy}).status_code == 422

        # Multi-switch v2 export -> strip optional IP/ARP fields -> import cleanly.
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4}).status_code == 200
        v2 = c.get("/api/v1/scenarios/export").json()
        assert v2["schema_version"] == 2
        for ep in v2["endpoints"].values():
            for src in ep["sources"]:
                src.pop("ip_address", None)
                src.pop("target_ip", None)
        for sw_data in v2["switches"].values():
            sw_data["lab_settings"].pop("arp_aging_seconds", None)
            for v in sw_data["vlans"].values():
                v.pop("svi_ip", None)
        imp_v2 = change(c, "/scenarios/import", {"scenario": v2})
        assert imp_v2.status_code == 200, imp_v2.text
        assert len(c.get("/api/v1/topology").json()["switches"]) == 2


# ---------------------------------------------------------------------------
# 2. Target-IP Communication & Realistic L2/L3 ARP Mechanics
# ---------------------------------------------------------------------------


def test_default_none_target_keeps_broadcast_flood_and_same_switch_unicast_isolation(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4}).status_code == 200
        p1 = _ports(c, "sw-1")
        p2 = _ports(c, "sw-2")
        assert change(c, "/links", {
            "a_switch_id": "sw-1", "a_port_id": p1[3],
            "b_switch_id": "sw-2", "b_port_id": p2[3],
        }).status_code == 200

        # 2a. Default target_ip=None keeps broadcast flood behavior across trunk.
        bcast_ep = change(c, "/endpoints", {
            "name": "BcastHost",
            "sources": [{"mac": "02:20:00:00:00:01", "initial_delay_ms": 1000, "interval_ms": 5000}],
        }).json()["id"]
        assert change(c, f"/endpoints/{bcast_ep}/attachment", {"port_id": p1[2]}, "PUT").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert (1, "02:20:00:00:00:01") in _fdb_macs(c, "sw-2")
        # Remove broadcast endpoint so it doesn't interfere with unicast isolation check.
        assert change(c, f"/endpoints/{bcast_ep}/attachment", method="DELETE").status_code == 200
        assert change(c, f"/endpoints/{bcast_ep}", method="DELETE").status_code == 200
        assert switch_change(c, "/fdb/clear", {}, "POST", switch_id="sw-1").status_code == 200
        assert switch_change(c, "/fdb/clear", {}, "POST", switch_id="sw-2").status_code == 200

        # 2b. Same-switch endpoint-to-endpoint unicast: A on SW1:p1[0] -> B on SW1:p1[1].
        ep_b = change(c, "/endpoints", {
            "name": "Host-B",
            "sources": [{
                "mac": "02:21:00:00:00:02",
                "ip_address": "10.10.1.20",
                "initial_delay_ms": 600000,  # Silent unless replying
                "interval_ms": 600000,
            }],
        }).json()["id"]
        ep_a = change(c, "/endpoints", {
            "name": "Host-A",
            "sources": [{
                "mac": "02:21:00:00:00:01",
                "ip_address": "10.10.1.10",
                "target_ip": "10.10.1.20",
                "initial_delay_ms": 1000,
                "interval_ms": 5000,
            }],
        }).json()["id"]
        assert change(c, f"/endpoints/{ep_a}/attachment", {"port_id": p1[0]}, "PUT").status_code == 200
        assert change(c, f"/endpoints/{ep_b}/attachment", {"port_id": p1[1]}, "PUT").status_code == 200

        # Initial tick: ARP request floods SW1 -> SW2 (SW2 learns A, NOT B).
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert (1, "02:21:00:00:00:01") in _fdb_macs(c, "sw-2")
        assert (1, "02:21:00:00:00:02") not in _fdb_macs(c, "sw-2")
        assert (1, "02:21:00:00:00:01") in _fdb_macs(c, "sw-1")
        assert (1, "02:21:00:00:00:02") in _fdb_macs(c, "sw-1")
        # Pure L2 switches: neither SW1 nor SW2 ARP table is populated.
        assert _arp_rows(c, "sw-1") == []
        assert _arp_rows(c, "sw-2") == []

        # Clear SW2 FDB, record SW1 trunk egress counters, advance another interval.
        assert switch_change(c, "/fdb/clear", {}, "POST", switch_id="sw-2").status_code == 200
        assert _fdb_macs(c, "sw-2") == set()
        trunk_before = c.get("/api/v1/switches/sw-1").json()["ports"][p1[3]]["counters"]

        assert change(c, "/clock/advance", {"duration_ms": 5000}).status_code == 200
        trunk_after = c.get("/api/v1/switches/sw-1").json()["ports"][p1[3]]["counters"]
        assert _fdb_macs(c, "sw-2") == set()
        assert trunk_after["out_octets"] == trunk_before["out_octets"]
        assert trunk_after["out_ucast"] == trunk_before["out_ucast"]
        assert _arp_rows(c, "sw-1") == []
        assert _arp_rows(c, "sw-2") == []


def test_cross_switch_endpoint_unicast_and_unrelated_branch_isolation(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        for sid, name in (("sw-2", "SW2"), ("sw-3", "SW3"), ("sw-4", "SW4")):
            assert change(c, "/switches", {"id": sid, "name": name, "port_count": 4}).status_code == 200
        p1, p2, p3, p4 = (_ports(c, s) for s in ("sw-1", "sw-2", "sw-3", "sw-4"))

        # Chain SW1 -- SW2 -- SW3 plus unrelated branch SW2 -- SW4.
        assert change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[3], "b_switch_id": "sw-2", "b_port_id": p2[0]}).status_code == 200
        assert change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3[0]}).status_code == 200
        assert change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[2], "b_switch_id": "sw-4", "b_port_id": p4[0]}).status_code == 200

        ep_b = switch_change(c, "/endpoints", {
            "name": "Host-B",
            "sources": [{"mac": "02:22:00:00:00:02", "ip_address": "10.10.1.30", "initial_delay_ms": 600000, "interval_ms": 600000}],
        }, "POST", switch_id="sw-3").json()["id"]
        ep_a = change(c, "/endpoints", {
            "name": "Host-A",
            "sources": [{"mac": "02:22:00:00:00:01", "ip_address": "10.10.1.10", "target_ip": "10.10.1.30", "initial_delay_ms": 1000, "interval_ms": 5000}],
        }).json()["id"]
        assert change(c, f"/endpoints/{ep_a}/attachment", {"port_id": p1[0]}, "PUT").status_code == 200
        assert switch_change(c, f"/endpoints/{ep_b}/attachment", {"port_id": p3[1]}, "PUT", switch_id="sw-3").status_code == 200

        # Initial tick: ARP floods to SW4 (SW4 learns A), B replies unicast SW3->SW2->SW1 (SW4 does NOT learn B).
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert (1, "02:22:00:00:00:01") in _fdb_macs(c, "sw-4")
        assert (1, "02:22:00:00:00:02") not in _fdb_macs(c, "sw-4")
        for sid in ("sw-1", "sw-2", "sw-3"):
            assert (1, "02:22:00:00:00:01") in _fdb_macs(c, sid)
            assert (1, "02:22:00:00:00:02") in _fdb_macs(c, sid)
        for sid in ("sw-1", "sw-2", "sw-3", "sw-4"):
            assert _arp_rows(c, sid) == []

        # Clear SW4 FDB, record SW4 ingress & SW2->SW4 egress counters, advance another interval.
        assert switch_change(c, "/fdb/clear", {}, "POST", switch_id="sw-4").status_code == 200
        sw4_in_before = c.get("/api/v1/switches/sw-4").json()["ports"][p4[0]]["counters"]["in_ucast"]
        sw2_branch_before = c.get("/api/v1/switches/sw-2").json()["ports"][p2[2]]["counters"]["out_ucast"]
        sw3_in_before = c.get("/api/v1/switches/sw-3").json()["ports"][p3[0]]["counters"]["in_ucast"]

        assert change(c, "/clock/advance", {"duration_ms": 5000}).status_code == 200
        assert _fdb_macs(c, "sw-4") == set()
        assert c.get("/api/v1/switches/sw-4").json()["ports"][p4[0]]["counters"]["in_ucast"] == sw4_in_before
        assert c.get("/api/v1/switches/sw-2").json()["ports"][p2[2]]["counters"]["out_ucast"] == sw2_branch_before
        assert c.get("/api/v1/switches/sw-3").json()["ports"][p3[0]]["counters"]["in_ucast"] > sw3_in_before
        for sid in ("sw-1", "sw-2", "sw-3", "sw-4"):
            assert _arp_rows(c, sid) == []


def test_endpoint_targeting_switch_mgmt_and_svi_through_l2_transit(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2-Transit", "port_count": 4}).status_code == 200
        assert change(c, "/switches", {
            "id": "sw-3", "name": "SW3-Target", "port_count": 4, "management_ip": "192.0.2.30",
        }).status_code == 200
        p1, p2, p3 = (_ports(c, s) for s in ("sw-1", "sw-2", "sw-3"))

        # Create VLAN 20 on all switches and give SW3 an SVI IP on VLAN 20.
        for sid in ("sw-1", "sw-2", "sw-3"):
            body = {"vid": 20, "name": "Servers", **({"svi_ip": "10.10.20.1"} if sid == "sw-3" else {})}
            assert switch_change(c, "/vlans", body, "POST", switch_id=sid).status_code == 200

        # Trunk VLANs 1 and 20 along SW1 -- SW2 -- SW3.
        for sid, pid in (("sw-1", p1[3]), ("sw-2", p2[0]), ("sw-2", p2[1]), ("sw-3", p3[0])):
            assert switch_change(c, f"/ports/{pid}", {"pvid": 1, "admitted": [1, 20], "untagged": [1]}, "PATCH", switch_id=sid).status_code == 200
        assert change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[3], "b_switch_id": "sw-2", "b_port_id": p2[0]}).status_code == 200
        assert change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3[0]}).status_code == 200

        # Access port p1[0] admits VLAN 1 untagged and VLAN 20 tagged.
        assert switch_change(c, f"/ports/{p1[0]}", {"pvid": 1, "admitted": [1, 20], "untagged": [1]}, "PATCH").status_code == 200

        # Endpoint targets SW3 management IP (VLAN 1) and SW3 VLAN 20 SVI.
        ep = change(c, "/endpoints", {
            "name": "MgmtClient",
            "sources": [
                {"mac": "02:23:00:00:00:01", "tag": "untagged", "ip_address": "10.10.1.50", "target_ip": "192.0.2.30", "initial_delay_ms": 1000, "interval_ms": 5000},
                {"mac": "02:23:00:00:00:20", "tag": 20, "ip_address": "10.10.20.50", "target_ip": "10.10.20.1", "initial_delay_ms": 1000, "interval_ms": 5000},
            ],
        }).json()["id"]
        assert change(c, f"/endpoints/{ep}/attachment", {"port_id": p1[0]}, "PUT").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200

        # FDB populated on SW1, SW2, SW3 for both sources.
        for sid in ("sw-1", "sw-2", "sw-3"):
            fdb = _fdb_macs(c, sid)
            assert (1, "02:23:00:00:00:01") in fdb
            assert (20, "02:23:00:00:00:20") in fdb

        # ONLY SW3 ARP table is populated (for both VLAN 1 mgmt and VLAN 20 SVI); SW1 & SW2 stay EMPTY!
        assert _arp_rows(c, "sw-1") == []
        assert _arp_rows(c, "sw-2") == []
        sw3_arp = _arp_keys(c, "sw-3")
        assert set(sw3_arp) == {(1, "10.10.1.50"), (20, "10.10.20.50")}
        assert sw3_arp[(1, "10.10.1.50")]["mac"] == "02:23:00:00:00:01"
        assert sw3_arp[(1, "10.10.1.50")]["port_id"] == p3[0]
        assert sw3_arp[(20, "10.10.20.50")]["mac"] == "02:23:00:00:00:20"
        assert sw3_arp[(20, "10.10.20.50")]["port_id"] == p3[0]


def test_inter_vlan_l3_svi_gateway_routing(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2-GW", "port_count": 4}).status_code == 200
        assert change(c, "/switches", {"id": "sw-3", "name": "SW3", "port_count": 4}).status_code == 200
        p1, p2, p3 = (_ports(c, s) for s in ("sw-1", "sw-2", "sw-3"))

        # VLAN 10 on SW1 & SW2 (SVI on SW2); VLAN 20 on SW2 (SVI on SW2) & SW3.
        assert switch_change(c, "/vlans", {"vid": 10, "name": "Users"}, "POST", switch_id="sw-1").status_code == 200
        assert switch_change(c, "/vlans", {"vid": 10, "name": "Users", "svi_ip": "10.10.10.1"}, "POST", switch_id="sw-2").status_code == 200
        assert switch_change(c, "/vlans", {"vid": 20, "name": "Servers", "svi_ip": "10.10.20.1"}, "POST", switch_id="sw-2").status_code == 200
        assert switch_change(c, "/vlans", {"vid": 20, "name": "Servers"}, "POST", switch_id="sw-3").status_code == 200

        # Links: SW1:p1[3] <-> SW2:p2[0] (VLAN 10), SW2:p2[1] <-> SW3:p3[0] (VLAN 20).
        for sid, pid, vids in (
            ("sw-1", p1[3], [1, 10]), ("sw-2", p2[0], [1, 10]),
            ("sw-2", p2[1], [1, 20]), ("sw-3", p3[0], [1, 20]),
        ):
            assert switch_change(c, f"/ports/{pid}", {"pvid": 1, "admitted": vids, "untagged": [1]}, "PATCH", switch_id=sid).status_code == 200
        assert change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[3], "b_switch_id": "sw-2", "b_port_id": p2[0]}).status_code == 200
        assert change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3[0]}).status_code == 200

        # Access ports for endpoints on VLAN 10 (SW1) and VLAN 20 (SW3).
        assert switch_change(c, f"/ports/{p1[0]}", {"pvid": 10, "admitted": [10], "untagged": [10]}, "PATCH", switch_id="sw-1").status_code == 200
        assert switch_change(c, f"/ports/{p3[1]}", {"pvid": 20, "admitted": [20], "untagged": [20]}, "PATCH", switch_id="sw-3").status_code == 200

        ep_dst = switch_change(c, "/endpoints", {
            "name": "Server-V20",
            "sources": [{"mac": "02:24:00:00:00:20", "ip_address": "10.10.20.20", "initial_delay_ms": 600000, "interval_ms": 600000}],
        }, "POST", switch_id="sw-3").json()["id"]
        ep_src = change(c, "/endpoints", {
            "name": "Client-V10",
            "sources": [{"mac": "02:24:00:00:00:10", "ip_address": "10.10.10.10", "target_ip": "10.10.20.20", "initial_delay_ms": 1000, "interval_ms": 5000}],
        }).json()["id"]
        src_id = c.get("/api/v1/switches/sw-1").json()["endpoints"][ep_src]["sources"][0]["id"]
        assert change(c, f"/endpoints/{ep_src}/attachment", {"port_id": p1[0]}, "PUT").status_code == 200
        assert switch_change(c, f"/endpoints/{ep_dst}/attachment", {"port_id": p3[1]}, "PUT", switch_id="sw-3").status_code == 200

        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200

        # Communication resolves as routed via SW2-GW.
        comms = c.get("/api/v1/topology").json()["endpoint_communications"]
        stat = comms[f"{ep_src}:{src_id}"]
        assert stat["state"] == "resolved"
        assert stat["routed"] is True
        assert stat["gateway_switch_id"] == "sw-2"

        # ONLY gateway SW2 populates ARP (both VLAN 10 client and VLAN 20 server); SW1 & SW3 ARP stay EMPTY!
        assert _arp_rows(c, "sw-1") == []
        assert _arp_rows(c, "sw-3") == []
        gw_arp = _arp_keys(c, "sw-2")
        assert set(gw_arp) == {(10, "10.10.10.10"), (20, "10.10.20.20")}
        assert gw_arp[(10, "10.10.10.10")]["mac"] == "02:24:00:00:00:10"
        assert gw_arp[(10, "10.10.10.10")]["port_id"] == p2[0]
        assert gw_arp[(20, "10.10.20.20")]["mac"] == "02:24:00:00:00:20"
        assert gw_arp[(20, "10.10.20.20")]["port_id"] == p2[1]


def test_unreachable_target_diagnostics(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4}).status_code == 200
        assert change(c, "/switches", {"id": "sw-3", "name": "SW3", "port_count": 4}).status_code == 200
        p1, p2, p3 = (_ports(c, s) for s in ("sw-1", "sw-2", "sw-3"))

        for sid in ("sw-1", "sw-2", "sw-3"):
            assert switch_change(c, "/vlans", {"vid": 20, "name": "V20"}, "POST", switch_id=sid).status_code == 200
            assert switch_change(c, "/vlans", {"vid": 30, "name": "V30"}, "POST", switch_id=sid).status_code == 200

        # Links: SW1 -- SW2 (admits VLAN 1 only, NOT VLAN 20) and SW1 -- SW3 (admits VLAN 1 & 20).
        assert change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[2], "b_switch_id": "sw-2", "b_port_id": p2[0]}).status_code == 200
        for sid, pid in (("sw-1", p1[3]), ("sw-3", p3[0])):
            assert switch_change(c, f"/ports/{pid}", {"pvid": 1, "admitted": [1, 20], "untagged": [1]}, "PATCH", switch_id=sid).status_code == 200
        assert change(c, "/links", {"a_switch_id": "sw-1", "a_port_id": p1[3], "b_switch_id": "sw-3", "b_port_id": p3[0]}).status_code == 200

        # Port configurations for endpoints
        assert switch_change(c, f"/ports/{p1[0]}", {"pvid": 20, "admitted": [20], "untagged": [20]}, "PATCH").status_code == 200
        assert switch_change(c, f"/ports/{p2[1]}", {"pvid": 20, "admitted": [20], "untagged": [20]}, "PATCH", switch_id="sw-2").status_code == 200
        assert switch_change(c, f"/ports/{p2[2]}", {"pvid": 30, "admitted": [30], "untagged": [30]}, "PATCH", switch_id="sw-2").status_code == 200
        assert switch_change(c, f"/ports/{p3[1]}", {"pvid": 20, "admitted": [20], "untagged": [20]}, "PATCH", switch_id="sw-3").status_code == 200

        # Target 1 on SW2 VLAN 20 (blocked on SW1-SW2 link)
        t_blocked = switch_change(c, "/endpoints", {
            "name": "TargetBlocked",
            "sources": [{"mac": "02:25:00:00:00:11", "ip_address": "10.10.20.11", "initial_delay_ms": 600000, "interval_ms": 600000}],
        }, "POST", switch_id="sw-2").json()["id"]
        assert switch_change(c, f"/endpoints/{t_blocked}/attachment", {"port_id": p2[1]}, "PUT", switch_id="sw-2").status_code == 200

        # Target 2 on SW2 VLAN 30 (different VLAN, no gateway)
        t_mismatch = switch_change(c, "/endpoints", {
            "name": "TargetV30",
            "sources": [{"mac": "02:25:00:00:00:12", "ip_address": "10.10.30.12", "initial_delay_ms": 600000, "interval_ms": 600000}],
        }, "POST", switch_id="sw-2").json()["id"]
        assert switch_change(c, f"/endpoints/{t_mismatch}/attachment", {"port_id": p2[2]}, "PUT", switch_id="sw-2").status_code == 200

        # Target 3 on SW3 VLAN 20 (we will power off SW3)
        t_off = switch_change(c, "/endpoints", {
            "name": "TargetOff",
            "sources": [{"mac": "02:25:00:00:00:13", "ip_address": "10.10.20.13", "initial_delay_ms": 600000, "interval_ms": 600000}],
        }, "POST", switch_id="sw-3").json()["id"]
        assert switch_change(c, f"/endpoints/{t_off}/attachment", {"port_id": p3[1]}, "PUT", switch_id="sw-3").status_code == 200

        # Probe endpoint on SW1 VLAN 20 with three sources testing blocked, mismatch, unknown.
        probe = change(c, "/endpoints", {
            "name": "Probe",
            "sources": [
                {"mac": "02:25:00:00:00:01", "ip_address": "10.10.20.101", "target_ip": "10.10.20.11", "initial_delay_ms": 1000, "interval_ms": 5000},
                {"mac": "02:25:00:00:00:02", "ip_address": "10.10.20.102", "target_ip": "10.10.30.12", "initial_delay_ms": 1000, "interval_ms": 5000},
                {"mac": "02:25:00:00:00:03", "ip_address": "10.10.20.103", "target_ip": "198.51.100.99", "initial_delay_ms": 1000, "interval_ms": 5000},
                {"mac": "02:25:00:00:00:04", "ip_address": "10.10.20.104", "target_ip": "10.10.20.13", "initial_delay_ms": 1000, "interval_ms": 5000},
            ],
        }).json()["id"]
        srcs = c.get("/api/v1/switches/sw-1").json()["endpoints"][probe]["sources"]
        assert change(c, f"/endpoints/{probe}/attachment", {"port_id": p1[0]}, "PUT").status_code == 200

        # First advance with SW3 ON so ARP flood reaches SW3 (teaching source MACs on reachable VLAN 20 tree).
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        comms = c.get("/api/v1/topology").json()["endpoint_communications"]
        assert comms[f"{probe}:{srcs[0]['id']}"]["state"] == "unresolved"
        assert comms[f"{probe}:{srcs[0]['id']}"]["reason"] == "vlan-blocked-on-link"
        assert comms[f"{probe}:{srcs[1]['id']}"]["state"] == "unresolved"
        assert comms[f"{probe}:{srcs[1]['id']}"]["reason"] == "vlan-mismatch-no-gateway"
        assert comms[f"{probe}:{srcs[2]['id']}"]["state"] == "unresolved"
        assert comms[f"{probe}:{srcs[2]['id']}"]["reason"] == "unknown-ip"
        # Source 3 resolved while SW3 was up, and ARP floods for unresolved sources taught SW3 their MACs.
        assert comms[f"{probe}:{srcs[3]['id']}"]["state"] == "resolved"
        assert (20, "02:25:00:00:00:01") in _fdb_macs(c, "sw-3")
        assert (20, "02:25:00:00:00:03") in _fdb_macs(c, "sw-3")

        # Now shut down SW3 -> next tick reports switch-powered-off for source 3.
        assert switch_change(c, "/switches/sw-3/shutdown", {}, "POST", switch_id="sw-3").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 5000}).status_code == 200
        comms2 = c.get("/api/v1/topology").json()["endpoint_communications"]
        assert comms2[f"{probe}:{srcs[3]['id']}"]["state"] == "unresolved"
        assert comms2[f"{probe}:{srcs[3]['id']}"]["reason"] == "switch-powered-off"


def test_arp_lifecycle_aging_link_down_clear_and_static_crud(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    cfg.switch.management_ip = "192.0.2.10"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        p1 = _ports(c, "sw-1")
        assert change(c, "/switch", {"arp_aging_seconds": 15}, "PATCH").status_code == 200

        ep1 = change(c, "/endpoints", {
            "name": "Host1",
            "sources": [{"mac": "02:26:00:00:00:01", "ip_address": "10.10.1.11", "target_ip": "192.0.2.10", "initial_delay_ms": 1000, "interval_ms": 600000}],
        }).json()["id"]
        ep2 = change(c, "/endpoints", {
            "name": "Host2",
            "sources": [{"mac": "02:26:00:00:00:02", "ip_address": "10.10.1.12", "target_ip": "192.0.2.10", "initial_delay_ms": 1000, "interval_ms": 600000}],
        }).json()["id"]
        assert change(c, f"/endpoints/{ep1}/attachment", {"port_id": p1[0]}, "PUT").status_code == 200
        assert change(c, f"/endpoints/{ep2}/attachment", {"port_id": p1[1]}, "PUT").status_code == 200

        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        arp = _arp_keys(c, "sw-1")
        assert {(1, "10.10.1.11"), (1, "10.10.1.12")} <= set(arp)
        assert arp[(1, "10.10.1.11")]["entry_type"] == "dynamic"

        # Static ARP entry shadows dynamic ARP on same (vid, ip), survives clear & aging.
        st_save = change(c, "/arp/static", {
            "ip_address": "10.10.1.11",
            "mac": "02:26:00:00:00:ff",
            "vid": 1,
            "port_id": p1[0],
        })
        assert st_save.status_code == 200, st_save.text
        static_id = st_save.json()["id"]
        arp_after_static = _arp_keys(c, "sw-1")
        assert arp_after_static[(1, "10.10.1.11")]["entry_type"] == "static"
        assert arp_after_static[(1, "10.10.1.11")]["mac"] == "02:26:00:00:00:ff"

        # Port admin-down flushes dynamic ARP on that port.
        assert change(c, f"/ports/{p1[1]}", {"admin_up": False}, "PATCH").status_code == 200
        assert (1, "10.10.1.12") not in _arp_keys(c, "sw-1")
        assert (1, "10.10.1.11") in _arp_keys(c, "sw-1")  # Static survives

        # Re-enable port, re-learn Host2, test POST /api/v1/arp/clear (static survives!).
        assert change(c, f"/ports/{p1[1]}", {"admin_up": True}, "PATCH").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert (1, "10.10.1.12") in _arp_keys(c, "sw-1")
        assert change(c, "/arp/clear", {}).status_code == 200
        assert (1, "10.10.1.12") not in _arp_keys(c, "sw-1")
        assert (1, "10.10.1.11") in _arp_keys(c, "sw-1")

        # Test dynamic ARP aging/expiry: re-learn via new endpoint, then advance past arp_aging_seconds.
        ep3 = change(c, "/endpoints", {
            "name": "Host3",
            "sources": [{"mac": "02:26:00:00:00:03", "ip_address": "10.10.1.13", "target_ip": "192.0.2.10", "initial_delay_ms": 1000, "interval_ms": 600000}],
        }).json()["id"]
        assert change(c, f"/endpoints/{ep3}/attachment", {"port_id": p1[2]}, "PUT").status_code == 200
        assert change(c, "/clock/advance", {"duration_ms": 1000}).status_code == 200
        assert (1, "10.10.1.13") in _arp_keys(c, "sw-1")

        assert change(c, "/clock/advance", {"duration_ms": 15000}).status_code == 200
        assert (1, "10.10.1.13") not in _arp_keys(c, "sw-1")
        assert (1, "10.10.1.11") in _arp_keys(c, "sw-1")  # Static still survives aging

        # Delete static ARP entry.
        assert change(c, f"/arp/static/{static_id}", method="DELETE").status_code == 200
        assert (1, "10.10.1.11") not in _arp_keys(c, "sw-1")


# ---------------------------------------------------------------------------
# 3. Standard SNMP IP/ARP MIB Tables (Projection + Live UDP SNMP Walk)
# ---------------------------------------------------------------------------


async def test_ip_arp_mib_projection_and_live_udp_snmp_walk():
    store = Store(":memory:", Fernet.generate_key())
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "MIB-SW"
    cfg.switch.management_ip = "192.0.2.1"
    cfg.switch.identity.sys_object_id = "1.3.6.1.4.1.99999.1"
    topo = Topology(store, initial_config=cfg)
    eng = topo.get_engine("sw-1")
    adapter = topo.get_adapter("sw-1")
    port = free_udp_port()
    try:
        p = list(eng.state.cfg.ports)
        # Add VLAN 20 with SVI IP 10.10.20.1
        await topo.execute_mutation("sw-1", "vlan-create", {"vid": 20, "name": "Data", "svi_ip": "10.10.20.1"})
        await topo.execute_mutation("sw-1", "port-edit", {"id": p[1], "patch": {"pvid": 20, "admitted": [20], "untagged": [20]}})

        # Dynamic ARP via endpoint targeting switch management IP on port 0 (ifIndex 101)
        ep = (await topo.execute_mutation("sw-1", "endpoint-create", {
            "name": "DynHost",
            "sources": [{"mac": "02:30:00:00:00:11", "ip_address": "192.0.2.55", "target_ip": "192.0.2.1", "initial_delay_ms": 1000, "interval_ms": 60000}],
        }))["id"]
        await topo.execute_mutation("sw-1", "attach", {"id": ep, "port_id": p[0]})
        await topo.execute_clock("advance", {"duration_ms": 1000})

        # Static ARP on port 1 (ifIndex 102) VLAN 20
        await topo.execute_mutation("sw-1", "arp-static-save", {
            "ip_address": "10.10.20.99",
            "mac": "02:30:00:00:00:99",
            "vid": 20,
            "port_id": p[1],
        })

        # --- Direct Projection checks ---
        proj = Projection(eng.state, ["1.3.6.1.2.1.4"])

        # 1) ipAddrTable (1.3.6.1.2.1.4.20.1)
        ip_addr_base = oid("1.3.6.1.2.1.4.20.1")
        for ip_tuple, ip_str, expected_if in (((10, 10, 20, 1), "10.10.20.1", 102), ((192, 0, 2, 1), "192.0.2.1", 101)):
            c1 = proj.get(ip_addr_base + (1,) + ip_tuple)[1]
            c2 = proj.get(ip_addr_base + (2,) + ip_tuple)[1]
            c3 = proj.get(ip_addr_base + (3,) + ip_tuple)[1]
            c4 = proj.get(ip_addr_base + (4,) + ip_tuple)[1]
            assert c1.tagSet == rfc1902.IpAddress.tagSet and c1.prettyPrint() == ip_str
            assert c2.tagSet == rfc1902.Integer32.tagSet and int(c2) == expected_if
            assert c3.tagSet == rfc1902.IpAddress.tagSet and c3.prettyPrint() == "255.255.255.0"
            assert c4.tagSet == rfc1902.Integer32.tagSet and int(c4) == 1

        # 2) ipNetToMediaTable (1.3.6.1.2.1.4.22.1)
        n2m = oid("1.3.6.1.2.1.4.22.1")
        # Dynamic row: (101, 192, 0, 2, 55)
        dyn_idx = (101, 192, 0, 2, 55)
        assert int(proj.get(n2m + (1,) + dyn_idx)[1]) == 101
        mac_dyn = proj.get(n2m + (2,) + dyn_idx)[1]
        assert mac_dyn.tagSet == rfc1902.OctetString.tagSet and mac_dyn.asOctets() == bytes.fromhex("023000000011")
        ip_dyn = proj.get(n2m + (3,) + dyn_idx)[1]
        assert ip_dyn.tagSet == rfc1902.IpAddress.tagSet and ip_dyn.prettyPrint() == "192.0.2.55"
        assert int(proj.get(n2m + (4,) + dyn_idx)[1]) == 3  # dynamic(3)

        # Static row: (102, 10, 10, 20, 99)
        st_idx = (102, 10, 10, 20, 99)
        assert int(proj.get(n2m + (1,) + st_idx)[1]) == 102
        mac_st = proj.get(n2m + (2,) + st_idx)[1]
        assert mac_st.tagSet == rfc1902.OctetString.tagSet and mac_st.asOctets() == bytes.fromhex("023000000099")
        ip_st = proj.get(n2m + (3,) + st_idx)[1]
        assert ip_st.tagSet == rfc1902.IpAddress.tagSet and ip_st.prettyPrint() == "10.10.20.99"
        assert int(proj.get(n2m + (4,) + st_idx)[1]) == 4  # static(4)

        # 3) ipNetToPhysicalTable (1.3.6.1.2.1.4.35.1)
        n2p = oid("1.3.6.1.2.1.4.35.1")
        dyn_pidx = (101, 1, 4, 192, 0, 2, 55)
        st_pidx = (102, 1, 4, 10, 10, 20, 99)
        assert proj.get(n2p + (4,) + dyn_pidx)[1].asOctets() == bytes.fromhex("023000000011")
        assert proj.get(n2p + (5,) + dyn_pidx)[1].tagSet == rfc1902.TimeTicks.tagSet
        assert int(proj.get(n2p + (6,) + dyn_pidx)[1]) == 3  # dynamic(3)
        assert int(proj.get(n2p + (7,) + dyn_pidx)[1]) == 1  # reachable(1)
        assert int(proj.get(n2p + (8,) + dyn_pidx)[1]) == 1  # active(1)
        assert proj.get(n2p + (4,) + st_pidx)[1].asOctets() == bytes.fromhex("023000000099")
        assert int(proj.get(n2p + (6,) + st_pidx)[1]) == 4  # static(4)

        # Verify strict lexicographical walk order across all 3 IP/ARP tables.
        walked_oids = []
        cursor = oid("1.3.6.1.2.1.4")
        while True:
            nxt_oid, nxt_val = proj.next(cursor)
            if nxt_val.tagSet == rfc1902.rfc1905.endOfMibView.tagSet if hasattr(rfc1902, "rfc1905") else nxt_oid == cursor:
                break
            if not nxt_oid[:7] == oid("1.3.6.1.2.1.4"):
                break
            assert nxt_oid > cursor
            walked_oids.append(nxt_oid)
            cursor = nxt_oid
        assert walked_oids == sorted(walked_oids)
        assert len(walked_oids) == 8 + 8 + 10  # 2 ipAddr*4 + 2 n2m*4 + 2 n2p*5

        # --- Live UDP SNMPv2c walk against listening SnmpAdapter ---
        await eng.execute("credential-save", {
            "label": "poll", "community": "lab-poll", "polling": {"enabled": True},
        })
        await eng.execute("snmp-settings", {"enabled": True, "host": "127.0.0.1", "port": port})
        await adapter.reconcile()
        assert adapter.listening, adapter.status()

        client = v2_client(port, "lab-poll")
        addr_rows = {str(r.oid): r.value.pythonize() async for r in client.walk(OID("1.3.6.1.2.1.4.20"))}
        assert addr_rows["1.3.6.1.2.1.4.20.1.2.10.10.20.1"] == 102
        assert addr_rows["1.3.6.1.2.1.4.20.1.2.192.0.2.1"] == 101

        n2m_rows = {str(r.oid): r.value.pythonize() async for r in client.walk(OID("1.3.6.1.2.1.4.22"))}
        assert n2m_rows["1.3.6.1.2.1.4.22.1.2.101.192.0.2.55"] == bytes.fromhex("023000000011")
        assert n2m_rows["1.3.6.1.2.1.4.22.1.4.101.192.0.2.55"] == 3
        assert n2m_rows["1.3.6.1.2.1.4.22.1.2.102.10.10.20.99"] == bytes.fromhex("023000000099")
        assert n2m_rows["1.3.6.1.2.1.4.22.1.4.102.10.10.20.99"] == 4

        n2p_rows = {str(r.oid): r.value.pythonize() async for r in client.walk(OID("1.3.6.1.2.1.4.35"))}
        assert n2p_rows["1.3.6.1.2.1.4.35.1.4.101.1.4.192.0.2.55"] == bytes.fromhex("023000000011")
        assert n2p_rows["1.3.6.1.2.1.4.35.1.6.101.1.4.192.0.2.55"] == 3
        assert n2p_rows["1.3.6.1.2.1.4.35.1.4.102.1.4.10.10.20.99"] == bytes.fromhex("023000000099")
        assert n2p_rows["1.3.6.1.2.1.4.35.1.6.102.1.4.10.10.20.99"] == 4
    finally:
        for ad in topo.adapters.values():
            ad.close()
        store.close()


# ---------------------------------------------------------------------------
# 4. Copy VLANs Across Switches
# ---------------------------------------------------------------------------


def test_copy_vlans_across_switches_and_on_create(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1-Src"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        # Configure source VLANs (with SVI IPs) + SNMP credential on SW1.
        assert switch_change(c, "/vlans", {"vid": 10, "name": "Users", "svi_ip": "10.10.10.1"}, "POST").status_code == 200
        assert switch_change(c, "/vlans", {"vid": 20, "name": "Servers", "svi_ip": "10.10.20.1"}, "POST").status_code == 200
        assert switch_change(c, "/snmp/credentials", {
            "label": "src-v2", "community": "src-comm", "polling": {"enabled": True},
        }, "POST").status_code == 200

        # Create SW2 with its own VLAN 10 (own SVI IP) and VLAN 30 assigned to a port.
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2-Dst", "port_count": 4}).status_code == 200
        p2 = _ports(c, "sw-2")
        assert switch_change(c, "/vlans", {"vid": 10, "name": "OldUsers", "svi_ip": "10.10.10.2"}, "POST", switch_id="sw-2").status_code == 200
        assert switch_change(c, "/vlans", {"vid": 30, "name": "LocalOnly", "svi_ip": "10.10.30.2"}, "POST", switch_id="sw-2").status_code == 200
        assert switch_change(c, f"/ports/{p2[0]}", {"pvid": 30, "admitted": [1, 30], "untagged": [30]}, "PATCH", switch_id="sw-2").status_code == 200

        # Standalone copy-settings with vlans=True.
        cp_only = switch_change(c, "/switches/sw-2/copy-settings", {
            "source_switch_id": "sw-1", "vlans": True,
        }, "POST", switch_id="sw-2")
        assert cp_only.status_code == 200, cp_only.text
        assert cp_only.json()["copied"] == {"snmp": False, "radius": False, "vlans": True}

        sw2 = c.get("/api/v1/switches/sw-2").json()
        assert {"1", "10", "20", "30"} == set(sw2["vlans"])
        # Preserves VLAN 1, destination port assignments, destination SVI IPs, and NEVER clones source SVI IPs!
        assert sw2["vlans"]["10"]["name"] == "Users"
        assert sw2["vlans"]["10"]["svi_ip"] == "10.10.10.2"
        assert sw2["vlans"]["20"]["name"] == "Servers"
        assert sw2["vlans"]["20"]["svi_ip"] is None
        assert sw2["vlans"]["30"]["svi_ip"] == "10.10.30.2"
        assert sw2["ports"][p2[0]]["pvid"] == 30
        assert sw2["credentials"] == {}

        # Combined copy-settings with vlans=True and snmp=True.
        cp_both = switch_change(c, "/switches/sw-2/copy-settings", {
            "source_switch_id": "sw-1", "vlans": True, "snmp": True,
        }, "POST", switch_id="sw-2")
        assert cp_both.status_code == 200, cp_both.text
        assert cp_both.json()["copied"] == {"snmp": True, "radius": False, "vlans": True}
        assert len(c.get("/api/v1/switches/sw-2").json()["credentials"]) == 1

        # Create SW3 with copy_vlans_from="sw-1": copies VLANs cleanly without cloning source SVI IPs.
        r3 = change(c, "/switches", {
            "id": "sw-3", "name": "SW3-New", "port_count": 4, "copy_vlans_from": "sw-1",
        })
        assert r3.status_code == 200, r3.text
        sw3_vlans = c.get("/api/v1/switches/sw-3").json()["vlans"]
        assert {"1", "10", "20"} == set(sw3_vlans)
        assert sw3_vlans["10"]["name"] == "Users" and sw3_vlans["10"]["svi_ip"] is None
        assert sw3_vlans["20"]["name"] == "Servers" and sw3_vlans["20"]["svi_ip"] is None


# ---------------------------------------------------------------------------
# 5. Inter-Switch Link VLAN/Trunk Mismatch Hints
# ---------------------------------------------------------------------------


def test_inter_switch_link_vlan_warning_hints(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4}).status_code == 200
        p1, p2 = _ports(c, "sw-1"), _ports(c, "sw-2")
        for sid in ("sw-1", "sw-2"):
            assert switch_change(c, "/vlans", {"vid": 20, "name": "Voice"}, "POST", switch_id=sid).status_code == 200

        lid = change(c, "/links", {
            "a_switch_id": "sw-1", "a_port_id": p1[3],
            "b_switch_id": "sw-2", "b_port_id": p2[3],
        }).json()["id"]

        def get_link():
            return next(l for l in c.get("/api/v1/topology").json()["links"] if l["id"] == lid)

        # 1) Matching link (both admit VLAN 1, native 1) -> quiet (vlan_warning is None).
        assert get_link()["vlan_warning"] is None

        # 2) Active endpoint on VLAN 20 when link only admits VLAN 1 -> untrunked_active_vlans.
        assert switch_change(c, f"/ports/{p1[0]}", {"pvid": 20, "admitted": [20], "untagged": [20]}, "PATCH").status_code == 200
        ep = change(c, "/endpoints", {"name": "Phone", "sources": [{"mac": "02:50:00:00:00:20"}]}).json()["id"]
        assert change(c, f"/endpoints/{ep}/attachment", {"port_id": p1[0]}, "PUT").status_code == 200
        w_active = get_link()["vlan_warning"]
        assert w_active is not None
        assert 20 in w_active["untrunked_active_vlans"]
        assert "20" in w_active["summary"] and w_active["details"]

        # 3) Asymmetry: A admits VLAN 20, B does not -> only_a_vlans reports 20.
        assert switch_change(c, f"/ports/{p1[3]}", {"pvid": 1, "admitted": [1, 20], "untagged": [1]}, "PATCH").status_code == 200
        w_asym = get_link()["vlan_warning"]
        assert w_asym is not None
        assert 20 in w_asym["only_a_vlans"]

        # 4) Native PVID mismatch: A native 1, B native 20 (both admit 1 and 20).
        assert switch_change(c, f"/ports/{p2[3]}", {"pvid": 20, "admitted": [1, 20], "untagged": [20]}, "PATCH", switch_id="sw-2").status_code == 200
        w_native = get_link()["vlan_warning"]
        assert w_native is not None
        assert w_native["native_mismatch"] == [1, 20]

        # 5) Fix B to match A (admit [1, 20], native 1) -> vlan_warning returns to None!
        assert switch_change(c, f"/ports/{p2[3]}", {"pvid": 1, "admitted": [1, 20], "untagged": [1]}, "PATCH", switch_id="sw-2").status_code == 200
        assert get_link()["vlan_warning"] is None


# ---------------------------------------------------------------------------
# 6. Per-Switch Shutdown & Power-On (Secondary Switch + Default Switch!)
# ---------------------------------------------------------------------------


async def test_secondary_switch_shutdown_and_power_on_full_lifecycle():
    store = Store(":memory:", Fernet.generate_key())
    cfg1 = initial_configuration(4)
    cfg1.paused = True
    cfg1.switch.name = "SW1-Root"
    cfg1.switch.base_mac = "02:60:00:00:00:01"
    cfg1.switch.management_ip = "192.0.2.1"
    cfg1.switch.identity.sys_object_id = "1.3.6.1.4.1.99999.1"
    topo = Topology(store, initial_config=cfg1)
    eng1 = topo.get_engine("sw-1")
    ad1 = topo.get_adapter("sw-1")
    try:
        port2 = free_udp_port()
        await topo.create_switch({
            "id": "sw-2", "name": "SW2-Edge", "port_count": 4,
            "base_mac": "02:60:00:00:00:02", "management_ip": "192.0.2.2",
            "sys_object_id": "1.3.6.1.4.1.99999.2",
            "snmp_host": "127.0.0.1", "snmp_port": port2, "snmp_enabled": True,
        })
        await topo.create_switch({
            "id": "sw-3", "name": "SW3-Peer", "port_count": 4,
            "base_mac": "02:60:00:00:00:03", "management_ip": "192.0.2.3",
        })
        eng2, ad2 = topo.engines["sw-2"], topo.adapters["sw-2"]
        eng3 = topo.engines["sw-3"]

        # Enable SNMPv2c polling on SW2 and save startup config on SW2.
        await topo.execute_mutation("sw-2", "credential-save", {
            "label": "poll", "community": "lab-poll", "polling": {"enabled": True},
        })
        await topo.execute_mutation("sw-2", "save-startup", {})
        await ad2.reconcile()
        assert ad2.listening, ad2.status()
        boots_before = ad2.boots
        boot_start_before = eng2.state.boot_start

        # Make an unsaved runtime edit on SW2 to verify power-on restores startup config.
        await topo.execute_mutation("sw-2", "switch-edit", {"location": "UnsavedTempLocation"})
        assert eng2.state.cfg.switch.location == "UnsavedTempLocation"

        # Ring topology: SW1 -- SW2 -- SW3 -- SW1 (STP blocks one link; SW1 is root).
        p1, p2, p3 = (list(topo.engines[s].state.cfg.ports) for s in ("sw-1", "sw-2", "sw-3"))
        l12 = (await topo.create_link({"a_switch_id": "sw-1", "a_port_id": p1[0], "b_switch_id": "sw-2", "b_port_id": p2[0]}))["id"]
        l23 = (await topo.create_link({"a_switch_id": "sw-2", "a_port_id": p2[1], "b_switch_id": "sw-3", "b_port_id": p3[0]}))["id"]
        l13 = (await topo.create_link({"a_switch_id": "sw-1", "a_port_id": p1[1], "b_switch_id": "sw-3", "b_port_id": p3[1]}))["id"]

        # Attach endpoint on SW2 targeting SW1 management IP so SW1 learns peer FDB & ARP via SW2 link.
        ep = (await topo.execute_mutation("sw-2", "endpoint-create", {
            "name": "SW2Host",
            "sources": [{"mac": "02:60:00:00:00:99", "ip_address": "10.10.1.99", "target_ip": "192.0.2.1", "initial_delay_ms": 1000, "interval_ms": 5000}],
        }))["id"]
        await topo.execute_mutation("sw-2", "attach", {"id": ep, "port_id": p2[2]})
        await topo.execute_clock("advance", {"duration_ms": 1000})

        assert any(r["ip_address"] == "10.10.1.99" for r in eng1.arp_snapshot())
        assert any(n["sys_name"] == "SW2-Edge" for n in eng1.lldp_snapshot())
        # Verify SW2 responds to live SNMP poll before shutdown.
        c2 = v2_client(port2, "lab-poll")
        assert (await c2.get(OID("1.3.6.1.2.1.1.5.0"))).pythonize() == b"SW2-Edge"

        # Enable SNMP trap target on SW1 so linkDown trap is queued when SW2 shuts down.
        await topo.execute_mutation("sw-1", "credential-save", {
            "label": "trap-cred", "community": "lab-trap", "polling": {"enabled": True},
        })
        cid1 = next(iter(eng1.state.cfg.credentials))
        await topo.execute_mutation("sw-1", "snmp-settings", {"enabled": True, "host": "127.0.0.1", "port": free_udp_port()})
        await topo.execute_mutation("sw-1", "target-save", {
            "address": "127.0.0.1", "port": free_udp_port(), "credential_id": cid1, "types": ["linkDown", "linkUp"],
        })

        # --- Shut down SW2 ---
        res_down = await topo.shutdown_switch("sw-2")
        assert res_down["powered_on"] is False
        assert eng2.state.cfg.switch.powered_on is False
        assert ad2.listening is False
        assert ad2.status()["listener_ready"] is False
        assert ad2.status()["reason"] == "powered_off"

        # Live SNMP poll to SW2 fails (socket closed -> ConnectionRefusedError or SnmpTimeout).
        with pytest.raises((SnmpTimeout, ConnectionRefusedError)):
            await v2_client(port2, "lab-poll", timeout=0.35, retries=1).get(OID("1.3.6.1.2.1.1.5.0"))

        # Reboot while powered off is rejected with 409.
        from switchlab.common import CommandError
        with pytest.raises(CommandError) as exc:
            await topo.reboot_switch("sw-2")
        assert exc.value.status == 409

        # Neighbor SW1 immediately sees link down, queues linkDown, drops LLDP, flushes peer FDB & ARP.
        assert eng1.state.up(p1[0]) is False
        assert not any(n["sys_name"] == "SW2-Edge" for n in eng1.lldp_snapshot())
        assert not any(r["ip_address"] == "10.10.1.99" for r in eng1.arp_snapshot())
        assert not any(r["mac"] == "02:60:00:00:00:99" for r in eng1.state.fdb.values())
        assert any(ev["kind"] == "linkDown" and ev.get("port_id") == p1[0] for ev in eng1.state.events)
        assert any(o["event"]["kind"] == "linkDown" and o["event"].get("port_id") == p1[0] for o in eng1.state.outbox)

        # Ring backup link SW1 -- SW3 is forwarding after STP reconvergence.
        assert topo.link_snapshot(l12)["operational_up"] is False
        assert topo.link_snapshot(l23)["operational_up"] is False
        assert topo.link_snapshot(l13)["stp_state"] == "forwarding"

        # --- Power SW2 back ON ---
        res_up = await topo.power_on_switch("sw-2")
        assert res_up["powered_on"] is True
        assert eng2.state.cfg.switch.powered_on is True
        # Startup config restored (unsaved location gone).
        assert eng2.state.cfg.switch.location == ""
        # snmpEngineBoots bumped, sysUpTime reset, SNMP listener restarted and responds again!
        assert ad2.boots == boots_before + 1
        assert ad2.listening is True
        assert (await c2.get(OID("1.3.6.1.2.1.1.5.0"))).pythonize() == b"SW2-Edge"
        assert eng2.state.boot_start > boot_start_before
        assert eng2.state.uptime() < 1000
        # Neighbor links, linkUp event, LLDP, and STP restored.
        assert eng1.state.up(p1[0]) is True
        assert any(ev["kind"] == "linkUp" and ev.get("port_id") == p1[0] for ev in eng1.state.events)
        assert any(n["sys_name"] == "SW2-Edge" for n in eng1.lldp_snapshot())
        assert topo.link_snapshot(l12)["stp_state"] == "forwarding"
    finally:
        for ad in topo.adapters.values():
            ad.close()
        store.close()


async def test_shutting_down_default_switch_keeps_peers_running_and_snmp_alive():
    store = Store(":memory:", Fernet.generate_key())
    cfg1 = initial_configuration(4)
    cfg1.paused = True
    cfg1.switch.name = "SW1-Default"
    cfg1.switch.identity.sys_object_id = "1.3.6.1.4.1.99999.1"
    topo = Topology(store, initial_config=cfg1)
    eng1 = topo.get_engine("sw-1")
    ad1 = topo.get_adapter("sw-1")
    try:
        port2 = free_udp_port()
        await topo.create_switch({
            "id": "sw-2", "name": "SW2", "port_count": 4,
            "management_ip": "192.0.2.20",
            "sys_object_id": "1.3.6.1.4.1.99999.2",
            "snmp_host": "127.0.0.1", "snmp_port": port2, "snmp_enabled": True,
        })
        await topo.create_switch({"id": "sw-3", "name": "SW3", "port_count": 4})
        eng2, ad2 = topo.engines["sw-2"], topo.adapters["sw-2"]
        eng3 = topo.engines["sw-3"]

        await topo.execute_mutation("sw-2", "credential-save", {
            "label": "poll", "community": "lab-poll", "polling": {"enabled": True},
        })
        await ad2.reconcile()
        assert ad2.listening, ad2.status()

        p2, p3 = list(eng2.state.cfg.ports), list(eng3.state.cfg.ports)
        await topo.create_link({"a_switch_id": "sw-2", "a_port_id": p2[0], "b_switch_id": "sw-3", "b_port_id": p3[0]})

        # Endpoint on SW3 targeting SW2 management IP.
        ep = (await topo.execute_mutation("sw-3", "endpoint-create", {
            "name": "PeerHost",
            "sources": [{"mac": "02:61:00:00:00:33", "ip_address": "10.10.1.33", "target_ip": "192.0.2.20", "initial_delay_ms": 1000, "interval_ms": 5000}],
        }))["id"]
        await topo.execute_mutation("sw-3", "attach", {"id": ep, "port_id": p3[1]})

        # Shut down the first seeded switch (sw-1)!
        await topo.shutdown_switch("sw-1")
        assert eng1.state.cfg.switch.powered_on is False
        assert ad1.listening is False

        # Lab-level clock advance STILL advances simulation time and runs sw-2 & sw-3 traffic + FDB + ARP!
        adv = await topo.execute_clock("advance", {"duration_ms": 1000})
        assert adv["simulation_ms"] == 1000
        assert eng2.state.sim_ms == 1000
        assert eng3.state.sim_ms == 1000
        assert any(r["mac"] == "02:61:00:00:00:33" for r in eng2.state.fdb.values())
        assert any(r["ip_address"] == "10.10.1.33" for r in eng2.arp_snapshot())

        # SW2 still answers live SNMP polls normally (including its new ARP entry!).
        c2 = v2_client(port2, "lab-poll")
        assert (await c2.get(OID("1.3.6.1.2.1.1.5.0"))).pythonize() == b"SW2"
        n2m_rows = {str(r.oid): r.value.pythonize() async for r in c2.walk(OID("1.3.6.1.2.1.4.22"))}
        assert n2m_rows["1.3.6.1.2.1.4.22.1.2.101.10.10.1.33"] == bytes.fromhex("026100000033")

        # Advance more while sw-1 is off, then power sw-1 back ON -> clock continuity preserved!
        await topo.execute_clock("advance", {"duration_ms": 4000})
        assert eng2.state.sim_ms == 5000
        await topo.power_on_switch("sw-1")
        assert eng1.state.cfg.switch.powered_on is True
        assert eng1.state.sim_ms == 5000
    finally:
        for ad in topo.adapters.values():
            ad.close()
        store.close()


def test_http_api_shutdown_reboot_409_power_on_and_default_clock_advance(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {"id": "sw-2", "name": "SW2", "port_count": 4}).status_code == 200
        assert change(c, "/switches", {"id": "sw-3", "name": "SW3", "port_count": 4}).status_code == 200
        p2, p3 = _ports(c, "sw-2"), _ports(c, "sw-3")
        assert change(c, "/links", {"a_switch_id": "sw-2", "a_port_id": p2[0], "b_switch_id": "sw-3", "b_port_id": p3[0]}).status_code == 200

        # Shut down sw-1 via HTTP API -> reboot returns 409, double-shutdown returns 409.
        assert change(c, "/switches/sw-1/shutdown", {}).status_code == 200
        assert c.get("/api/v1/switches/sw-1").json()["powered_on"] is False
        assert c.get("/api/v1/switches/sw-1").json()["snmp_status"]["reason"] == "powered_off"
        assert change(c, "/switches/sw-1/reboot", {}).status_code == 409
        assert change(c, "/switches/sw-1/shutdown", {}).status_code == 409

        # Clock advance via /api/v1/clock/advance STILL advances sw-2 and sw-3 while sw-1 is OFF!
        ep = switch_change(c, "/endpoints", {
            "name": "ActivePeer",
            "sources": [{"mac": "02:62:00:00:00:01", "initial_delay_ms": 1000, "interval_ms": 5000}],
        }, "POST", switch_id="sw-2").json()["id"]
        assert switch_change(c, f"/endpoints/{ep}/attachment", {"port_id": p2[1]}, "PUT", switch_id="sw-2").status_code == 200
        adv = change(c, "/clock/advance", {"duration_ms": 1000})
        assert adv.status_code == 200, adv.text
        assert adv.json()["simulation_ms"] == 1000
        assert (1, "02:62:00:00:00:01") in _fdb_macs(c, "sw-3")

        # Power sw-1 back on via HTTP API -> clock continuity preserved.
        assert change(c, "/switches/sw-1/power-on", {}).status_code == 200
        assert c.get("/api/v1/switches/sw-1").json()["powered_on"] is True
        assert c.get("/api/v1/switches/sw-1").json()["simulation_ms"] == 1000
        assert change(c, "/switches/sw-1/power-on", {}).status_code == 409
