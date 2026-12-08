"""Advanced per-port LLDP configuration, IEEE 802.1AB / 802.1 / 802.3 MIB projections,
legacy DB upgrade compatibility, API validation, coupled peer exchange, and trap delivery."""
import asyncio
import copy
import ipaddress
import shutil
import socket

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from pysnmp.proto import rfc1905

from switchlab.api import create_app
from switchlab.mib import LLDP, LLDP_DOT1, LLDP_DOT3, Projection
from switchlab.models import (
    LldpTxTlvs,
    Port,
    initial_configuration,
    port_mac,
    resolve_lldp_port_desc,
    resolve_lldp_port_id,
)
from switchlab.storage import Store, compose_configuration, split_configuration
from switchlab.topology import Topology
from test_api import change, sign_in
from test_topology import free_udp_port_on, switch_change


def _two_switch_pair(store):
    cfg = initial_configuration(4)
    cfg.paused = True
    cfg.switch.name = "SW-A"
    cfg.switch.base_mac = "02:00:00:00:01:00"
    cfg.switch.management_ip = "192.0.2.10"
    cfg.switch.identity.sys_descr = "Switch A Simulator"
    app = create_app(store, cfg)
    return app


def test_port_lldp_defaults_and_legacy_db_upgrades(tmp_path):
    default_port = Port(bridge_port=1, if_index=101, name="Ethernet1")
    assert default_port.lldp_mode == "txAndRx"
    assert default_port.lldp_notification_enable is False
    assert default_port.lldp_port_id_subtype == "interfaceName"
    assert default_port.lldp_port_id_override is None
    assert default_port.lldp_port_desc_override is None
    assert default_port.lldp_tx_tlvs == LldpTxTlvs(
        port_desc=True,
        sys_name=True,
        sys_desc=True,
        sys_cap=True,
        mgmt_addr=True,
        port_vlan=False,
        vlan_name=False,
        max_frame_size=False,
    )

    # Pre-advanced-LLDP split DB: keeps existing lldp_mode while omitting all new lldp_* keys.
    cfg = initial_configuration(2)
    cfg.paused = True
    first_pid = next(iter(cfg.ports))
    cfg.ports[first_pid].lldp_mode = "txOnly"
    lab, startup = split_configuration(cfg)
    new_keys = (
        "lldp_notification_enable",
        "lldp_port_id_subtype",
        "lldp_port_id_override",
        "lldp_port_desc_override",
        "lldp_tx_tlvs",
    )
    for policy in startup["ports"].values():
        for k in new_keys:
            policy.pop(k)

    store = Store(str(tmp_path / "upgrade.db"), Fernet.generate_key())
    try:
        with store.transaction():
            store.put("configuration_format", 2)
            store.put("lab_configuration", lab)
            store.put("startup_configuration", startup)
            store.put("startup_revision", 1)
            store.put("configuration_revision", 1)
            store.put("revision", 1)
        loaded = store.load()
        assert loaded.ports[first_pid].lldp_mode == "txOnly"
        for port in loaded.ports.values():
            assert port.lldp_notification_enable is False
            assert port.lldp_port_id_subtype == "interfaceName"
            assert port.lldp_port_id_override is None
            assert port.lldp_port_desc_override is None
            assert port.lldp_tx_tlvs.port_desc is True
            assert port.lldp_tx_tlvs.mgmt_addr is True
            assert port.lldp_tx_tlvs.port_vlan is False
            assert port.lldp_tx_tlvs.vlan_name is False
            assert port.lldp_tx_tlvs.max_frame_size is False

        # Re-open app, reboot, and confirm startup reload remains clean.
        with TestClient(create_app(store)) as c:
            sign_in(c, store)
            assert change(c, "/switch/reboot", {}).status_code == 200
            st = c.get("/api/v1/state").json()
            assert st["ports"][first_pid]["lldp_mode"] == "txOnly"
            assert st["ports"][first_pid]["lldp_port_id_subtype"] == "interfaceName"
            assert st["ports"][first_pid]["lldp_tx_tlvs"]["sys_name"] is True
            assert st["ports"][first_pid]["lldp_tx_tlvs"]["max_frame_size"] is False

        # Pre-topology DB omitting lldp_mode as well still loads cleanly.
        legacy_startup = copy.deepcopy(startup)
        for policy in legacy_startup["ports"].values():
            policy.pop("lldp_mode")
        legacy_loaded = compose_configuration(lab, legacy_startup)
        assert all(p.lldp_mode == "txAndRx" for p in legacy_loaded.ports.values())

        # Corrupt stored record with a truncated lldp_tx_tlvs dict is still rejected strictly.
        corrupt_startup = copy.deepcopy(startup)
        corrupt_startup["ports"][first_pid]["lldp_tx_tlvs"] = {"port_desc": True}
        with pytest.raises(ValueError, match="Invalid stored configuration"):
            compose_configuration(lab, corrupt_startup)
    finally:
        store.close()


def test_api_validation_and_persistence_roundtrip(store):
    cfg = initial_configuration(3)
    cfg.paused = True
    cfg.switch.management_ip = "192.0.2.1"
    with TestClient(create_app(store, cfg)) as c:
        sign_in(c, store)
        pids = list(c.get("/api/v1/state").json()["ports"])
        pid = pids[0]

        invalid_patches = [
            {"lldp_mode": "invalid"},
            {"lldp_port_id_subtype": "unknownSubtype"},
            {"lldp_tx_tlvs": {"bogus_tlv": True}},
            {"lldp_tx_tlvs": {"sys_name": None}},
            {"lldp_tx_tlvs": None},
            {"lldp_port_id_subtype": "macAddress", "lldp_port_id_override": "not-a-mac"},
            {"lldp_port_id_subtype": "macAddress", "lldp_port_id_override": "01:00:5e:00:00:01"},
            {"lldp_port_id_subtype": "macAddress", "lldp_port_id_override": "00:00:00:00:00:00"},
            {"lldp_port_id_subtype": "networkAddress", "lldp_port_id_override": "not-an-ip"},
            {"lldp_port_id_subtype": "networkAddress", "lldp_port_id_override": "0.0.0.0"},
            {"lldp_port_id_subtype": "networkAddress", "lldp_port_id_override": "::"},
            {"lldp_port_id_subtype": "networkAddress", "lldp_port_id_override": "224.0.0.1"},
            {"lldp_port_id_subtype": "networkAddress", "lldp_port_id_override": "255.255.255.255"},
            {"lldp_port_id_subtype": "networkAddress", "lldp_port_id_override": "fe80::1%eth0"},
            {"lldp_port_id_subtype": "local", "lldp_port_id_override": "x" * 256},
            {"lldp_port_id_subtype": "local", "lldp_port_id_override": "\u00e9" * 128},  # 256 UTF-8 octets
            {"lldp_port_id_subtype": "local", "lldp_port_id_override": "bad\nvalue"},
            {"lldp_port_id_subtype": "local", "lldp_port_id_override": "bad\x00value"},
            {"lldp_port_desc_override": "d" * 256},
            {"lldp_port_desc_override": "bad\rdesc"},
        ]
        for bad in invalid_patches:
            resp = change(c, f"/ports/{pid}", bad, "PATCH")
            assert resp.status_code == 422, f"Expected 422 for {bad!r}, got {resp.status_code}: {resp.text}"

        # Bulk endpoint rejects per-port unique overrides.
        for key in ("lldp_port_id_override", "lldp_port_desc_override"):
            resp = change(c, "/ports/bulk", {"port_ids": pids[:2], key: "dup"})
            assert resp.status_code == 422

        # Valid MAC normalization + partial TLV merge preserves sibling flags.
        assert change(c, f"/ports/{pid}", {
            "lldp_port_id_subtype": "macAddress",
            "lldp_port_id_override": "02AA.BBCC.DDEE",
            "lldp_port_desc_override": "Uplink to core",
            "lldp_notification_enable": True,
            "lldp_tx_tlvs": {"port_vlan": True, "sys_desc": False},
        }, "PATCH").status_code == 200
        port_data = c.get(f"/api/v1/ports/{pid}").json()["data"]
        assert port_data["lldp_port_id_override"] == "02:aa:bb:cc:dd:ee"
        assert port_data["lldp_port_desc_override"] == "Uplink to core"
        assert port_data["lldp_notification_enable"] is True
        assert port_data["lldp_tx_tlvs"] == {
            "port_desc": True,
            "sys_name": True,
            "sys_desc": False,
            "sys_cap": True,
            "mgmt_addr": True,
            "port_vlan": True,
            "vlan_name": False,
            "max_frame_size": False,
        }

        # Switching subtype without clearing an incompatible override returns 422.
        assert change(c, f"/ports/{pid}", {"lldp_port_id_subtype": "networkAddress"}, "PATCH").status_code == 422

        # Atomic bulk subtype change fails completely when one target holds an incompatible override.
        assert change(c, "/ports/bulk", {
            "port_ids": pids[:2],
            "lldp_port_id_subtype": "networkAddress",
        }).status_code == 422
        assert c.get(f"/api/v1/ports/{pids[1]}").json()["data"]["lldp_port_id_subtype"] == "interfaceName"

        # Save startup, make an unsaved mutation, reboot -> restores saved advanced LLDP config.
        assert change(c, "/switch/save", {}).status_code == 200
        assert change(c, f"/ports/{pid}", {
            "lldp_port_id_override": "",
            "lldp_port_desc_override": None,
            "lldp_port_id_subtype": "networkAddress",
            "lldp_tx_tlvs": {"max_frame_size": True},
        }, "PATCH").status_code == 200
        assert c.get(f"/api/v1/ports/{pid}").json()["data"]["lldp_port_id_override"] is None
        assert change(c, "/switch/reboot", {}).status_code == 200
        restored = c.get(f"/api/v1/ports/{pid}").json()["data"]
        assert restored["lldp_port_id_subtype"] == "macAddress"
        assert restored["lldp_port_id_override"] == "02:aa:bb:cc:dd:ee"
        assert restored["lldp_port_desc_override"] == "Uplink to core"
        assert restored["lldp_notification_enable"] is True
        assert restored["lldp_tx_tlvs"]["port_vlan"] is True
        assert restored["lldp_tx_tlvs"]["max_frame_size"] is False

        # IPv6 override normalization and bulk TLV/subtype update on clean ports.
        assert change(c, f"/ports/{pids[2]}", {
            "lldp_port_id_subtype": "networkAddress",
            "lldp_port_id_override": "2001:0db8::0001",
        }, "PATCH").status_code == 200
        assert c.get(f"/api/v1/ports/{pids[2]}").json()["data"]["lldp_port_id_override"] == "2001:db8::1"

        assert change(c, "/ports/bulk", {
            "port_ids": pids[1:],
            "lldp_mode": "txOnly",
            "lldp_notification_enable": True,
            "lldp_port_id_subtype": "local",
            "lldp_tx_tlvs": {"vlan_name": True, "max_frame_size": True},
        }).status_code == 200
        for p_id in pids[1:]:
            pd = c.get(f"/api/v1/ports/{p_id}").json()["data"]
            assert pd["lldp_mode"] == "txOnly"
            assert pd["lldp_notification_enable"] is True
            assert pd["lldp_port_id_subtype"] == "local"
            assert pd["lldp_tx_tlvs"]["vlan_name"] is True
            assert pd["lldp_tx_tlvs"]["max_frame_size"] is True
            assert pd["lldp_tx_tlvs"]["port_desc"] is True

        # v2 scenario export/import preserves advanced LLDP settings and accepts legacy v2 without them.
        exported_v2 = c.get("/api/v1/scenarios/export").json()
        assert exported_v2["schema_version"] == 2
        assert exported_v2["switches"]["sw-1"]["ports"][pid]["lldp_port_id_override"] == "02:aa:bb:cc:dd:ee"
        legacy_v2 = copy.deepcopy(exported_v2)
        for p_entry in legacy_v2["switches"]["sw-1"]["ports"].values():
            for k in (
                "lldp_notification_enable",
                "lldp_port_id_subtype",
                "lldp_port_id_override",
                "lldp_port_desc_override",
                "lldp_tx_tlvs",
            ):
                p_entry.pop(k, None)
        assert change(c, "/scenarios/import", {"scenario": legacy_v2}).status_code == 200
        assert c.get(f"/api/v1/ports/{pid}").json()["data"]["lldp_port_id_subtype"] == "interfaceName"
        assert change(c, "/scenarios/import", {"scenario": exported_v2}).status_code == 200
        assert c.get(f"/api/v1/ports/{pid}").json()["data"]["lldp_port_id_override"] == "02:aa:bb:cc:dd:ee"

        # Engine v1 single-switch export/import also preserves and defaults advanced LLDP fields.
        eng = c.app.state.topology.get_engine("sw-1")
        exported_v1 = eng.export()
        assert exported_v1["schema_version"] == 1
        assert exported_v1["ports"][pid]["lldp_port_id_override"] == "02:aa:bb:cc:dd:ee"
        legacy_v1 = copy.deepcopy(exported_v1)
        for p_entry in legacy_v1["ports"].values():
            for k in (
                "lldp_notification_enable",
                "lldp_port_id_subtype",
                "lldp_port_id_override",
                "lldp_port_desc_override",
                "lldp_tx_tlvs",
            ):
                p_entry.pop(k, None)
        asyncio.run(eng.execute("import", legacy_v1))
        assert eng.state.cfg.ports[pid].lldp_port_id_subtype == "interfaceName"
        asyncio.run(eng.execute("import", exported_v1))
        assert eng.state.cfg.ports[pid].lldp_port_id_override == "02:aa:bb:cc:dd:ee"


def test_network_address_fallback_and_utf8_truncation():
    cfg = initial_configuration(1)
    port = next(iter(cfg.ports.values()))
    port.lldp_port_id_subtype = "networkAddress"

    # 1. Explicit management_ip wins.
    cfg.switch.management_ip = "192.0.2.5"
    cfg.snmp.host = "198.51.100.9"
    code, raw, display = resolve_lldp_port_id(cfg, port)
    assert code == 4 and display == "192.0.2.5" and raw == b"\x01" + ipaddress.IPv4Address("192.0.2.5").packed

    # 2. Specific IPv4 snmp.host next.
    cfg.switch.management_ip = None
    code, raw, display = resolve_lldp_port_id(cfg, port)
    assert code == 4 and display == "198.51.100.9" and raw == b"\x01" + ipaddress.IPv4Address("198.51.100.9").packed

    # 3. Specific IPv6 snmp.host next.
    cfg.snmp.host = "2001:db8::42"
    code, raw, display = resolve_lldp_port_id(cfg, port)
    assert code == 4 and display == "2001:db8::42" and raw == b"\x02" + ipaddress.IPv6Address("2001:db8::42").packed

    # 4. SVI IP fallback when snmp.host is unspecified.
    cfg.snmp.host = "0.0.0.0"
    cfg.vlans[1].svi_ip = "203.0.113.1"
    code, raw, display = resolve_lldp_port_id(cfg, port)
    assert code == 4 and display == "203.0.113.1" and raw == b"\x01" + ipaddress.IPv4Address("203.0.113.1").packed

    # 5. Zero address fallback when unaddressed.
    cfg.vlans[1].svi_ip = None
    code, raw, display = resolve_lldp_port_id(cfg, port)
    assert code == 4 and display == "0.0.0.0" and raw == b"\x01\x00\x00\x00\x00"

    # agentCircuitId truncates cleanly on a UTF-8 boundary <= 255 bytes.
    cfg.switch.name = "\u00e9" * 100  # 200 UTF-8 bytes
    port.name = "\u00e9" * 50        # 100 UTF-8 bytes
    port.lldp_port_id_subtype = "agentCircuitId"
    code, raw, display = resolve_lldp_port_id(cfg, port)
    assert code == 6 and len(raw) <= 255 and raw.decode("utf-8") == display

    # Port description override -> alias -> name precedence.
    port.name = "Ethernet1"
    port.alias = ""
    assert resolve_lldp_port_desc(port) == "Ethernet1"
    port.alias = "Edge Port"
    assert resolve_lldp_port_desc(port) == "Edge Port"
    port.lldp_port_desc_override = "Custom LLDP Desc"
    assert resolve_lldp_port_desc(port) == "Custom LLDP Desc"


def test_topology_exchange_all_tlvs_and_port_id_subtypes(store):
    with TestClient(_two_switch_pair(store)) as c:
        sign_in(c, store)
        assert change(c, "/switches", {
            "id": "sw-b",
            "name": "SW-B",
            "port_count": 10,
            "base_mac": "02:00:00:00:02:00",
            "management_ip": "192.0.2.20",
        }).status_code == 200
        assert switch_change(c, "/vlans", {"vid": 10, "name": "Users"}, "POST", switch_id="sw-b").status_code == 200
        assert switch_change(c, "/vlans", {"vid": 20, "name": ""}, "POST", switch_id="sw-b").status_code == 200
        assert switch_change(c, "/vlans", {"vid": 30, "name": "Blocked"}, "POST", switch_id="sw-b").status_code == 200

        pa = list(c.get("/api/v1/switches/sw-1").json()["ports"])
        pb = list(c.get("/api/v1/switches/sw-b").json()["ports"])
        assert switch_change(c, f"/ports/{pb[0]}", {
            "alias": "Core-Link",
            "pvid": 10,
            "admitted": [1, 10, 20],
            "untagged": [10],
            "forbidden": [30],
            "mtu": 9000,
        }, "PATCH", switch_id="sw-b").status_code == 200

        assert change(c, "/links", {
            "a_switch_id": "sw-1", "a_port_id": pa[0],
            "b_switch_id": "sw-b", "b_port_id": pb[0],
        }).status_code == 200

        topo = c.app.state.topology
        eng_a = topo.get_engine("sw-1")
        eng_b = topo.get_engine("sw-b")

        def proj_a():
            return Projection(eng_a.state, ["1"])

        def proj_b():
            return Projection(eng_b.state, ["1"])

        # Default config on SW-B port 1: basic+mgmt enabled (0xf0), ext disabled.
        mb = proj_b()
        assert int(mb.get(LLDP + (1, 1, 6, 1, 2, 1))[1]) == 3  # txAndRx
        assert int(mb.get(LLDP + (1, 1, 6, 1, 3, 1))[1]) == 2  # notification false
        assert mb.get(LLDP + (1, 1, 6, 1, 4, 1))[1].asOctets() == b"\xf0"
        # 10 ports -> 2-octet LldpPortList (ports 1..8 = 0xff, ports 9..10 = 0xc0).
        man_idx = (1, 4, 192, 0, 2, 20)
        assert mb.get(LLDP + (1, 1, 7, 1, 1) + man_idx)[1].asOctets() == b"\xff\xc0"
        assert int(mb.get(LLDP_DOT1 + (1, 1, 1, 1, 1, 1))[1]) == 2
        assert int(mb.get(LLDP_DOT1 + (1, 1, 2, 1, 1, 1, 10))[1]) == 2
        assert mb.get(LLDP_DOT1 + (1, 1, 2, 1, 1, 1, 30))[1].tagSet == rfc1905.noSuchInstance.tagSet
        assert int(mb.get(LLDP_DOT1 + (1, 2, 1, 1, 1, 1))[1]) == 10
        assert mb.get(LLDP_DOT1 + (1, 2, 3, 1, 2, 1, 10))[1].asOctets() == b"Users"
        assert mb.get(LLDP_DOT1 + (1, 2, 3, 1, 2, 1, 20))[1].asOctets() == b"VLAN0020"
        assert mb.get(LLDP_DOT3 + (1, 1, 1, 1, 1, 1))[1].asOctets() == b"\x00"
        assert int(mb.get(LLDP_DOT3 + (1, 2, 4, 1, 1, 1))[1]) == 9018

        # Default received neighbor on SW-A: basic+mgmt present, 802.1/802.3 remote rows omitted.
        ma = proj_a()
        assert ma.get(LLDP + (1, 4, 1, 1, 8, 0, 1, 1))[1].asOctets() == b"Core-Link"
        assert ma.get(LLDP + (1, 4, 1, 1, 9, 0, 1, 1))[1].asOctets() == b"SW-B"
        assert ma.get(LLDP + (1, 4, 1, 1, 10, 0, 1, 1))[1].asOctets() != b""
        assert ma.get(LLDP + (1, 4, 1, 1, 11, 0, 1, 1))[1].asOctets() == b"\x20"
        assert ma.get(LLDP + (1, 4, 1, 1, 12, 0, 1, 1))[1].asOctets() == b"\x20"
        assert int(ma.get(LLDP + (1, 4, 2, 1, 3, 0, 1, 1) + man_idx)[1]) == 1
        assert ma.get(LLDP_DOT1 + (1, 3, 1, 1, 1, 0, 1, 1))[1].tagSet == rfc1905.noSuchInstance.tagSet
        assert ma.get(LLDP_DOT1 + (1, 3, 3, 1, 2, 0, 1, 1, 10))[1].tagSet == rfc1905.noSuchInstance.tagSet
        assert ma.get(LLDP_DOT3 + (1, 3, 4, 1, 1, 0, 1, 1))[1].tagSet == rfc1905.noSuchInstance.tagSet

        initial_inserts = eng_a.state.lldp_stats["inserts"]
        initial_deletes = eng_a.state.lldp_stats["deletes"]

        # Toggle each basic TLV off individually and verify exact BITS + peer lldpRemTable omission.
        basic_checks = [
            ("port_desc", b"\x70", 8, b""),
            ("sys_name", b"\xb0", 9, b""),
            ("sys_desc", b"\xd0", 10, b""),
            ("sys_cap", b"\xe0", 11, b"\x00"),
        ]
        for key, expected_bits, rem_col, empty_wire in basic_checks:
            assert switch_change(c, f"/ports/{pb[0]}", {"lldp_tx_tlvs": {key: False}}, "PATCH", switch_id="sw-b").status_code == 200
            assert proj_b().get(LLDP + (1, 1, 6, 1, 4, 1))[1].asOctets() == expected_bits
            ma = proj_a()
            assert ma.get(LLDP + (1, 4, 1, 1, rem_col, 0, 1, 1))[1].asOctets() == empty_wire
            if key == "sys_cap":
                assert ma.get(LLDP + (1, 4, 1, 1, 12, 0, 1, 1))[1].asOctets() == b"\x00"
                assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"][0]["sys_cap_enabled"] == []
            assert switch_change(c, f"/ports/{pb[0]}", {"lldp_tx_tlvs": {key: True}}, "PATCH", switch_id="sw-b").status_code == 200

        # Toggle management address TLV off -> port 1 bit cleared (0x7f 0xc0) and remote row omitted.
        assert switch_change(c, f"/ports/{pb[0]}", {"lldp_tx_tlvs": {"mgmt_addr": False}}, "PATCH", switch_id="sw-b").status_code == 200
        assert proj_b().get(LLDP + (1, 1, 7, 1, 1) + man_idx)[1].asOctets() == b"\x7f\xc0"
        assert proj_a().get(LLDP + (1, 4, 2, 1, 3, 0, 1, 1) + man_idx)[1].tagSet == rfc1905.noSuchInstance.tagSet
        assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"][0]["management_ip"] is None
        assert switch_change(c, f"/ports/{pb[0]}", {"lldp_tx_tlvs": {"mgmt_addr": True}}, "PATCH", switch_id="sw-b").status_code == 200

        # Also test port 9 bit in second byte of LldpPortList.
        assert switch_change(c, f"/ports/{pb[8]}", {"lldp_tx_tlvs": {"mgmt_addr": False}}, "PATCH", switch_id="sw-b").status_code == 200
        assert proj_b().get(LLDP + (1, 1, 7, 1, 1) + man_idx)[1].asOctets() == b"\xff\x40"

        # Enable 802.1 port_vlan, 802.1 vlan_name, and 802.3 max_frame_size individually.
        assert switch_change(c, f"/ports/{pb[0]}", {"lldp_tx_tlvs": {"port_vlan": True}}, "PATCH", switch_id="sw-b").status_code == 200
        assert int(proj_b().get(LLDP_DOT1 + (1, 1, 1, 1, 1, 1))[1]) == 1
        assert int(proj_a().get(LLDP_DOT1 + (1, 3, 1, 1, 1, 0, 1, 1))[1]) == 10

        assert switch_change(c, f"/ports/{pb[0]}", {"lldp_tx_tlvs": {"vlan_name": True}}, "PATCH", switch_id="sw-b").status_code == 200
        assert int(proj_b().get(LLDP_DOT1 + (1, 1, 2, 1, 1, 1, 10))[1]) == 1
        assert proj_a().get(LLDP_DOT1 + (1, 3, 3, 1, 2, 0, 1, 1, 10))[1].asOctets() == b"Users"
        assert proj_a().get(LLDP_DOT1 + (1, 3, 3, 1, 2, 0, 1, 1, 20))[1].asOctets() == b"VLAN0020"
        assert proj_a().get(LLDP_DOT1 + (1, 3, 3, 1, 2, 0, 1, 1, 30))[1].tagSet == rfc1905.noSuchInstance.tagSet

        # Renaming VLAN 10 on SW-B immediately updates SW-A's lldpXdot1RemVlanName.
        assert switch_change(c, "/vlans/10", {"name": "Staff"}, "PATCH", switch_id="sw-b").status_code == 200
        assert proj_a().get(LLDP_DOT1 + (1, 3, 3, 1, 2, 0, 1, 1, 10))[1].asOctets() == b"Staff"

        assert switch_change(c, f"/ports/{pb[0]}", {"lldp_tx_tlvs": {"max_frame_size": True}}, "PATCH", switch_id="sw-b").status_code == 200
        assert proj_b().get(LLDP_DOT3 + (1, 1, 1, 1, 1, 1))[1].asOctets() == b"\x10"
        assert int(proj_a().get(LLDP_DOT3 + (1, 3, 4, 1, 1, 0, 1, 1))[1]) == 9018

        # Editing MTU & port description override immediately updates peer without rotating rem_index.
        assert switch_change(c, f"/ports/{pb[0]}", {"mtu": 1600, "lldp_port_desc_override": "Core Trunk A"}, "PATCH", switch_id="sw-b").status_code == 200
        ma = proj_a()
        assert int(ma.get(LLDP_DOT3 + (1, 3, 4, 1, 1, 0, 1, 1))[1]) == 1618
        assert ma.get(LLDP + (1, 4, 1, 1, 8, 0, 1, 1))[1].asOctets() == b"Core Trunk A"
        assert eng_a.state.lldp_stats["inserts"] == initial_inserts
        assert eng_a.state.lldp_stats["deletes"] == initial_deletes

        # Exercise all 7 LldpPortIdSubtypes (auto-derived + custom override) on SW-B -> verify SW-A!
        expected_mac = port_mac("02:00:00:00:02:00", 1)
        subtype_cases = [
            ("interfaceAlias", 1, None, b"Core-Link", "Core-Link"),
            ("interfaceAlias", 1, "Alias-Override", b"Alias-Override", "Alias-Override"),
            ("portComponent", 2, None, b"port-1", "port-1"),
            ("portComponent", 2, "slot1/port1", b"slot1/port1", "slot1/port1"),
            ("macAddress", 3, None, bytes.fromhex(expected_mac.replace(":", "")), expected_mac),
            ("macAddress", 3, "02:de:ad:be:ef:01", bytes.fromhex("02deadbeef01"), "02:de:ad:be:ef:01"),
            ("networkAddress", 4, None, b"\x01" + ipaddress.IPv4Address("192.0.2.20").packed, "192.0.2.20"),
            ("networkAddress", 4, "2001:db8::99", b"\x02" + ipaddress.IPv6Address("2001:db8::99").packed, "2001:db8::99"),
            ("interfaceName", 5, None, b"Ethernet1", "Ethernet1"),
            ("interfaceName", 5, "ge-0/0/0", b"ge-0/0/0", "ge-0/0/0"),
            ("agentCircuitId", 6, None, b"SW-B:Ethernet1", "SW-B:Ethernet1"),
            ("agentCircuitId", 6, "rack2-eth1", b"rack2-eth1", "rack2-eth1"),
            ("local", 7, None, b"101", "101"),
            ("local", 7, "port-local-42", b"port-local-42", "port-local-42"),
        ]
        prev_rem_idx = 1
        for subtype, code, override, wire_bytes, display in subtype_cases:
            assert switch_change(c, f"/ports/{pb[0]}", {
                "lldp_port_id_subtype": subtype,
                "lldp_port_id_override": override,
            }, "PATCH", switch_id="sw-b").status_code == 200
            mb = proj_b()
            assert int(mb.get(LLDP + (1, 3, 7, 1, 2, 1))[1]) == code
            assert mb.get(LLDP + (1, 3, 7, 1, 3, 1))[1].asOctets() == wire_bytes

            lldp_a = c.get("/api/v1/switches/sw-1/lldp").json()
            nb = lldp_a["neighbors"][0]
            assert nb["rem_index"] == prev_rem_idx + 1
            prev_rem_idx = nb["rem_index"]
            assert nb["port_id_subtype"] == subtype
            assert nb["port_id_subtype_code"] == code
            assert nb["port_id"] == display
            assert nb["port_id_hex"] == wire_bytes.hex()

            ma = proj_a()
            assert int(ma.get(LLDP + (1, 4, 1, 1, 6, 0, 1, prev_rem_idx))[1]) == code
            assert ma.get(LLDP + (1, 4, 1, 1, 7, 0, 1, prev_rem_idx))[1].asOctets() == wire_bytes

            local_b = c.get("/api/v1/switches/sw-b/lldp").json()["local"]["ports"][0]
            assert local_b["port_id_subtype"] == subtype
            assert local_b["advertised_port_id"] == display
            assert local_b["advertised_port_id_hex"] == wire_bytes.hex()

        # Global switch lldp_enabled=False reports disabled(4) on AdminStatus, drops peer neighbor,
        # and retains all saved per-port TLV & Port ID config when re-enabled.
        assert switch_change(c, "/switch", {"lldp_enabled": False}, "PATCH", switch_id="sw-b").status_code == 200
        assert int(proj_b().get(LLDP + (1, 1, 6, 1, 2, 1))[1]) == 4
        assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"] == []
        assert switch_change(c, "/switch", {"lldp_enabled": True}, "PATCH", switch_id="sw-b").status_code == 200
        nb_after = c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"][0]
        assert nb_after["port_id_subtype"] == "local" and nb_after["port_id"] == "port-local-42"
        assert nb_after["port_vlan_id"] == 10 and nb_after["max_frame_size"] == 1618

        # rxOnly / disabled on SW-B hides neighbor on SW-A without erasing SW-B's TX config.
        for inactive_mode in ("rxOnly", "disabled"):
            assert switch_change(c, f"/ports/{pb[0]}", {"lldp_mode": inactive_mode}, "PATCH", switch_id="sw-b").status_code == 200
            assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"] == []
        assert switch_change(c, f"/ports/{pb[0]}", {"lldp_mode": "txOnly"}, "PATCH", switch_id="sw-b").status_code == 200
        assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"][0]["port_id"] == "port-local-42"
        assert c.get("/api/v1/switches/sw-b/lldp").json()["neighbors"] == []

        # v2 multi-switch scenario export/import preserves advanced per-port LLDP settings.
        v2 = c.get("/api/v1/scenarios/export").json()
        assert v2["schema_version"] == 2
        assert v2["switches"]["sw-b"]["ports"][pb[0]]["lldp_port_id_override"] == "port-local-42"
        assert v2["switches"]["sw-b"]["ports"][pb[0]]["lldp_tx_tlvs"]["max_frame_size"] is True
        assert change(c, "/scenarios/import", {"scenario": v2}).status_code == 200
        assert c.get("/api/v1/switches/sw-1/lldp").json()["neighbors"][0]["port_id"] == "port-local-42"


async def test_lldp_notification_enable_queues_and_sends_rem_tables_change_trap():
    """lldpPortConfigNotificationEnable gates real IEEE 802.1AB lldpRemTablesChange traps."""
    store = Store(":memory:", Fernet.generate_key())
    cfg1 = initial_configuration(2)
    cfg1.paused = True
    cfg1.switch.name = "Trap-SW1"
    cfg1.switch.management_ip = "127.0.0.1"
    cfg1.switch.identity.sys_object_id = "1.3.999.201"
    topo = Topology(store, initial_config=cfg1)
    eng1 = topo.get_engine("sw-1")
    ad1 = topo.get_adapter("sw-1")
    trap_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    trap_sock.bind(("127.0.0.1", 0))
    trap_sock.settimeout(2.0)
    trap_port = trap_sock.getsockname()[1]
    snmp_port = free_udp_port_on(("127.0.0.1",))
    try:
        cred_id = (await eng1.execute("credential-save", {
            "label": "TrapV2",
            "version": "2c",
            "community": "lldp-trap-community",
            "polling": {"enabled": True, "view_id": "all", "networks": []},
            "writing": {"enabled": False, "view_id": "all", "networks": []},
        }))["id"]
        await eng1.execute("target-save", {
            "address": "127.0.0.1",
            "port": trap_port,
            "credential_id": cred_id,
            "enabled": True,
            "types": ["lldpRemTablesChange"],
        })
        await eng1.execute("snmp-settings", {"enabled": True, "host": "127.0.0.1", "port": snmp_port})
        await ad1.reconcile()
        await topo.create_switch({"id": "sw-2", "name": "Peer-SW2", "port_count": 2, "management_ip": "127.0.0.2"})
        p1 = list(eng1.state.cfg.ports)[0]
        p2 = list(topo.get_engine("sw-2").state.cfg.ports)[0]

        # With default lldp_notification_enable=False, connecting does NOT queue lldpRemTablesChange.
        link = await topo.create_link({"a_switch_id": "sw-1", "a_port_id": p1, "b_switch_id": "sw-2", "b_port_id": p2})
        assert not any(item["event"]["kind"] == "lldpRemTablesChange" for item in eng1.state.outbox)
        assert not any(ev["kind"] == "lldpRemTablesChange" for ev in eng1.state.events)

        # Enable notification on SW-1 port 1 (even in rxOnly mode!).
        await eng1.execute("port-edit", {"id": p1, "patch": {"lldp_mode": "rxOnly", "lldp_notification_enable": True}})
        assert int(Projection(eng1.state, ["1"]).get(LLDP + (1, 1, 6, 1, 3, 1))[1]) == 1

        # Changing peer Port ID triggers MSAP change -> queues lldpRemTablesChange trap.
        await topo.get_engine("sw-2").execute("port-edit", {"id": p2, "patch": {"lldp_port_id_subtype": "local"}})
        await topo.reconcile_topology()
        queued = [item for item in eng1.state.outbox if item["event"]["kind"] == "lldpRemTablesChange"]
        assert len(queued) == 1
        ev = queued[0]["event"]
        assert ev["inserts"] == 2 and ev["deletes"] == 1 and ev["drops"] == 0 and ev["ageouts"] == 0

        # Drain the real UDP SNMPv2c trap packet and verify IEEE 802.1AB trap OID + stat OIDs on the wire.
        await ad1.drain_one()
        packet, _ = trap_sock.recvfrom(4096)
        assert b"lldp-trap-community" in packet
        # BER encoding of 1.0.8802.1.1.2.0.0.1: 40 (1*40+0), 0xC4 0x62 (8802), 1, 1, 2, 0, 0, 1
        assert bytes([0x06, 0x09, 0x28, 0xC4, 0x62, 0x01, 0x01, 0x02, 0x00, 0x00, 0x01]) in packet
        # BER prefix for lldpStatsRemTablesInserts.0 (1.0.8802.1.1.2.1.2.2.0)
        assert bytes([0x06, 0x0A, 0x28, 0xC4, 0x62, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x00]) in packet
        assert any(e["kind"] == "notification" and e["status"] == "sent" for e in eng1.state.events)

        # Removing the link also queues lldpRemTablesChange.
        await topo.delete_link(link["id"])
        assert any(item["event"]["kind"] == "lldpRemTablesChange" for item in eng1.state.outbox)
    finally:
        trap_sock.close()
        for ad in topo.adapters.values():
            ad.close()
        store.close()


@pytest.mark.skipif(shutil.which("snmpwalk") is None, reason="Net-SNMP required; run Docker test stage")
async def test_netsnmp_walk_advanced_lldp_tlvs_and_subtypes():
    """Real Net-SNMP walk verifying LLDP-MIB, LLDP-EXT-DOT1-MIB, and LLDP-EXT-DOT3-MIB encodings."""
    async def cmd(*args):
        proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        stdout, stderr = await asyncio.wait_for(proc.communicate(), 10)
        assert proc.returncode == 0, f"{args}\nstderr={stderr.decode()}\nstdout={stdout.decode()}"
        return stdout.decode()

    ips = ("127.0.0.1", "127.0.0.2")
    port = free_udp_port_on(ips)
    store = Store(":memory:", Fernet.generate_key())
    cfg1 = initial_configuration(2)
    cfg1.paused = True
    cfg1.switch.name = "NetSNMP-A"
    cfg1.switch.management_ip = ips[0]
    cfg1.switch.identity.sys_object_id = "1.3.999.202"
    topo = Topology(store, initial_config=cfg1)
    eng1 = topo.get_engine("sw-1")
    try:
        await eng1.execute("credential-save", {
            "label": "RO",
            "version": "2c",
            "community": "lldp-ro",
            "polling": {"enabled": True, "view_id": "all", "networks": []},
            "writing": {"enabled": False, "view_id": "all", "networks": []},
        })
        await eng1.execute("snmp-settings", {"enabled": True, "host": ips[0], "port": port})
        await topo.adapters["sw-1"].reconcile()
        await topo.create_switch({
            "id": "sw-2",
            "name": "NetSNMP-B",
            "port_count": 2,
            "management_ip": ips[1],
            "sys_object_id": "1.3.999.203",
            "snmp_host": ips[1],
            "snmp_port": port,
            "snmp_enabled": True,
            "copy_snmp_access_from": "sw-1",
        })
        eng2 = topo.get_engine("sw-2")
        p1 = list(eng1.state.cfg.ports)[0]
        p2 = list(eng2.state.cfg.ports)[0]
        await eng2.execute("vlan-create", {"vid": 42, "name": "Servers"})
        await eng2.execute("port-edit", {
            "id": p2,
            "patch": {
                "pvid": 42,
                "admitted": [1, 42],
                "untagged": [42],
                "mtu": 9000,
                "lldp_notification_enable": True,
                "lldp_port_id_subtype": "macAddress",
                "lldp_port_id_override": "02:aa:bb:cc:dd:ee",
                "lldp_port_desc_override": "Fiber Uplink",
                "lldp_tx_tlvs": {
                    "sys_name": False,
                    "mgmt_addr": False,
                    "port_vlan": True,
                    "vlan_name": True,
                    "max_frame_size": True,
                },
            },
        })
        await topo.create_link({"a_switch_id": "sw-1", "a_port_id": p1, "b_switch_id": "sw-2", "b_port_id": p2})

        walk_a = await cmd("snmpwalk", "-v2c", "-c", "lldp-ro", "-On", "-t", "1", "-r", "1", f"{ips[0]}:{port}", "1.0.8802.1.1.2")
        walk_b = await cmd("snmpwalk", "-v2c", "-c", "lldp-ro", "-On", "-t", "1", "-r", "1", f"{ips[1]}:{port}", "1.0.8802.1.1.2")

        assert ".1.0.8802.1.1.2.1.1.6.1.3.1 = INTEGER: 1" in walk_b
        assert ".1.0.8802.1.1.2.1.1.6.1.4.1 = Hex-STRING: B0" in walk_b
        assert ".1.0.8802.1.1.2.1.4.1.1.6.0.1.1 = INTEGER: 3" in walk_a
        assert "02 AA BB CC DD EE" in walk_a
        assert '.1.0.8802.1.1.2.1.4.1.1.8.0.1.1 = STRING: "Fiber Uplink"' in walk_a
        assert '.1.0.8802.1.1.2.1.4.1.1.9.0.1.1 = ""' in walk_a
        assert ".1.0.8802.1.1.2.1.4.2.1." not in walk_a
        assert ".1.0.8802.1.1.2.1.5.32962.1.3.1.1.1.0.1.1 = INTEGER: 42" in walk_a
        assert '.1.0.8802.1.1.2.1.5.32962.1.3.3.1.2.0.1.1.42 = STRING: "Servers"' in walk_a
        assert ".1.0.8802.1.1.2.1.5.4623.1.3.4.1.1.0.1.1 = INTEGER: 9018" in walk_a
    finally:
        for ad in topo.adapters.values():
            ad.close()
        store.close()
