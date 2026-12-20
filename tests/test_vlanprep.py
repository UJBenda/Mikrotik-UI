"""Site VLANs on an adopted switch: plan with revert, uplink by the gateway, profile "all VLANs"."""

import pytest


from mtcontroller import profiles, vlanprep
from mtcontroller.services import ServiceError

INV = {
    "bridges": [{"name": "bridge", "vlan-filtering": "false"}],
    "bridge_ports": [{"bridge": "bridge", "interface": f"ether{i}", "pvid": "1"} for i in range(1, 11)],
    "bridge_vlans": [{"bridge": "bridge", "vlan-ids": "1", "untagged": "bridge,ether1", "dynamic": "true"},
                     {"bridge": "bridge", "vlan-ids": "30", "tagged": "ether5"}],
    "vlans": [{"name": "mgmt", "vlan-id": "99", "interface": "bridge"}],
    "addresses": [{"address": "10.99.0.5/24", "interface": "mgmt"}],
    "routes_default": [{"dst-address": "0.0.0.0/0", "gateway": "10.99.0.1", "routing-table": "main", "active": "true"}],
    "arp": [{"address": "10.99.0.1", "mac-address": "aa:bb:cc:00:00:01", "interface": "mgmt"}],
    "bridge_hosts": [{"bridge": "bridge", "mac-address": "AA:BB:CC:00:00:01", "on-interface": "ether1"}],
}
INTENT = {"networks": [{"vlan_id": 1, "name": "LAN"}, {"vlan_id": 20, "name": "Kamery"},
                       {"vlan_id": 30, "name": "Hosté"}, {"vlan_id": 99, "name": "Správa"}]}


def test_status_lists_missing_vlans():
    st = vlanprep.status(INV, INTENT)
    assert st == {"bridge": "bridge", "site_vlans": [1, 20, 30, 99], "missing": [20, 99], "vlan_filtering": False}
    assert vlanprep.status(INV, None) is None


def test_all_vlans_profile():
    assert profiles.clean({"name": "T", "pvid": 1, "tagged": "*"})["tagged"] == "*"
    assert profiles.clean({"name": "T", "tagged": ["vše"]})["tagged"] == "*"
    with pytest.raises(ServiceError):
        profiles.clean({"name": "T", "tagged": "*,10"})
    row = profiles._row({"id": 1, "name": profiles.TRUNK_NAME, "pvid": 1, "tagged": "*", "poe": None, "edge": None,
                         "builtin": True})
    assert row["all_vlans"] and row["builtin"] and row["tagged"] == ["*"]
    assert profiles.expand(row, [1, 20, 30])["tagged"] == ["20", "30"]
    assert profiles.desired(row, None, [1, 20, 30])[0] == {"pvid": 1, "tagged": ["20", "30"]}
    assert "lokalit" in (profiles.desired(row, None, [])[1] or "")
    assert profiles.matching([row], {"pvid": 1, "tagged": ["30", "20"]}, [1, 20, 30])["id"] == 1
    assert profiles.matching([row], {"pvid": 1, "tagged": []}, []) is None


def test_api_detail_banner_and_plan():
    from helpers import drop_db
    from test_flow import _login
    from test_portcfg import _setup

    from mtcontroller.db import operator_scope
    from mtcontroller.plans import MONITORED

    db, name, settings, box, app, tid, sw = _setup()
    try:
        with operator_scope(db) as tx:
            sid = tx.fetchone("SELECT site_id FROM device WHERE id = %(d)s", {"d": str(sw)})["site_id"]
            tx.execute("""INSERT INTO site_policy (tenant_id, site_id, module, data) VALUES (%(t)s, %(s)s, 'intent', %(d)s)""",
                       {"t": str(tid), "s": str(sid), "d": {"networks": [{"vlan_id": 1, "name": "LAN"},
                                                                        {"vlan_id": 10, "name": "Kamery"},
                                                                        {"vlan_id": 60, "name": "Hosté"}]}})
        c = _login(app)
        T = f"/api/admin/tenants/{tid}"
        d = c.get(f"{T}/devices/{sw}").json()
        assert d["site_vlans"]["missing"] == [60] and d["site_vlans"]["vlan_filtering"]
        st = c.get(f"{T}/devices/{sw}/ports/ether2").json()
        assert "60" in st["known_vlans"] and st["site_vlans"] == ["1", "10", "60"]
        # a monitored switch is only read: the banner says what is missing, the controller does not add it
        assert c.post(f"{T}/devices/{sw}/bonds", json_body={"kind": "site_vlans"}).status_code == 400
        trunk = c.get(f"{T}/port-profiles").json()[0]
        r = c.post(T + "/ports/bulk", json_body={"targets": [{"device_id": sw, "ports": ["ether2"]}], "profile_id": trunk["id"]})
        assert r.json()["results"][0]["error"] == MONITORED, r.text
        with operator_scope(db) as tx:
            assert not tx.fetchone("SELECT 1 FROM config_plan")
    finally:
        drop_db(name)
