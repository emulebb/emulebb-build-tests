import json

import pytest

from emule_test_harness.rust_windows_vpn import WireTarget, require_wire_evidence


@pytest.mark.parametrize(("address", "control_tcp", "valid"), [
    ("93.184.216.34", 4663, True),
    ("192.0.2.34", 4663, False),
    ("93.184.216.34", 4662, False),
    ("93.184.216.34", True, False),
])
def test_wire_target_requires_unicast_and_distinct_fixture_ports(tmp_path, address, control_tcp, valid):
    path = tmp_path / "inputs.json"
    path.write_text(json.dumps({"rust_windows_vpn": {
        "address": address, "ed2k_port": 4662, "kad_port": 4672,
        "control_tcp_port": control_tcp, "control_udp_port": 4673,
    }}), encoding="utf-8")
    if valid:
        assert WireTarget.load(path).capture_filter == (
            "dst host 93.184.216.34 and (tcp dst port 4662 or udp dst port 4672 "
            "or tcp dst port 4663 or udp dst port 4673)"
        )
    else:
        with pytest.raises(ValueError):
            WireTarget.load(path)


def test_live_capture_requires_observable_controls_and_no_physical_product_traffic():
    tunnel = {"ed2k": 1, "kad": 1}
    physical = {"ed2k": 0, "kad": 0, "controlTcp": 1, "controlUdp": 1}
    require_wire_evidence(tunnel, physical, tunnel)
    with pytest.raises(AssertionError, match="Physical interface carried"):
        require_wire_evidence(tunnel, {**physical, "kad": 1}, tunnel)
    with pytest.raises(RuntimeError, match="did not see both control probes"):
        require_wire_evidence(tunnel, {**physical, "controlTcp": 0}, tunnel)
    with pytest.raises(RuntimeError, match="after readmission"):
        require_wire_evidence(tunnel, physical, {**tunnel, "ed2k": 0})
