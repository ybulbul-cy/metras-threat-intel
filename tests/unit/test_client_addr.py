import ipaddress

from mtr_common.client_addr import resolve

LB = [ipaddress.ip_network("10.0.0.0/24")]


def test_untrusted_peer_ignores_header():
    assert resolve("203.0.113.9", "198.51.100.1", LB) == "203.0.113.9"


def test_trusted_peer_uses_rightmost_untrusted_hop():
    # client sent a fake 1.1.1.1; the load balancer appended the real 203.0.113.9
    assert resolve("10.0.0.5", "1.1.1.1, 203.0.113.9", LB) == "203.0.113.9"


def test_chain_of_trusted_hops_is_skipped():
    assert resolve("10.0.0.5", "1.1.1.1, 203.0.113.9, 10.0.0.7", LB) == "203.0.113.9"


def test_malformed_entry_stops_the_walk():
    assert resolve("10.0.0.5", "203.0.113.9, not-an-ip", LB) == "10.0.0.5"


def test_missing_header_and_bad_peer():
    assert resolve("10.0.0.5", None, LB) == "10.0.0.5"
    assert resolve(None, "1.1.1.1", LB) == "0.0.0.0"
    assert resolve("::1", "2001:db8::1", [ipaddress.ip_network("::1/128")]) == "2001:db8::1"
