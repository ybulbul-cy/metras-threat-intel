"""Which address a request should be counted against (rate limits, audit).

X-Forwarded-For is read only when the direct peer is a configured proxy, and then from the right: each trusted hop
appends the address it saw, so the first untrusted entry from the right is the real client. Leftmost entries are
whatever the client chose to send and are never used."""
from __future__ import annotations

import ipaddress
from typing import Iterable

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def resolve(peer: str | None, forwarded_for: str | None, trusted: Iterable[Network]) -> str:
    nets = list(trusted)
    is_trusted = lambda ip: any(ip in n for n in nets)  # noqa: E731
    try:
        ip = ipaddress.ip_address(peer or "")
    except ValueError:
        return "0.0.0.0"
    if not is_trusted(ip):
        return str(ip)
    hops = [h.strip() for h in (forwarded_for or "").split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            hop_ip = ipaddress.ip_address(hop)
        except ValueError:
            break  # malformed entry: stop at the last address we could trust
        ip = hop_ip
        if not is_trusted(hop_ip):
            break
    return str(ip)
