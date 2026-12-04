"""Which addresses the web app may connect to (docs/METHODOLOGY.md §5).

The web app scans a host only if every address its name resolves to is
globally routable, and then connects to those same addresses, so a second
DNS answer can't swap in an internal one. This module is that check. The
CLI does not use it: it runs on your own machine and network.

``ipaddress.is_global`` alone is not enough. It accepts NAT64 addresses
that wrap a loopback IPv4 address (``64:ff9b::7f00:1``), multicast, and
deprecated IPv4-compatible addresses (``::127.0.0.1``).
"""

import ipaddress
import socket
from collections.abc import Callable, Sequence

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")  # RFC 6052
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")  # RFC 8215
_IPV4_COMPATIBLE = ipaddress.IPv6Network("::/96")  # deprecated, RFC 4291


class NotPublicError(ValueError):
    """The host resolved to no address, or to one we must not connect to."""


def refusal_reason(address: str) -> str | None:
    """Why the web app must not connect to ``address``, or None if it may.

    ``address`` is an IP literal as a resolver returns it. Anything that
    doesn't parse is refused, including scoped IPv6 (``fe80::1%eth0``).
    """
    try:
        ip: IPAddress = ipaddress.ip_address(address)
    except ValueError:
        return "not a plain IP address"
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id is not None:
            return "a scoped (interface-local) IPv6 address"
        if ip in _NAT64_LOCAL_USE:
            return "a local-use NAT64 address (64:ff9b:1::/48)"
        if ip in _IPV4_COMPATIBLE:
            return "a deprecated IPv4-compatible or unspecified IPv6 address"
        embedded = _embedded_ipv4(ip)
        if embedded is not None:
            reason = refusal_reason(str(embedded))
            return None if reason is None else f"wraps {embedded}, {reason}"
    if ip.is_multicast:
        return "a multicast address"
    if not ip.is_global:
        return "not globally routable (private, loopback, link-local or reserved)"
    return None


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv4-mapped or NAT64 address leads to."""
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in _NAT64_WELL_KNOWN:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


type Resolver = Callable[[str], Sequence[str]]


def _system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return [str(info[4][0]) for info in infos]


def resolve_public(host: str, resolve: Resolver = _system_resolver) -> list[str]:
    """Resolve ``host`` once; return its addresses if every one is public.

    The caller must connect to the returned addresses, not to ``host``,
    or a second lookup could return something else (DNS rebinding).
    """
    try:
        found = resolve(host)
    except OSError as e:
        raise NotPublicError(f"{host} did not resolve: {e}") from e
    addresses = list(dict.fromkeys(found))
    if not addresses:
        raise NotPublicError(f"{host} resolved to no address")
    for a in addresses:
        if (reason := refusal_reason(a)) is not None:
            raise NotPublicError(f"{host} resolves to {a}: {reason}")
    return addresses
