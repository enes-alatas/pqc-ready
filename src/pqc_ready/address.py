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

#: IANA allocates global unicast IPv6 only from 2000::/3 (IANA IPv6 Address
#: Space registry). Everything else is reserved, multicast, link-local, or
#: deprecated (fec0::/10, site-local, RFC 3879).
_IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")

#: Every block in the IANA IPv4 and IPv6 Special-Purpose Address Registries
#: whose "Globally Reachable" is not True (False, N/A or blank), fetched
#: 2026-12-05. ``is_global`` alone lags these registries (it allows
#: 5f00::/16 and 192.88.99.2, for example). Whole blocks are refused, so
#: the few protocol service addresses IANA marks reachable inside them
#: (such as PCP anycast 192.0.0.9) are refused too. ::ffff:0:0/96 is left
#: out because IPv4-mapped addresses are unwrapped and checked first.
_SPECIAL_PURPOSE: Sequence[
    tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]
] = tuple(
    (ipaddress.ip_network(block), name)
    for block, name in (
        ("0.0.0.0/8", "This network"),  # [RFC 791, Section 3.2]
        ("0.0.0.0/32", "This host on this network"),  # [RFC 1122, Section 3.2.1.3]
        ("10.0.0.0/8", "Private-Use"),  # [RFC 1918]
        ("100.64.0.0/10", "Shared Address Space"),  # [RFC 6598]
        ("127.0.0.0/8", "Loopback"),  # [RFC 1122, Section 3.2.1.3]
        ("169.254.0.0/16", "Link Local"),  # [RFC 3927]
        ("172.16.0.0/12", "Private-Use"),  # [RFC 1918]
        ("192.0.0.0/24", "IETF Protocol Assignments"),  # [RFC 6890, Section 2.1]
        ("192.0.0.0/29", "IPv4 Service Continuity Prefix"),  # [RFC 7335]
        ("192.0.0.8/32", "IPv4 dummy address"),  # [RFC 7600]
        (
            "192.0.0.170/32",
            "NAT64/DNS64 Discovery",
        ),  # [RFC 8880]; [RFC 7050, Section 2.2]
        (
            "192.0.0.171/32",
            "NAT64/DNS64 Discovery",
        ),  # [RFC 8880]; [RFC 7050, Section 2.2]
        ("192.0.2.0/24", "Documentation (TEST-NET-1)"),  # [RFC 5737]
        ("192.88.99.0/24", "Deprecated (6to4 Relay Anycast)"),  # [RFC 7526]
        ("192.88.99.2/32", "6a44-relay anycast address"),  # [RFC 6751]
        ("192.168.0.0/16", "Private-Use"),  # [RFC 1918]
        ("198.18.0.0/15", "Benchmarking"),  # [RFC 2544]
        ("198.51.100.0/24", "Documentation (TEST-NET-2)"),  # [RFC 5737]
        ("203.0.113.0/24", "Documentation (TEST-NET-3)"),  # [RFC 5737]
        ("240.0.0.0/4", "Reserved"),  # [RFC 1112, Section 4]
        ("255.255.255.255/32", "Limited Broadcast"),  # [RFC 8190]; [RFC 919, Section 7]
        ("::1/128", "Loopback Address"),  # [RFC 4291]
        ("::/128", "Unspecified Address"),  # [RFC 4291]
        ("64:ff9b:1::/48", "IPv4-IPv6 Translat."),  # [RFC 8215]
        ("100::/64", "Discard-Only Address Block"),  # [RFC 6666]
        ("100:0:0:1::/64", "Dummy IPv6 Prefix"),  # [RFC 9780]
        ("2001::/23", "IETF Protocol Assignments"),  # [RFC 2928]
        ("2001::/32", "TEREDO"),  # [RFC 4380]; [RFC 8190]
        ("2001:2::/48", "Benchmarking"),  # [RFC 5180]; [RFC Errata 1752]
        ("2001:10::/28", "Deprecated (previously ORCHID)"),  # [RFC 4843]
        ("2001:db8::/32", "Documentation"),  # [RFC 3849]
        ("2002::/16", "6to4"),  # [RFC 3056]
        ("3fff::/20", "Documentation"),  # [RFC 9637]
        ("5f00::/16", "Segment Routing (SRv6) SIDs"),  # [RFC 9602]
        ("fc00::/7", "Unique-Local"),  # [RFC 4193]; [RFC 8190]
        ("fe80::/10", "Link-Local Unicast"),  # [RFC 4291]
    )
)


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
    if isinstance(ip, ipaddress.IPv6Address) and ip not in _IPV6_GLOBAL_UNICAST:
        return "outside the IPv6 global unicast range (2000::/3)"
    for network, name in _SPECIAL_PURPOSE:
        if ip in network:
            return f"in the IANA special-purpose block {network} ({name})"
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

    The system resolver has no timeout of its own. A web app must bound the
    call itself, for example with asyncio.wait_for around a thread.
    """
    try:
        found = resolve(host)
    except OSError as e:
        raise NotPublicError(f"{host} did not resolve: {e}") from e
    except (UnicodeError, ValueError) as e:  # IDNA: empty or too-long label
        raise NotPublicError(f"{host!r} is not a valid host name: {e}") from e
    addresses = list(dict.fromkeys(found))
    if not addresses:
        raise NotPublicError(f"{host} resolved to no address")
    for a in addresses:
        if (reason := refusal_reason(a)) is not None:
            raise NotPublicError(f"{host} resolves to {a}: {reason}")
    return addresses
