"""Tests for the web app's address check (METHODOLOGY.md §5, #30, #46).

No network: the resolver is injected.
"""

import ipaddress
import socket

import pytest

from pqc_ready import address
from pqc_ready.address import NotPublicError, refusal_reason, resolve_public

# Real public addresses (well-known anycast resolvers), never connected to.
PUBLIC = ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"]


@pytest.mark.parametrize("address", PUBLIC)
def test_public_addresses_are_allowed(address: str) -> None:
    assert refusal_reason(address) is None


@pytest.mark.parametrize(
    "address",
    [
        # Every range §5 names.
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "fc00::1",
        "fd12:3456::1",
        "169.254.169.254",  # cloud metadata
        "fe80::1",
        "100.64.0.1",
        # Other special-purpose ranges.
        "0.0.0.0",  # noqa: S104  (a string under test, not a bind)
        "::",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
        # Multicast, which is_global accepts.
        "224.0.0.1",
        "239.255.255.250",
        "ff02::1",
        "ff0e::1",
    ],
)
def test_non_public_addresses_are_refused(address: str) -> None:
    assert refusal_reason(address) is not None


@pytest.mark.parametrize(
    "address",
    [
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::7f00:1",  # NAT64 wrapping 127.0.0.1; is_global says True
        "64:ff9b::a9fe:a9fe",  # NAT64 wrapping 169.254.169.254
        "64:ff9b::c0a8:101",  # NAT64 wrapping 192.168.1.1
    ],
)
def test_wrapped_private_ipv4_is_refused(address: str) -> None:
    reason = refusal_reason(address)
    assert reason is not None
    assert reason.startswith("wraps ")


@pytest.mark.parametrize("address", ["::ffff:8.8.8.8", "64:ff9b::808:808"])
def test_wrapped_public_ipv4_is_allowed(address: str) -> None:
    assert refusal_reason(address) is None


@pytest.mark.parametrize(
    "address",
    [
        "64:ff9b:1::808:808",  # local-use NAT64, even around a public address
        "::127.0.0.1",  # IPv4-compatible; is_global says True
        "::8.8.8.8",
        "fe80::1%eth0",
        "2606:4700:4700::1111%1",
        "not-an-ip",
        "",
        "1.1.1.1:443",
    ],
)
def test_odd_forms_are_refused(address: str) -> None:
    assert refusal_reason(address) is not None


def test_resolve_public_returns_unique_addresses_in_order() -> None:
    answers = ["1.1.1.1", "2606:4700:4700::1111", "1.1.1.1"]
    got = resolve_public("example.test", lambda _h: answers)
    assert got == ["1.1.1.1", "2606:4700:4700::1111"]


def test_one_private_address_refuses_the_whole_host() -> None:
    with pytest.raises(NotPublicError, match=r"10\.0\.0\.7"):
        resolve_public("example.test", lambda _h: ["1.1.1.1", "10.0.0.7"])


def test_no_addresses_is_refused() -> None:
    with pytest.raises(NotPublicError, match="no address"):
        resolve_public("example.test", lambda _h: [])


def test_resolver_failure_is_refused() -> None:
    def fail(_host: str) -> list[str]:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    with pytest.raises(NotPublicError, match="did not resolve"):
        resolve_public("example.test", fail)


# --- IANA registries, beyond is_global (QA of #47) ----------------------------


@pytest.mark.parametrize(
    ("network", "name"),
    [pytest.param(n, name, id=str(n)) for n, name in address._SPECIAL_PURPOSE],
)
def test_every_iana_non_global_block_is_refused(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network, name: str
) -> None:
    for ip in (network.network_address, network.broadcast_address):
        assert refusal_reason(str(ip)) is not None, (ip, name)


@pytest.mark.parametrize(
    "address_",
    [
        "5f00::1",  # SRv6 SIDs; is_global says True
        "100:0:0:1::1",  # Dummy IPv6 prefix; is_global says True
        "192.88.99.2",  # 6a44 relay; is_global says True
        "192.88.99.1",  # deprecated 6to4 relay anycast
        "fec0::1",  # deprecated site-local
        "4000::1",  # reserved by IETF, outside 2000::/3
        "192.0.0.9",  # PCP anycast: reachable, but inside 192.0.0.0/24
        "64:ff9b::c058:6302",  # NAT64 wrapping 192.88.99.2
    ],
)
def test_addresses_is_global_lets_through_are_refused(address_: str) -> None:
    assert refusal_reason(address_) is not None


@pytest.mark.parametrize("host", [".", "a" * 64 + ".example", "..", "a..b"])
def test_invalid_host_names_are_refused_not_raised(host: str) -> None:
    # The IDNA codec rejects these before any lookup is sent.
    with pytest.raises(NotPublicError):
        resolve_public(host)
