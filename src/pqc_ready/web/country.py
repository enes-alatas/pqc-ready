"""A visitor's country, from DB-IP's free IP-to-Country Lite database (#177).

The operator downloads the CSV (https://db-ip.com/db/download/ip-to-country-lite,
CC BY 4.0) and sets ``PQC_READY_COUNTRY_DB`` to it. Each row is a range of
addresses and a two-letter country code: ``start,end,code``. The ranges are
kept in memory, and a lookup is a binary search: no request leaves the
server, and the address is not kept.
"""

import bisect
import csv
import gzip
import ipaddress
import logging
import socket
import zlib
from array import array
from pathlib import Path
from typing import TextIO

log = logging.getLogger(__name__)

UNKNOWN = "unknown"


class Countries:
    def __init__(self, rows: TextIO) -> None:
        self._codes: list[str] = []
        index: dict[str, int] = {}
        # IPv4 as 32-bit ints in arrays; IPv6 as Python ints in lists.
        self._v4 = (array("L"), array("L"), array("H"))
        self._v6: tuple[list[int], list[int], array[int]] = ([], [], array("H"))
        for row in csv.reader(rows):
            if len(row) < 3:
                continue
            start, end, code = row[0].strip(), row[1].strip(), row[2].strip().upper()
            if len(code) != 2 or not code.isalpha() or code == "ZZ":
                continue  # ZZ: reserved or not assigned to a country
            family = socket.AF_INET6 if ":" in start else socket.AF_INET
            try:
                first = int.from_bytes(socket.inet_pton(family, start))
                last = int.from_bytes(socket.inet_pton(family, end))
            except OSError:
                continue
            table = self._v6 if family == socket.AF_INET6 else self._v4
            if table[0] and first <= table[0][-1]:
                raise ValueError(f"ranges are not in order at {start}")
            if code not in index:
                index[code] = len(self._codes)
                self._codes.append(code)
            table[0].append(first)
            table[1].append(last)
            table[2].append(index[code])

    def __len__(self) -> int:
        return len(self._v4[0]) + len(self._v6[0])

    def lookup(self, address: str | None) -> str:
        """The country code of ``address``, or ``UNKNOWN``."""
        try:
            ip = ipaddress.ip_address(address or "")
        except ValueError:
            return UNKNOWN
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        starts, ends, codes = self._v6 if ip.version == 6 else self._v4
        n = int(ip)
        i = bisect.bisect_right(starts, n) - 1
        if i < 0 or n > ends[i]:
            return UNKNOWN
        return self._codes[codes[i]]

    @classmethod
    def load(cls, path: Path | str) -> "Countries | None":
        """The database at ``path``, gzipped or not; None, logged, if unreadable."""
        try:
            if str(path).endswith(".gz"):
                with gzip.open(path, "rt", encoding="ascii", newline="") as f:
                    countries = cls(f)
            else:
                with Path(path).open(encoding="ascii", newline="") as f:
                    countries = cls(f)
        # zlib.error: a .gz file whose compressed data is damaged (#178).
        except (OSError, ValueError, EOFError, zlib.error, csv.Error) as e:
            log.warning("country lookup is off: can't read %s: %s", path, e)
            return None
        log.info("country lookup: %d ranges from %s", len(countries), path)
        return countries
