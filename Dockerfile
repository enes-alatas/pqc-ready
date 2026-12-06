# The pqc-ready CLI with the tools it needs: OpenSSL 3.5 and OpenSSH 10.0
# from Debian 13 (trixie). The base image is pinned by digest; change it on
# purpose, in its own PR. Digests:
# https://github.com/docker-library/repo-info/blob/master/repos/debian/remote/trixie-slim.md
# The Debian packages are not pinned: apt installs the current trixie and
# trixie-security versions at build time, so a rebuild picks up security
# fixes, and two builds can differ in those packages. Every scan records
# the OpenSSL and OpenSSH versions it ran with.
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

FROM ${BASE} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv python3-hatchling \
 && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml README.md LICENSE NOTICE /src/
COPY src /src/src
# The build backend comes from Debian, not PyPI, and the CLI has no
# dependencies, so nothing is downloaded from PyPI.
RUN cd /src && python3 -m hatchling build -t wheel -d /dist \
 && python3 -m venv /opt/pqc-ready \
 && /opt/pqc-ready/bin/pip install --no-index --no-deps /dist/*.whl

FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 openssl openssh-client ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 scanner
COPY --from=build /opt/pqc-ready /opt/pqc-ready
USER scanner
ENTRYPOINT ["/opt/pqc-ready/bin/pqc-ready"]
CMD ["--help"]
