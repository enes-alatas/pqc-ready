# The pqc-ready CLI with the tools it needs: OpenSSL 3.5 and OpenSSH 10.0
# from Debian 13 (trixie). `docker build .` gives the CLI image;
# `docker build --target web .` gives the web app. The base image is pinned
# by digest; change it on purpose, in its own PR. Digests:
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
COPY docs/METHODOLOGY.md docs/QUESTIONNAIRE.md /src/docs/
# The build backend comes from Debian, not PyPI, and the CLI has no
# dependencies, so nothing is downloaded from PyPI.
RUN cd /src && python3 -m hatchling build -t wheel -d /dist \
 && python3 -m venv /opt/pqc-ready \
 && /opt/pqc-ready/bin/pip install --no-index --no-deps /dist/*.whl

# The web app: the same install plus its dependencies from
# requirements-web.txt, which pins every package by hash (CI checks it
# against uv.lock). Wheels only, so nothing is compiled.
FROM build AS build-web
COPY requirements-web.txt /src/
RUN /opt/pqc-ready/bin/pip install --no-deps --require-hashes --only-binary :all: \
    -r /src/requirements-web.txt

FROM ${BASE} AS web
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 scanner
COPY --from=build-web /opt/pqc-ready /opt/pqc-ready
# Where the operator's visitor stats are kept, if they are turned on
# (docs/DEPLOY.md). A volume mounted here starts with this owner.
RUN mkdir /data && chown scanner:scanner /data
USER scanner
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s \
  CMD ["/opt/pqc-ready/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4)"]
# One process: the scan queue and the scan limits live in its memory.
# --proxy-headers takes the client address from X-Forwarded-For only when
# the request comes from an address in FORWARDED_ALLOW_IPS (uvicorn's
# setting, default 127.0.0.1): set it to the reverse proxy's address.
ENTRYPOINT ["/opt/pqc-ready/bin/uvicorn", "pqc_ready.web:app", "--proxy-headers", "--no-server-header"]
CMD ["--host", "0.0.0.0", "--port", "8000"]

# The CLI, the default target.
FROM ${BASE}
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 openssl openssh-client ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 10001 scanner
COPY --from=build /opt/pqc-ready /opt/pqc-ready
USER scanner
ENTRYPOINT ["/opt/pqc-ready/bin/pqc-ready"]
CMD ["--help"]
