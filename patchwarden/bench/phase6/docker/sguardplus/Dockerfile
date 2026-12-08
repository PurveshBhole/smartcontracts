# sGuard+ (TOSEM 2024) pinned: github.com/gcf3711/sGuardPlus @ e23119347b47a9d1ad53cd23624a73b4abd2a39d
# Documented requirements (README): Python 3.8, Node 16, pip install -r requirements.txt, npm install, solc-select.
FROM public.ecr.aws/docker/library/python:3.8-slim@sha256:1d52838af602b4b5a831beb13a0e4d073280665ea7be7f69ce2382f29c5a613f
ARG HTTPS_PROXY
ARG HTTP_PROXY
# proxy-ca.crt: the CA bundle every TLS client in the build must trust (it is set as SSL_CERT_FILE etc. below): the
# build host's intercepting-proxy CA bundle, or the system bundle (/etc/ssl/certs/ca-certificates.crt) without such a
# proxy. The builder places it in a separate build context; it is never part of the repository or the archive.
COPY proxy-ca.crt /usr/local/share/ca-certificates/proxy-ca.crt
ENV REQUESTS_CA_BUNDLE=/usr/local/share/ca-certificates/proxy-ca.crt \
    PIP_CERT=/usr/local/share/ca-certificates/proxy-ca.crt \
    NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/proxy-ca.crt \
    SSL_CERT_FILE=/usr/local/share/ca-certificates/proxy-ca.crt \
    CURL_CA_BUNDLE=/usr/local/share/ca-certificates/proxy-ca.crt \
    GIT_SSL_CAINFO=/usr/local/share/ca-certificates/proxy-ca.crt
RUN apt-get update && apt-get install -y --no-install-recommends git curl xz-utils ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://nodejs.org/dist/v16.20.2/node-v16.20.2-linux-x64.tar.xz | tar -xJ -C /usr/local --strip-components=1
RUN git clone --filter=blob:none --no-checkout https://github.com/gcf3711/sGuardPlus /opt/sguardplus \
    && cd /opt/sguardplus && git sparse-checkout set --no-cone '/*' '!/datasets/' \
    && git checkout e23119347b47a9d1ad53cd23624a73b4abd2a39d
WORKDIR /opt/sguardplus
# Build toolchain only: requirements.txt pins pysha3==1.0.2, which has no prebuilt wheel for Python 3.8 and is compiled
# from source. This adds no code to sGuard+ and changes none of its logic.
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
# DOCUMENTED DEVIATION: the published requirements.txt names a non-existent package "excrytic-compile==0.2.2";
# the evident intent is crytic-compile==0.2.2 (required by slither-analyzer 0.8.1). Only that name is corrected.
RUN sed -i 's/^excrytic-compile==/crytic-compile==/' requirements.txt && pip install --no-cache-dir -r requirements.txt
# solc-select 0.2.1 downloads with urllib's default User-Agent, which binaries.soliditylang.org now refuses (HTTP 403).
# The SAME official binaries are fetched with curl into solc-select 0.2.1's artifact layout (~/.solc-select/artifacts/
# solc-<version>) and checked against the sha256 published in list.json; `solc-select use` then works unchanged.
RUN set -e; mkdir -p /root/.solc-select/artifacts; cd /root/.solc-select/artifacts; \
    curl -fsSL https://binaries.soliditylang.org/linux-amd64/list.json -o /tmp/list.json; \
    for v in 0.4.25 0.4.26; do \
      f=$(python -c "import json,sys; print(json.load(open('/tmp/list.json'))['releases'][sys.argv[1]])" "$v"); \
      h=$(python -c "import json,sys; d=json.load(open('/tmp/list.json')); print(next(b['sha256'] for b in d['builds'] if b['path'] == sys.argv[1])[2:])" "$f"); \
      curl -fsSL "https://binaries.soliditylang.org/linux-amd64/$f" -o "solc-$v"; \
      echo "$h  solc-$v" | sha256sum -c -; chmod 775 "solc-$v"; \
    done; \
    rm /tmp/list.json; solc-select use 0.4.25
ENTRYPOINT []
