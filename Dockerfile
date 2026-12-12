# Build: docker build --pull --build-arg PATCHED_AT=$(date +%s) --build-arg REVISION=$(git rev-parse HEAD) -t its-always-dns .
# Run:   docker run -d --name its-always-dns --restart unless-stopped \
#     --env-file agent.env \
#     -v its-always-dns-data:/var/lib/its-always-dns \
#     -p 8765:8765 \
#     its-always-dns
#
# agent.env holds the settings in .env.example (the deploy workflow renders it from repo variables and secrets).

FROM python:3.13-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
ENV TZ=America/New_York

ARG DEBIAN_FRONTEND=noninteractive
ARG PATCHED_AT=unknown
RUN echo "Patching the base OS ($PATCHED_AT)" \
 && apt-get update \
 && apt-get -y full-upgrade \
 && apt-get install -y --no-install-recommends ca-certificates tzdata \
 && ln -snf "/usr/share/zoneinfo/$TZ" /etc/localtime && echo "$TZ" > /etc/timezone \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

RUN groupadd --system its-always-dns \
 && useradd --system --gid its-always-dns --home-dir /var/lib/its-always-dns --shell /usr/sbin/nologin its-always-dns \
 && install -d -o its-always-dns -g its-always-dns /var/lib/its-always-dns

WORKDIR /opt/its-always-dns/app
COPY requirements.txt ./
RUN pip install -r requirements.txt
COPY its_always_dns/ ./its_always_dns/
ARG REVISION=unknown
RUN echo "$REVISION" > REVISION

USER its-always-dns
VOLUME ["/var/lib/its-always-dns"]
EXPOSE 8765 8080
HEALTHCHECK --interval=60s --timeout=15s --start-period=2m --retries=5 \
  CMD ["python", "-m", "its_always_dns.health"]
CMD ["python", "-m", "its_always_dns"]
