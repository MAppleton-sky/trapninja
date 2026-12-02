FROM --platform=linux/amd64 registry.access.redhat.com/ubi8/python-312@sha256:359c03ce5c5d5b9849e4d48794376fbf30ad844690e95c245ee79d7dc59c67b6

USER 0
WORKDIR /opt/trapninja

# Scapy compiles BPF capture filters through libpcap; without it the sniffer
# fails with "libpcap is not available. Cannot compile filter".
RUN dnf install -y --setopt=install_weak_deps=0 libpcap \
    && dnf clean all \
    && rm -rf /var/cache/dnf \
    && ldconfig -p | grep -q 'libpcap\.so'

# PIP_MODE=offline (default) installs the checksum-verified wheelhouse;
# PIP_MODE=online installs the same pinned versions from the configured index
# (PIP_INDEX_URL / proxy settings apply), e.g. --build-arg PIP_MODE=online.
ARG PIP_MODE=offline
COPY dev/packages/rhel8.10-py312/ /tmp/wheelhouse/
RUN cd /tmp/wheelhouse \
    && if [ "$PIP_MODE" = "online" ]; then \
         python -m pip install --no-cache-dir -r requirements.lock; \
       else \
         sha256sum -c SHA256SUMS \
         && python -m pip install --no-index --find-links=/tmp/wheelhouse \
              -r requirements.lock; \
       fi \
    && rm -rf /tmp/wheelhouse \
    && python -c "import scapy, pysnmp, pyasn1, cryptography; from Crypto.Cipher import AES"

COPY src/trapninja/ /opt/trapninja/trapninja/
COPY src/VERSION /opt/trapninja/VERSION

ENV PYTHONPATH=/opt/trapninja \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TRAPNINJA_CONFIG=/etc/trapninja

# `capture start` runs tcpdump with a minimal environment, so this wrapper
# supplies the host library path and runs the host binary mounted at
# /opt/trapninja/host-bin/tcpdump. tcpdump drops privileges to the "tcpdump"
# account (uid/gid 72 on RHEL), which the UBI image lacks.
RUN groupadd -r -g 72 tcpdump \
    && useradd -r -u 72 -g 72 -d / -s /sbin/nologin tcpdump \
    && printf '%s\n' '#!/bin/sh' \
        'LD_LIBRARY_PATH=/opt/trapninja/host-lib64 exec /opt/trapninja/host-bin/tcpdump "$@"' \
        > /usr/sbin/tcpdump \
    && chmod 0755 /usr/sbin/tcpdump \
    && install -d -m 0750 /etc/trapninja /var/log/trapninja \
    && install -d -m 0700 /var/lib/trapninja /var/lib/trapninja/captures \
    && python -m trapninja.main daemon foreground --help >/dev/null

ENTRYPOINT ["python", "-m", "trapninja.main"]
CMD ["daemon", "foreground"]
