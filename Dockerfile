FROM --platform=linux/amd64 registry.access.redhat.com/ubi8/python-312@sha256:359c03ce5c5d5b9849e4d48794376fbf30ad844690e95c245ee79d7dc59c67b6

USER 0
WORKDIR /opt/trapninja

COPY dev/packages/rhel8.10-py312/ /tmp/wheelhouse/
RUN cd /tmp/wheelhouse \
    && sha256sum -c SHA256SUMS \
    && python -m pip install --no-index --find-links=/tmp/wheelhouse \
        -r requirements.lock \
    && rm -rf /tmp/wheelhouse

COPY src/trapninja/ /opt/trapninja/trapninja/
COPY src/VERSION /opt/trapninja/VERSION

ENV PYTHONPATH=/opt/trapninja \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TRAPNINJA_CONFIG=/etc/trapninja

# The host-mounted RHEL tcpdump (used by `capture start`) drops privileges to
# the "tcpdump" account (uid/gid 72 on RHEL), which the UBI image lacks.
RUN groupadd -r -g 72 tcpdump \
    && useradd -r -u 72 -g 72 -d / -s /sbin/nologin tcpdump \
    && install -d -m 0750 /etc/trapninja /var/log/trapninja \
    && install -d -m 0700 /var/lib/trapninja /var/lib/trapninja/captures \
    && python -m trapninja.main daemon foreground --help >/dev/null

ENTRYPOINT ["python", "-m", "trapninja.main"]
CMD ["daemon", "foreground"]
