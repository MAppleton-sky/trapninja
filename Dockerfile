FROM --platform=linux/amd64 registry.cloud.sky/docker-hub/redhat/ubi8:8.10@sha256:8d015665d5bf89f038f46eb781976da126239ba7969b50949601162e1d8fecc5

USER 0
WORKDIR /opt/trapninja

RUN printf '%s\n' \
        '[sky-baseos]' \
        'name=Sky RHEL 8.10 BaseOS' \
        'baseurl=https://up-0006424.bskyb.com/pulp/content/Sky/BBT/RHEL8_BBT_Composite/content/eus/rhel8/$releasever/x86_64/baseos/os' \
        'enabled=1' \
        'gpgcheck=1' \
        'gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release' \
        'sslverify=1' \
        'skip_if_unavailable=0' \
        '' \
        '[sky-appstream]' \
        'name=Sky RHEL 8.10 AppStream' \
        'baseurl=https://up-0006424.bskyb.com/pulp/content/Sky/BBT/RHEL8_BBT_Composite/content/eus/rhel8/$releasever/x86_64/appstream/os' \
        'enabled=1' \
        'gpgcheck=1' \
        'gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-redhat-release' \
        'sslverify=1' \
        'skip_if_unavailable=0' \
        > /etc/yum.repos.d/sky-rhel8.repo \
    && dnf --releasever=8.10 --disablerepo='*' \
        --enablerepo=sky-baseos,sky-appstream \
        --setopt=install_weak_deps=False --setopt=tsflags=nodocs \
        install -y python3.12 python3.12-pip libpcap \
    && dnf clean all

COPY dev/packages/rhel8.10-py312/ /tmp/wheelhouse/
RUN cd /tmp/wheelhouse \
    && sha256sum -c SHA256SUMS \
    && python3.12 -m pip install --no-index --find-links=/tmp/wheelhouse \
        -r requirements.lock \
    && python3.12 -m pip check \
    && rm -rf /tmp/wheelhouse

COPY src/trapninja/ /opt/trapninja/trapninja/
COPY src/VERSION /opt/trapninja/VERSION

ENV PYTHONPATH=/opt/trapninja \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TRAPNINJA_CONFIG=/etc/trapninja

RUN install -d -m 0750 /etc/trapninja /var/log/trapninja \
    && python3.12 -m trapninja.main daemon foreground --help >/dev/null

ENTRYPOINT ["python3.12", "-m", "trapninja.main"]
CMD ["daemon", "foreground"]
