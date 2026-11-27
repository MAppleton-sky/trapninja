# Container Deployment

TrapNinja's container image targets RHEL 8.10 x86_64 and Python 3.12. It is
built from the repository with Podman or another OCI-compatible builder, then
run by rootful Podman on the RHEL host. This repository provides the image
definition and a systemd Quadlet example; image publishing and pipeline
configuration are managed outside this repository.

## What the image contains

- TrapNinja application code from `src/trapninja/`; runtime configuration is
  supplied by the host and is not copied into the image.
- The pinned Python runtime dependencies from
  `dev/packages/rhel8.10-py312/requirements.lock`, installed offline after
  checksum verification.
- UBI 8.10 from Sky's Docker Hub proxy, pinned by its amd64 manifest digest.
- Python 3.12, pip and libpcap installed from the approved internal RHEL
  BaseOS and AppStream repositories, with RPM signature and TLS verification.

The OCI architecture name `linux/amd64` means Linux x86_64 on both Intel and
AMD CPUs. It is the correct target for an x86_64 RHEL 8.10 host, not ARM.

The host supplies BCC, its shared libraries, and the running kernel. The
Quadlet mounts the host BCC Python package, shared-library directory, BCC
headers, and matching kernel headers read-only. Keep host BCC and kernel
packages updated and aligned with the running kernel.

The build context excludes all runtime configuration files; only the host
configuration mount supplies `/etc/trapninja`. The BCC mounts are host-owned
runtime inputs and are not covered by the image's Python dependency checks.

## Build

Build from the repository root so the Python wheelhouse is available in the
context:

```bash
podman build --file Dockerfile --tag localhost/trapninja:0.13.1 .
```

The file is named `Dockerfile` for compatibility with the shared Concourse
build task. Podman supports this filename directly; the image remains
OCI-compatible and does not require Docker to run.

The build requires authenticated access, where required, to
`registry.cloud.sky/docker-hub/redhat/ubi8` and network access to both approved
internal RPM repositories:

- `https://up-0006424.bskyb.com/pulp/content/Sky/BBT/RHEL8_BBT_Composite/content/eus/rhel8/8.10/x86_64/baseos/os`
- `https://up-0006424.bskyb.com/pulp/content/Sky/BBT/RHEL8_BBT_Composite/content/eus/rhel8/8.10/x86_64/appstream/os`

The Dockerfile fixes DNF's `$releasever` to `8.10` and disables all other
repositories for installation. These repositories must provide `python3.12`,
`python3.12-pip`, `libpcap` and their dependencies, signed by Red Hat's trusted
RPM keys. TLS verification remains enabled; any required internal CA or
repository authentication must be supplied through the approved build
environment, not by disabling verification or committing credentials.

Python dependencies are installed offline from the committed wheelhouse.
Neither the build nor the resulting container requires access to
`registry.access.redhat.com`. Internal RPM repository contents can change, so
the pinned base and wheelhouse alone do not make the entire build immutable;
retain the built image by digest for deployment and rollback. Update the
pinned base digest through a reviewed change after checking its advisories.

The build checks the wheelhouse checksums and validates the foreground CLI
entry point. BCC is host-provided, so the build does not import it or load an
eBPF program; validate that integration on the target RHEL host.

Before publishing a release, scan the completed image against current
vulnerability data and deploy it by versioned tag or digest. The image scan
does not cover the BCC libraries, kernel or kernel headers bind-mounted from
the host; scan and patch those host packages through the RHEL host-management
process as well. This repository does not bundle an image scanner or pipeline.

## Host preparation

1. Install Podman, BCC and the matching RHEL kernel development packages.
   Ensure `/lib/modules/$(uname -r)/build` resolves to the headers for the
   running kernel and the listed BCC paths exist:

   ```bash
   sudo dnf install -y podman bcc bcc-tools python3-bcc \
     kernel-devel-$(uname -r) kernel-headers-$(uname -r)
   test -d /usr/lib/python3.6/site-packages/bcc
   test -d /usr/share/bcc
   ```

   The container uses these host BCC files through read-only mounts; they are
   not copied into the image. The host `/usr/lib64` directory is mounted at an
   alternate, read-only path for dynamic library resolution.
2. Create and populate the runtime configuration directory from the shipped
   defaults, then set the real interface, bind address, forwarding
   destinations, and any approved SNMPv3 credentials:

   ```bash
   sudo install -d -m 0750 /etc/trapninja /var/log/trapninja
   git archive HEAD src/config | sudo tar -x -C /etc/trapninja --strip-components=2
   sudo chmod 0750 /etc/trapninja
   sudo chmod 0600 /etc/trapninja/*.json
   ```

   Review every copied configuration file before enabling the service. Store
   credentials and secrets only in the protected host configuration directory;
   never add them to the image or repository.
3. Keep `capture_mode` set to `auto` to try eBPF first and use Scapy capture
   when eBPF cannot be initialized. Configure `interface` explicitly for
   production.

## Run with Podman

Host networking lets TrapNinja see the host interfaces and avoids Docker-style
port publishing. The container needs `NET_RAW` for packet capture. The Quadlet
below starts with that capability only, drops all other capabilities, uses a
read-only root filesystem, and provides writable runtime and log paths.

On RHEL 8 kernels, loading eBPF programs may additionally require
`SYS_ADMIN`. This is a broad capability: enable it only after the host security
owner approves the risk. In `deploy/podman/trapninja.container`, add this line
under `[Container]` to enable that mode:

```ini
AddCapability=SYS_ADMIN
```

Without that capability, the application still tries eBPF and reports its
failure before falling back to Scapy. Do not use `--privileged` as a shortcut.
Qualify the eBPF path, packet loss counters and fallback behavior on the target
RHEL kernel before production use.

Install the Quadlet and start the generated systemd service:

```bash
sudo install -D -m 0644 deploy/podman/trapninja.container \
  /etc/containers/systemd/trapninja.container
sudo systemctl daemon-reload
sudo systemctl start trapninja.service
sudo systemctl status trapninja.service
sudo journalctl -u trapninja.service
```

For another release or deployment-managed image, update the Quadlet's `Image=`
value to the versioned or digest-qualified image reference managed by your
deployment process. Avoid mutable tags such as `latest`.
Changes to the Quadlet require `systemctl daemon-reload` and a service restart.

## Runtime notes

- The Quadlet uses rootful Podman because raw packet capture and eBPF require
  host-level networking and capabilities. The service does not use
  `--privileged`.
- Host configuration is mounted read-only at `/etc/trapninja`; logs and
  Prometheus textfile metrics persist under `/var/log/trapninja`. The PID and
  runtime-version files live in the container's temporary `/run`.
- The host's `/lib/modules` and `/usr/src/kernels` mounts are read-only and
  required for BCC's kernel-header discovery.
- With host networking, firewall policy and configured bind addresses apply
  to the host network namespace. Review [SECURITY.md](SECURITY.md) before
  exposing listeners.
- Redis remains disabled for this deployment profile. The container does not
  start Redis or enable cache behavior.
- Validate eBPF operation and throughput on RHEL 8.10. A successful image build
  does not prove that the running kernel, SELinux policy, capabilities, headers
  or selected interface permit eBPF attachment.
