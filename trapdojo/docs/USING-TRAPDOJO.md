# Using TrapDojo (R1)

This guide covers building TrapDojo, preparing a run, and starting its sender
and receiver. The example runs both roles on one Linux server and sends traps
through a remote TrapNinja server.

> **R1 is a lab build, not a qualified performance test system.** The current
> release can generate and receive traffic, but it does not collect TrapNinja
> counters or produce a TrapNinja pass/fail verdict. Do not treat successful
> commands or sink evidence as proof that TrapNinja handled every trap.

## What runs where

**SUT** means **System Under Test**: the application whose behavior is being
tested. In this guide, the SUT is the remote TrapNinja server. TrapDojo's
sender sends traps to the SUT, and TrapDojo's sink receives traps that
TrapNinja forwards.

```text
TrapDojo Linux server                  Remote TrapNinja server
  sender  ───── SNMPv2c traps ───────> TrapNinja:162
  receiver <── forwarded traps ─────── TrapNinja
           listens on :10162
```

TrapNinja must be configured to forward to the TrapDojo server on UDP port
`10162` (or the port selected in the scenario). Allow the required UDP traffic
through the lab firewalls in both directions. The example uses documentation
addresses and a placeholder community string; replace them with approved lab
values before use.

For manual operation, TrapDojo uses one image but **two container instances**:
one runs `sink` and one runs `generate`. The same-host `run` command instead
starts both roles inside one container. On Linux, `--network=host` gives the
roles access to the host's network interfaces. The example uses ordinary UDP
source mode, so it does not need `NET_RAW`.

## Requirements and safety

- An approved, isolated Linux lab host with Podman or Docker.
- Route and firewall access from TrapDojo to TrapNinja's SNMP listener, and
  from TrapNinja back to the TrapDojo sink.
- Permission to configure TrapNinja's forwarding destination.
- An approved SNMPv2c community string. Avoid committing real credentials or
  using production communities in example files.
- A unique run ID and writable directory for run manifests and evidence.

Do not point a load test at production. Start with a low rate and increase it
only after the lab owner approves the target, rate and test window. The
inventory is an operator-provided allowlist; it does not enforce network
isolation or firewall rules.

## 1. Build or load the image

From the repository's `trapdojo/` directory, build the image:

```sh
podman build -t trapdojo:r1-dev -f containers/Dockerfile .
```

Check that the CLI starts:

```sh
podman run --rm --network=none --cap-drop=ALL trapdojo:r1-dev --help
```

The pipeline-built image can be used instead of the local image:
`registry.cloud.sky/network_oss/trapdojo:stage`. For an air-gapped lab, transfer
the image using the site's approved process.

For an Ansible-managed lab host, the separate automation repository provides a
[prepare-only TrapDojo deployment](https://github.com/sky-uk/gnoa-network-assurance-automation-ansible/blob/main/playbooks/trapdojo/README.md).
It installs a `trapdojo` wrapper but does not start a run or configure
TrapNinja. Its README explains how to use the wrapper instead of the direct
Podman commands below.

The container runs as UID `1001`. Ensure configuration files are readable and
the mounted run directory is writable by that UID. On SELinux-enforcing hosts,
set appropriate volume access labels and policies for the specific directories.

## Guided setup and same-host run

The Ansible-installed `trapdojo` wrapper can create new configuration files
interactively. Use a terminal on the TrapDojo server:

```sh
sudo trapdojo configure \
  --scenario /config/scenario.json --inventory /config/inventory.json
```

The assistant asks for the generator, sink and TrapNinja addresses, ports,
rate and duration, lab approval and an operator-declared sink ceiling. That
ceiling is **not** verified or qualified by TrapDojo. It reads the SNMPv2c
community without echo and creates new files with mode `0600`; it will not
overwrite existing files. For spoof mode, it separately asks for approved and
requested source IP lists and explicit network approval. It validates the
files but does not send traffic or configure TrapNinja.

When generator and sink use the **same host IP**, start an approved test with
one explicit command. This creates a new run directory and manifest, waits for
sink readiness, performs the mandatory spoof probe when needed, and then runs
the test. It waits for the sink to finish and prints an observation summary:

```sh
sudo env TRAPDOJO_NET_RAW=1 TRAPDOJO_NET_BIND_SERVICE=1 trapdojo run \
  --scenario /config/scenario.json --inventory /config/inventory.json \
  --run-id lab-004 --output-dir /runs/lab-004 --confirm
```

Omit `TRAPDOJO_NET_RAW=1` for UDP source mode and omit
`TRAPDOJO_NET_BIND_SERVICE=1` when the sink uses an unprivileged port. The
environment variables grant only the indicated capabilities; spoof mode still
requires an approved source list and a passing probe. `--confirm` explicitly
authorises traffic. The output directory must not already exist. Interrupted
or failed runs retain their evidence; choose a fresh run ID and directory for
the next attempt.

The wrapper and application image must both be updated to a version that
supports these commands. On separate generator and sink hosts, use the manual
steps below and securely transfer the same manifest and probe evidence as
described in the [two-host direct self-check](../README.md#two-host-direct-r1-self-check).
There is no automatic remote-control service or file transfer.

### Summarise an existing run

After both roles finish, use the matching manifest and evidence files:

```sh
sudo trapdojo summary \
  --scenario /config/scenario.json --inventory /config/inventory.json \
  --manifest /runs/lab-003/manifest.json \
  --generator-evidence /runs/lab-003/generator.json \
  --sink-evidence /runs/lab-003/sink.json
```

The summary checks run identity, reports requested and achieved send rates,
accepted and abandoned sequences, observations, duplicates, socket drops and
rejections. `accepted_sequences_not_seen_at_sink` is an observation, **not**
proof of TrapNinja loss: filtering, routing and other destinations have not
been established. `evidence_status: VALID` is not a SUT pass; results remain
`NOT_QUALIFIED`. A missing, mismatched or invalid evidence file fails the
command rather than producing a success-shaped report.

## Manual setup and separate role commands

The commands in the remainder of this guide remain available when you need
manual control, including deployments on separate hosts.

## 2. Prepare the example configuration

Use the paired example files:

- [Same-host inventory](../config.example/r1-same-host-inventory.example.json)
- [Same-host scenario](../scenarios/r1-same-host-sut.example.json)

### What the files are for

These are two different inputs, not two copies of the same settings:

| File | Purpose | Example contents |
|---|---|---|
| **Inventory** | Describes the approved lab endpoints and their addresses. It is an allowlist used when TrapDojo validates the scenario; it does not discover hosts, configure TrapNinja, or enforce firewall isolation. | `dojo-01` is the TrapDojo machine; `trapninja-01` is the TrapNinja machine. Their `address_ip` values and lab `tags` describe where the run is allowed. |
| **Scenario** | Describes one test: which inventory entries take part, where generated traps go, where forwarded traps should arrive, and how much traffic to send. | The `generator.target_ip` is TrapNinja's address. The `sink.listeners` address is TrapDojo's address. The `profile` sets the rate and duration. |

The host names in the scenario are **keys** that must exist under
`inventory.hosts`. They need not be DNS names. For this same-host example,
`generator` and `sink` both refer to `dojo-01`, while `sut_primary` refers to
the remote `trapninja-01`. The selected hosts must share a tag named in
`safety.lab_allowlist`; this makes the intended lab boundary explicit in the
configuration.

The main scenario fields mean:

- `kind: "sut"` says the target is TrapNinja. `hosts.sut_primary` identifies
  its inventory entry.
- `generator.target_ip` and `generator.target_port` are the **TrapNinja input**
  address and SNMP port. They must match the SUT address and `trap_port` in the
  inventory.
- `sink.listeners[].bind_ip` and `bind_port` are the **TrapDojo receiver**
  address and port. The bind IP must match the inventory address for the
  `hosts.sink` entry. Configure TrapNinja separately to forward traps to this
  address and port.
- `generator.profile` sets the traffic rate and time. The example is a
  constant 100 traps/second for 10 seconds.
- `generator.sources.requested_mode: "udp"` uses the generator host's own IP.
  The inventory's `labs.<lab>.source_ips` list is only needed when configuring
  spoof mode; this example leaves it empty.
- `generator.community` is the SNMPv2c community used to build the generated
  traps. Replace the placeholder with an approved **lab-only** value; it is
  not a password field, and TrapDojo does not retrieve it from TrapNinja.
- `safety.safe_rate_ceiling_tps` is the scenario's configured safety guard.
  `sink.qualified_ceiling_tps` is an operator-entered sink limit, not a
  measured or certified capacity value.

### Copy and edit the example files

From the `trapdojo/` directory, copy the examples to the paths used in the
commands below:

```sh
sudo install -d -m 0750 /etc/trapdojo
sudo cp config.example/r1-same-host-inventory.example.json \
  /etc/trapdojo/inventory.json
sudo cp scenarios/r1-same-host-sut.example.json \
  /etc/trapdojo/scenario.json
```

Edit `/etc/trapdojo/inventory.json` and `/etc/trapdojo/scenario.json` on the
TrapDojo host. In the example, change these values consistently:

1. Replace `192.0.2.20` with the TrapDojo server's lab address.
2. Replace `192.0.2.30` in the inventory and scenario with the remote TrapNinja
   address, and set the inventory `trap_port` and scenario `target_port` to
   TrapNinja's actual SNMP listener port.
3. Replace `REPLACE_WITH_LAB_COMMUNITY` with the approved lab community.
4. Ensure the `dojo-01` and `trapninja-01` inventory entries share a tag named
   in `safety.lab_allowlist`. If you rename either inventory key, update the
   corresponding name under `hosts` in the scenario too.
5. Configure TrapNinja to forward to the TrapDojo server address on UDP `10162`.
   If you change the sink port, change `sink.listeners[].bind_port` in the
   scenario and TrapNinja's forwarding destination.
6. Confirm the test rate is within the lab's approved ceiling. The example
   starts at 100 traps/second for 10 seconds. `qualified_ceiling_tps` is an
   operator-supplied limit, not a ceiling measured or certified by TrapDojo.

The `192.0.2.0/24` network is reserved for documentation. The sample values
will not work as real endpoints.

### How TrapDojo uses the files

`prepare` reads the scenario and inventory, validates their relationships and
creates a run-specific `manifest.json`. The manifest records hashes of both
input files, the selected lab, run identity, generated source ports, and the
validated traffic epochs. It is a record of the prepared run; it is not a
replacement for either input file and does not configure TrapNinja.

Before opening sockets, `generate` and `sink` each read the same scenario,
inventory and manifest. They check that the input-file hashes and run details
still match. If you edit either input after preparing, prepare a **new run**
and use its new manifest. On a two-host rig, securely copy the same scenario,
inventory and manifest to both hosts; the files must be byte-for-byte identical.
The hashes detect accidental mismatch, but do not authenticate files or protect
their transfer.

## 3. Create a run directory and manifest

Create a new run directory on the host. Existing output files are not
overwritten, so use a fresh directory for every run:

```sh
mkdir -p /var/lib/trapdojo/runs/lab-001
```

Assuming the edited files are `/etc/trapdojo/inventory.json` and
`/etc/trapdojo/scenario.json`, validate them and create the shared manifest:

```sh
podman run --rm --network=none --cap-drop=ALL \
  -v /etc/trapdojo:/config:ro \
  -v /var/lib/trapdojo/runs/lab-001:/runs:rw \
  trapdojo:r1-dev prepare \
  --scenario /config/scenario.json \
  --inventory /config/inventory.json \
  --run-id lab-001 \
  --output /runs/manifest.json
```

If `prepare` reports an error, fix the configuration before running either
role. For example, it will reject a target address that does not match the
TrapNinja inventory entry or a sink bind address that does not match the
TrapDojo inventory entry. Both containers below use the same mounted files and
manifest.

## 4. Start the receiver, then the sender

In the first terminal, start the sink. Leave it running and wait for the JSON
`READY` message:

```sh
podman run --rm --network=host --cap-drop=ALL \
  -v /etc/trapdojo:/config:ro \
  -v /var/lib/trapdojo/runs/lab-001:/runs:rw \
  trapdojo:r1-dev sink \
  --scenario /config/scenario.json \
  --inventory /config/inventory.json \
  --manifest /runs/manifest.json \
  --duration 60 \
  --output /runs/sink.json
```

The sink needs at least the scenario's traffic duration; allow extra time for
operator start-up and for TrapNinja to forward packets. The example listens
for 60 seconds.

In a second terminal, start the sender:

```sh
podman run --rm --network=host --cap-drop=ALL \
  -v /etc/trapdojo:/config:ro \
  -v /var/lib/trapdojo/runs/lab-001:/runs:rw \
  trapdojo:r1-dev generate \
  --scenario /config/scenario.json \
  --inventory /config/inventory.json \
  --manifest /runs/manifest.json \
  --output /runs/generator.jsonl
```

The sender's completion message means the generator finished; it is **not** a
TrapNinja verdict. The sink writes observations and local socket-drop evidence
to `sink.json`. Keep the entire run directory, including
`generator.jsonl.partials`, for inspection. Evidence and packet captures may
contain SNMP community information; restrict access and retention accordingly.

## 5. Interpret the result and limitations

This R1 workflow exercises the TrapDojo sender, TrapNinja forwarding path and
TrapDojo receiver, but there is no R1 command that turns this `kind: sut` run
into an end-to-end TrapNinja pass/fail result. Sink evidence marked `VALID`
only means the sink's own drop and rejection checks passed; it does not prove
TrapNinja lost no traps.

Running sender and receiver on one host is convenient for functional or
exploratory tests, but both consume the same CPU and network resources. That
can limit the offered or received rate and makes this setup unsuitable for
qualifying TrapNinja capacity. R1 qualification still requires tests on the
actual lab hardware with separate rig capacity evidence.

The current R1 generator supports SNMPv2c, constant-rate and scheduled-ramp
profiles, and UDP or explicitly approved spoofed source addresses. A ramp is
time-driven; it does not stop automatically when TrapNinja fails. Spoofing
requires explicit firewall-approved source IPs, `NET_RAW`, and a successful
probe for the same manifest. Do not start with spoofing unless the lab network
owner has approved it.

For a direct TrapDojo-to-sink smoke test and pcap checks, see the
[R1 self-check section in the README](../README.md#two-host-direct-r1-self-check).
That workflow checks the rig-to-sink path; it is not a TrapNinja performance
verdict.

## Keeping this guide current

When changing TrapDojo CLI commands, scenario or inventory fields, container
requirements, or run evidence, update this guide and its paired example files in
the same change. Verify the documented examples with `trapdojo prepare` and
keep the R1 limitations explicit until the relevant feature is implemented and
tested.
