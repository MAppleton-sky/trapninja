# Using TrapDojo (R1)

This guide covers the current commands for configuring and running TrapDojo.
Start with the same-host workflow if the sender and sink run on one Linux
server. Use the separate-host instructions when they run on different servers.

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

## Install or update TrapDojo

On an Ansible-managed lab host, use the separate automation repository's
[prepare-only TrapDojo deployment](https://github.com/sky-uk/gnoa-network-assurance-automation-ansible/blob/main/playbooks/trapdojo/README.md).
Deploy an image containing the current commands and the corresponding wrapper;
updating the source repository alone does not update a running lab host.
Deployment does not start a run or configure TrapNinja.

On the lab host, check the installed wrapper and image:

```sh
sudo trapdojo --help
sudo trapdojo run --help
```

For an interactive shortcut to the workflows below, run:

```sh
sudo trapdojo menu
```

The menu performs **one action per invocation**. Choose an action and enter
the run ID, such as `lab-004`; it supplies the standard `/config` and `/runs`
paths. It asks for the configured source mode and explicit permission before
granting `NET_RAW` or `NET_BIND_SERVICE`, and requires `RUN` confirmation
before sending traffic. Check that the source mode you enter matches the
scenario. The existing commands remain available for scripting or custom
paths. Deploy the updated Ansible wrapper before using the menu.

The following guided and separate-host instructions use this wrapper and
rootful Podman. Paths beginning `/config` and `/runs` are **container paths**:
they refer to `/etc/trapdojo` and `/var/lib/trapdojo/runs` on the host.

### Alternative: build an image manually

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

The container runs as UID `1001`. Ensure configuration files are readable and
the mounted run directory is writable by that UID. On SELinux-enforcing hosts,
set appropriate volume access labels and policies for the specific directories.

## Quick start: sender and sink on the same host

These steps use the installed wrapper. The sender and sink have the same
TrapDojo host IP; TrapNinja runs on a separate server.

With `sudo trapdojo menu`, choose **9** to create configuration if needed,
then choose **1** to run a test. To revisit its results, choose **2** and
select the same-host evidence layout. For older manual runs, option **2** also
allows you to enter the existing evidence filenames. The longer equivalent
commands are shown below.

### 1. Create or check the configuration

If you already have `/etc/trapdojo/scenario.json` and
`/etc/trapdojo/inventory.json`, keep using them and skip the creation command.
Otherwise, use a terminal on the TrapDojo server:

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

Set the generator target to TrapNinja's listener address and port; these must
match the SUT address and `trap_port` in the inventory. Separately, set the
sink bind address and port to the TrapDojo receiver, and configure TrapNinja
to forward to that address and port. For example, if both use port 162, the
inventory `trap_port` describes **TrapNinja's input**, while
`sink.listeners[].bind_port` describes **TrapDojo's receiver**. Changing the
sink port alone does not require changing `trap_port`.

### 2. Start the test

Use a fresh run ID and output directory for each run. For an approved spoofed
test with a sink on port 162:

```sh
sudo env TRAPDOJO_NET_RAW=1 TRAPDOJO_NET_BIND_SERVICE=1 trapdojo run \
  --scenario /config/scenario.json --inventory /config/inventory.json \
  --run-id lab-004 --output-dir /runs/lab-004 --confirm
```

For UDP source mode, omit `TRAPDOJO_NET_RAW=1`. For a sink port of 1024 or
higher, omit `TRAPDOJO_NET_BIND_SERVICE=1`. `--confirm` explicitly authorises
traffic; without it no test starts. The command creates the run directory and
manifest, waits for sink readiness, performs the required spoof probe when
applicable, and then runs the full test. A failed probe stops the run before
full traffic begins.

The command prints an observation summary when finished. Interrupted or failed
runs retain any evidence already written; use a fresh run ID and directory
for the next attempt. The host directory for this example is
`/var/lib/trapdojo/runs/lab-004`.

### 3. Read the results

To print the summary again later, use the files created by `run`:

```sh
sudo trapdojo summary \
  --scenario /config/scenario.json --inventory /config/inventory.json \
  --manifest /runs/lab-004/manifest.json \
  --generator-evidence /runs/lab-004/run-generator.jsonl \
  --sink-evidence /runs/lab-004/run-sink.json
```

The summary checks run identity, reports requested and achieved send rates,
accepted and abandoned sequences, observations, duplicates, socket drops and
rejections. Check `evidence_status` and `reasons` before interpreting the
stream results. `accepted_sequences_not_seen_at_sink` is an observation, **not**
proof of TrapNinja loss: filtering, routing and other destinations have not
been established. `evidence_status: VALID` is not a SUT pass; results remain
`NOT_QUALIFIED`. A missing, mismatched or invalid evidence file fails the
command rather than producing a success-shaped report.

For an older manually run test, substitute its actual evidence filenames,
such as `/runs/lab-003/generator.json` and `/runs/lab-003/sink.json`. Generator
evidence is JSON Lines even when its filename ends in `.json`.

## Sender and sink on separate hosts

There is no remote-control or automatic file-transfer service. Deploy the same
image and wrapper on both approved lab hosts. Configure the generator, sink
and TrapNinja addresses in the same scenario and inventory, and securely copy
identical configuration files to `/etc/trapdojo` on both hosts. Include any
referenced OID-mix file. Protect the community string and run evidence during
storage and transfer; the manifest's hashes detect mismatches but do not
authenticate the files. Set permissions so the container user can read them;
for example, copies owned by `root:root` can use mode `0640`. Apply the same
protection to any referenced OID-mix files.

The menu can shorten each step: choose **3** on the generator to create a
directory and manifest, and **4** on the sink to create its directory. After
securely copying the manifest, choose **5** on the sink and **6** on the
generator for a spoof probe. Copy the completed sink probe evidence to the
generator, then choose **7** on the sink and **8** on the generator for the
full run. For UDP mode, skip the probe. Finally copy the completed sink
evidence to the generator, choose **2**, and select the separate-host layout.
The menu does not transfer files or start the other host's process; run it
again for each action. Options **3** and **4** require a new directory, so
use a fresh run ID. The equivalent commands and required ordering follow.

The example below uses an approved **spoof** scenario and a sink on port 162.
Run each command on the named host. For UDP mode, skip the probe and omit
`TRAPDOJO_NET_RAW=1` and both probe-evidence arguments from the full generator
command. If the sink port is 1024 or higher, omit
`TRAPDOJO_NET_BIND_SERVICE=1` from both sink commands.

1. On **both hosts**, create a new writable directory for the run:

   ```sh
   sudo install -d -o root -g root -m 0770 /var/lib/trapdojo/runs/lab-005
   ```

2. On the **generator host**, prepare the manifest:

   ```sh
   sudo trapdojo prepare --scenario /config/scenario.json \
     --inventory /config/inventory.json --run-id lab-005 \
     --output /runs/lab-005/manifest.json
   ```

   Securely copy that exact manifest to
   `/var/lib/trapdojo/runs/lab-005/manifest.json` on the **sink host**.
   Do not prepare a second manifest there. If configuration changes, start a
   new run and prepare a new manifest.

3. On the **sink host**, start the probe receiver and wait for `READY`:

   ```sh
   sudo env TRAPDOJO_NET_BIND_SERVICE=1 trapdojo sink \
     --scenario /config/scenario.json --inventory /config/inventory.json \
     --manifest /runs/lab-005/manifest.json --probe --duration 60 \
     --output /runs/lab-005/probe-sink.json
   ```

   On the **generator host**, start the probe promptly:

   ```sh
   sudo env TRAPDOJO_NET_RAW=1 trapdojo generate \
     --scenario /config/scenario.json --inventory /config/inventory.json \
     --manifest /runs/lab-005/manifest.json --probe \
     --output /runs/lab-005/probe-generator.jsonl
   ```

   Wait for both commands to finish, then securely copy `probe-sink.json`
   from the sink's run directory into the generator's run directory. The
   probe sends at least 100 packets, or one per configured source if there
   are more than 100, at the lower of 100 tps and the scenario's minimum
   requested rate. Increase `--duration` to cover the probe and the time
   between starting the sink and generator. A passing probe requires at least
   95% overall delivery and valid sink-drop evidence; it does not independently
   prove delivery from every source. TrapNinja filtering or routing can cause
   this end-to-end probe to fail even when the network permits the sources.

4. On the **sink host**, start the full receiver and wait for `READY`:

   ```sh
   sudo env TRAPDOJO_NET_BIND_SERVICE=1 trapdojo sink \
     --scenario /config/scenario.json --inventory /config/inventory.json \
     --manifest /runs/lab-005/manifest.json --duration 360 \
     --output /runs/lab-005/sink.json
   ```

   Choose a duration long enough for the entire configured schedule,
   settlement, forwarding delay and the time needed to start the generator;
   360 seconds is only an example.

5. On the **generator host**, start the full test:

   ```sh
   sudo env TRAPDOJO_NET_RAW=1 trapdojo generate \
     --scenario /config/scenario.json --inventory /config/inventory.json \
     --manifest /runs/lab-005/manifest.json \
     --probe-generator-evidence /runs/lab-005/probe-generator.jsonl \
     --probe-sink-evidence /runs/lab-005/probe-sink.json \
     --output /runs/lab-005/generator.jsonl
   ```

   The generator checks the matching probe evidence before sending the full
   spoofed run. Wait for both processes to finish. Securely copy `sink.json`
   from the sink to the generator's run directory.

6. On the **generator host**, compare the observations:

   ```sh
   sudo trapdojo summary --scenario /config/scenario.json \
     --inventory /config/inventory.json --manifest /runs/lab-005/manifest.json \
     --generator-evidence /runs/lab-005/generator.jsonl \
     --sink-evidence /runs/lab-005/sink.json
   ```

Interpret the summary using the same limitations described above. Keep the
manifest and both roles' evidence, including generator `.partials` files,
securely for investigation.

## Manual configuration and direct Podman commands

The following is an alternative to the wrapper, using the same-host UDP
example. It does not automate a spoof probe.

### Prepare the example configuration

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
commands below. These copy commands overwrite files at those paths; use them
only when you do not need to preserve existing configuration.

```sh
sudo install -d -o root -g root -m 0770 /etc/trapdojo
sudo cp config.example/r1-same-host-inventory.example.json \
  /etc/trapdojo/inventory.json
sudo cp scenarios/r1-same-host-sut.example.json \
  /etc/trapdojo/scenario.json
sudo chown root:root /etc/trapdojo/inventory.json /etc/trapdojo/scenario.json
sudo chmod 0640 /etc/trapdojo/inventory.json /etc/trapdojo/scenario.json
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

### Create a run directory and manifest

Create a new run directory on the host. Existing output files are not
overwritten, so use a fresh directory for every run:

```sh
sudo install -d -o 1001 -g 0 -m 0770 /var/lib/trapdojo/runs/lab-001
```

Assuming the edited files are `/etc/trapdojo/inventory.json` and
`/etc/trapdojo/scenario.json`, validate them and create the shared manifest:

```sh
sudo podman run --rm --network=none --cap-drop=ALL \
  -v /etc/trapdojo:/config:ro,z \
  -v /var/lib/trapdojo/runs/lab-001:/runs:rw,z \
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

The `:z` mount option relabels these dedicated directories for SELinux
container access. Do not apply it to unrelated or shared system directories.
The directory command assumes rootful Podman without user-namespace remapping;
other setups must make the directory writable by the mapped container UID.

### Start the receiver, then the sender

In the first terminal, start the sink. Leave it running and wait for the JSON
`READY` message:

```sh
sudo podman run --rm --network=host --cap-drop=ALL \
  -v /etc/trapdojo:/config:ro,z \
  -v /var/lib/trapdojo/runs/lab-001:/runs:rw,z \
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
sudo podman run --rm --network=host --cap-drop=ALL \
  -v /etc/trapdojo:/config:ro,z \
  -v /var/lib/trapdojo/runs/lab-001:/runs:rw,z \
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

## Interpret the result and limitations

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
