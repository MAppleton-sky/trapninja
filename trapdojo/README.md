# TrapDojo — TrapNinja Load Test Rig

> **Status:** R1 generator, sink and direct self-check are available for
> controlled lab testing. R1 is **not qualified**: two-host throughput,
> packet-capture and runtime-parity evidence is still required.

TrapDojo is a standalone load-testing rig for **TrapNinja**. It runs alongside TrapNinja in this repository during initial design and R0/R1 development, and will move to its own repository when the R2 exit criterion is met.

## Documentation

Start here depending on your audience:

| Reader | Start with | Approx read time |
|---|---|---|
| Operators setting up and running the current R1 build | [docs/USING-TRAPDOJO.md](docs/USING-TRAPDOJO.md) | 10 minutes |
| Anyone new to TrapDojo — NOC ops leads, PMs, sponsors, security reviewers, auditors | [docs/Overview-TestRig.md](docs/Overview-TestRig.md) | 10 minutes |
| Engineering / architecture reviewers | [docs/HighLevel-TestRig.md](docs/HighLevel-TestRig.md) | 30 minutes |
| Developers implementing the rig | [docs/LowLevel-TestRig.md](docs/LowLevel-TestRig.md) | 60 minutes |

The Overview is deliberately kept jargon-free; the HLD and LLD describe the
target design. This README documents the currently implemented commands.

## Directory layout

The layout mirrors what will exist in the standalone TrapDojo repo when the split happens.
The R0 core, R1 runtime and a development OCI image are implemented. A local
operator workflow coordinates the same-host sender and sink; remote
orchestration, TrapNinja counter collection and SUT verdicts remain R2 work.

```
trapdojo/
├── docs/                  # Operator guide, overview and design documents
├── src/                   # R0+ Python source (packages per the LLD)
├── dev/
│   ├── tests/             # R0+ unit + integration tests
│   └── scripts/           # offline test dependency downloads
├── config.example/        # example configs (per-host config, scenarios)
├── scenarios/             # scenario JSON files
│   └── oid-mixes/         # weighted OID pools referenced by scenarios
├── containers/
│   └── Dockerfile         # single OCI image, R1 commands
└── README.md              # this file
```

## Running the tests

From `trapdojo/`, with Python 3.12 or newer:

```sh
python3 -m pip install -r dev/requirements-test.txt
python3 -m pytest -c pyproject.toml
```

For offline testing, on a connected machine matching the target operating system,
architecture and Python version, run `sh dev/scripts/download-packages.sh WHEEL_DIR`.
Transfer the wheel directory and install with
`python3 -m pip install --no-index --find-links=WHEEL_DIR -r dev/requirements-test.txt`.
These are test-only dependencies; no packages are installed on TrapNinja.

The current core exercises SNMPv2c templates and synthetic ledger, routing and
reconciliation data, including partial-send and epoch-boundary tests. Synthetic
verdicts require matching finalized ledgers and explicit counter isolation;
delivery obligations come from ledger-backed routing inputs. The R1 runtime
does not collect real SUT counters or load live TrapNinja routing configuration.

R1 source selection accepts explicit IPv4 addresses checked against an approved
lab inventory list; it does not infer a pool from a CIDR. The inventory is not
proof that a firewall permits those addresses: network approval and a live
probe are still required before spoofed traffic. Inventory membership is an
operator-supplied safeguard, not proof that the target is isolated from
production. The loopback smoke check sends only to an ephemeral port on
`127.0.0.1`.

## R1 loopback smoke check

From `trapdojo/`, using the test virtual environment:

```sh
PYTHONPATH=src .venv/bin/python -m trapdojo selfcheck --loopback --rate 100 --duration 1
```

The check reports `NOT_QUALIFIED` even when its loopback integrity passes.
On macOS, where Linux socket-drop counters are unavailable, integrity is
`INCOMPLETE` and the command exits with status 2. A failed integrity check exits
with status 1. This is not a TrapNinja test.

A development image can be built from the same repository without modifying
the TrapNinja image:

```sh
podman build -t trapdojo:r1-dev -f containers/Dockerfile .
podman run --rm --network=none trapdojo:r1-dev selfcheck --loopback --rate 100 --duration 1
```

The image is Linux/amd64, uses the pinned UBI Python base also used by
TrapNinja, and installs no runtime dependencies. Linux/amd64 emulation on an
ARM host is not performance qualification.

## Two-host direct R1 self-check

The generator and sink run on separate lab hosts, not on TrapNinja. These
commands are a development workflow, not an R1 qualification claim.

1. Copy [config.example/inventory.json](config.example/inventory.json) and
   [scenarios/r1-selfcheck.example.json](scenarios/r1-selfcheck.example.json)
   into a protected lab configuration directory. Replace every documentation
   IP, the community placeholder and the lab tag with real **approved lab**
   values. `pool_ips` must be a subset of that lab's explicit `source_ips` and
   must be permitted by the network firewall. No CIDR expansion is performed.
   The scenario contains a community string and captures contain it on the
   wire; restrict access to both. The sink and generator must receive identical
   scenario, inventory and referenced OID-mix file bytes.
   The manifest hashes detect accidental changes; they do not authenticate
   files. Protect evidence, manifests and transfers against tampering.
2. Build the image as above; export it with `podman save -o trapdojo-r1-dev.tar
   trapdojo:r1-dev` and transfer/load it using your approved air-gap process.
   Use the same image on both hosts. The image defaults to UID 1001; ensure the
   configuration is readable and the run directory is writable by that UID.
   On SELinux-enforcing hosts, configure appropriate volume labels and policies
   without relabelling shared system directories indiscriminately.
3. On the generator, create a fresh manifest. Here `/etc/trapdojo` contains
   `scenario.json` and `inventory.json`, and `/var/lib/trapdojo/runs` is the
   run directory. Copy the manifest to the sink before starting it:

   ```sh
   podman run --rm --network=none --cap-drop=ALL \
     -v /etc/trapdojo:/config:ro -v /var/lib/trapdojo/runs:/runs:rw \
     trapdojo:r1-dev prepare --scenario /config/scenario.json \
     --inventory /config/inventory.json --run-id lab-001 --output /runs/manifest.json
   ```

4. For spoof mode, first run a probe using the **same manifest**. Start this
   sink command on the sink host and wait for `READY`:

   ```sh
   podman run --rm --network=host --cap-drop=ALL \
     -v /etc/trapdojo:/config:ro -v /var/lib/trapdojo/runs:/runs:rw \
     trapdojo:r1-dev sink --scenario /config/scenario.json \
     --inventory /config/inventory.json --manifest /runs/manifest.json \
     --probe --duration 30 --output /runs/probe-sink.json
   ```

   On the generator host, start the probe promptly:

   ```sh
   podman run --rm --network=host --cap-drop=ALL --cap-add=NET_RAW \
     -v /etc/trapdojo:/config:ro -v /var/lib/trapdojo/runs:/runs:rw \
     trapdojo:r1-dev generate --scenario /config/scenario.json \
     --inventory /config/inventory.json --manifest /runs/manifest.json \
     --probe --output /runs/probe-generator.jsonl
   ```

   Increase the sink duration to include operator start-up time and the probe:
   it sends at least one packet per listed source at no more than 100 tps or
   the scenario's minimum requested rate. Copy `probe-sink.json` to the
   generator. The main spoofed run refuses to start unless the matching probe
   evidence shows at least 95% delivery and valid sink drop evidence. No
   source-mode fallback occurs. Re-probe for every new manifest.
5. Start the sink again without `--probe`, using a new output file and a
   duration long enough for the entire schedule, settlement and operator
   delay. Start classic pcap captures on the relevant interfaces of **both**
   hosts using the lab-approved capture procedure, a full snaplen and an
   appropriate UDP target/port filter. Then run the generator:

   ```sh
   podman run --rm --network=host --cap-drop=ALL --cap-add=NET_RAW \
     -v /etc/trapdojo:/config:ro -v /var/lib/trapdojo/runs:/runs:rw \
     trapdojo:r1-dev generate --scenario /config/scenario.json \
     --inventory /config/inventory.json --manifest /runs/manifest.json \
     --probe-generator-evidence /runs/probe-generator.jsonl \
     --probe-sink-evidence /runs/probe-sink.json --output /runs/generator.jsonl
   ```

   The sink command is the command in step 4 with `--probe` removed and an
   output such as `/runs/sink.json`. A run's output and its `.partials`
   directory must not already exist. For `udp` source mode, omit the
   `NET_RAW` capability and probe-evidence arguments. Ports below 1024 may
   require `NET_BIND_SERVICE` on the sink; use an unprivileged port when
   possible. Never use `--privileged`.
6. Copy the sink evidence and both captures to the generator and evaluate:

   ```sh
   podman run --rm --network=none --cap-drop=ALL \
     -v /etc/trapdojo:/config:ro -v /var/lib/trapdojo/runs:/runs:rw \
     trapdojo:r1-dev selfcheck --scenario /config/scenario.json \
     --inventory /config/inventory.json --manifest /runs/manifest.json \
     --generator-evidence /runs/generator.jsonl --sink-evidence /runs/sink.json \
     --generator-pcap /runs/generator.pcap --sink-pcap /runs/sink.pcap
   ```

   Captures must be classic pcap with Ethernet or raw IPv4 link type, not
   pcapng or Linux cooked `any` captures. Truncation, fragmentation and
   incorrect checksums invalidate the capture; checksum offload can make an
   egress capture appear invalid, so use an approved capture point or lab
   offload procedure. The output remains `NOT_QUALIFIED`: actual qualified
   ceiling, hardware, allocation and runtime-parity evidence still need lab
   validation.

For weighted OIDs, replace `trap_oid` with an `oid_mix_ref` relative to the
scenario directory; see [scenarios/oid-mixes/example.json](scenarios/oid-mixes/example.json).
Changing a scenario, inventory, OID mix or manifest after preparation invalidates
the evidence. Constant and scheduled ramp profiles are supported. A ramp is
time-driven and **does not stop automatically on a TrapNinja failure**; that
requires R2 orchestration and SUT metrics.

For `kind: sut`, the sink's `qualified_ceiling_tps` is an operator-supplied
value, not a verified qualification artefact. Do not rely on it as proof of
sink capacity; measure and approve the ceiling on the actual lab hardware.

## Relationship to TrapNinja in this repo

Two independent products, one repository (for now):

- **TrapNinja** lives at the top level (`src/trapninja/`, top-level `docs/`, top-level `dev/tests/`, etc.). It is the **System Under Test** (SUT) from TrapDojo's perspective.
- **TrapDojo** lives entirely under this `trapdojo/` directory. It is the **rig**. It never modifies or runs on TrapNinja hosts.

The two projects share nothing at the code level. TrapDojo is designed to consume
TrapNinja's public surface only: the CLI, Prometheus `.prom` files and a small
whitelist of SSH-invoked actions. `trapninja metrics show --json` exists today;
the proposed `trapninja config show --json --canonical` interface does not.

## TrapNinja prerequisites

These are design prerequisites, not implemented TrapNinja interfaces. Three
additions to TrapNinja must land before TrapDojo's R2 phase begins. Full detail
in the [LLD § SUT Counter Uncertainty Handling](docs/LowLevel-TestRig.md#sut-counter-uncertainty-handling); summary:

- **P1** `trapninja_process_start_tai_ns` gauge
- **P2** `trapninja_metrics_snapshot_id` counter
- **P3** `trapninja config show --json --canonical` deterministic output

Plus the previously agreed forward-failure metrics work.

## Repository split

When R2 exits, TrapDojo becomes a separate git repository. The move is expected to be mechanical:

1. `git subtree split --prefix=trapdojo/ -b trapdojo-split`
2. Push the split branch to the new repository.
3. Drop `trapdojo/` from this repository.

The layout above is chosen so that step 1 produces a valid standalone repository with no rearrangement.
