# TrapDojo changelog

## 0.1.0a7 - Operator workflow

- Add an interactive assistant for validated, private lab configuration files.
- Add an explicitly confirmed same-host run command with sink readiness,
  mandatory spoof probe, bounded settlement and preserved evidence.
- Add a run-bound sequence observation summary for direct and SUT runs; it does
  not infer routing obligations, establish loss attribution or issue SUT verdicts.
- Keep separate-host operation manually coordinated. R1 remains unqualified and
  neither workflow collects TrapNinja metrics or automatically stops a ramp.

## 0.1.0a6 - R1 lab build

- Add run-bound manifests, inventory and rate validation, constant and scheduled
  ramp profiles, weighted OIDs, and standalone generator and sink commands.
- Add approved-list source spoofing with a mandatory, same-manifest probe;
  no source-mode fallback is performed.
- Add Linux `sendmmsg`/`recvmmsg`, explicit portable fallbacks, asynchronous
  per-second sender evidence, sink drop monitoring and offline pcap checks.
- Add two-host deployment examples. The R1 exit gate remains open until the
  real lab throughput, packet-capture and runtime-parity tests are completed.
- This build does not provide orchestration, real SUT counters, automatic
  ramp-to-failure stopping, or a TrapNinja PASS/FAIL verdict.

## 0.1.0a5 - R1 in progress

- Add a paced, ledger-backed epoch sender, length-bounded SNMPv2c sink
  extraction, delivery gap tracking and a UDP loopback smoke check.
- Add a non-root development container using the TrapNinja UBI Python base.
- The smoke check is not R1 qualification. Standalone generator and sink
  commands, run manifests, Linux batched I/O, two-host pcap validation and
  complete deployment workflows remain unimplemented.

## 0.1.0a4 - R1 in progress

- Add explicit IPv4 spoof-source pool validation against an approved lab list,
  deterministic source selection and IPv4/UDP packet construction.
- These primitives do not send traffic. The generator, sink, self-check, CLI
  and container image remain unimplemented; R1 is not qualified.

## 0.1.0a3 - 2026-12-18

- Add epoch-bound partial-send accounting and finalized run-bound ledgers.
- Reconcile input counters across an isolated epoch and reject mismatched or
  incomplete evidence instead of issuing a false PASS.
- Wait for all expected deliveries and balanced input accounting or timeout;
  treat ambiguous counter isolation as invalid evidence.
- Apply exact decimal fraction thresholds and validate SNMP template offsets
  without relying on matching payload bytes.
- The generator, sink, orchestration, real-metrics collection and container
  deployment are not implemented.

## 0.1.0a2 - 2026-12-18

- Derive synthetic delivery obligations from frozen routing inputs and accepted
  ledgers instead of accepting a potentially incomplete obligation set.
- Reject mismatched run/epoch evidence and distinguish filtered and redirected
  destinations. Keep accepted ledger intervals read-only to callers.

## 0.1.0a1 - 2026-12-18

- Begin R0 with an SNMPv2c identity codec and template builder, sequence ledger,
  synthetic routing and reconciliation, and offline property-based tests.
- This is an incomplete R0 development build, not a runnable load-testing rig.
