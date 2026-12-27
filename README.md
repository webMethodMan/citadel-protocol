# The Citadel Protocol — Reference Architecture for Hardware-Enforced Agentic Governance

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25639373.svg)](https://doi.org/10.5281/zenodo.25639373)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0006--4109--4033-A6CE39?logo=orcid&logoColor=white)](https://orcid.org/0009-0006-4109-4033)

In an era of autonomous agents, the Citadel Protocol acts as a deterministic gatekeeper — a Silicon Airlock and pre-execution Policy Enforcement Point (PEP) for AI agents interacting with legacy systems. Intents are validated against WIMSE delegation chains, single-use replay guards, and optional Trusted Execution Environment (TEE) hardware roots of trust before any downstream execution occurs.

## Executive Vision — The Sovereign Spine

The Citadel Protocol resolves the inherent instability of software-only probabilistic governance by enforcing a deterministic admission framework anchored in verifiable credentials, cryptographic delegation chains, and optional hardware roots of trust. By combining pre-execution WIMSE delegation enforcement with ledger-based proof of reasoning and Intel TDX attestation, Citadel provides a forensic-grade audit trail and a fail-closed admissibility gate for agentic workloads.

---

## Quick Start

Developers can build, run, and verify the full workspace without specialized TDX hardware by relying on the default `SoftwareOnlyAnchor` and `MockProvider`.

### Prerequisites

* **Rust Toolchain (stable, 1.85+)** — required for Rust 2024 edition crates (`citadel-verifier` and `citadel-axum-adapter`).
* **Protocol Buffers Compiler (`protoc` / `protobuf-compiler`)** — required at build time by `tonic-build` in `citadel-a2a-connector/build.rs` to compile `proto/handshake.proto`.
  * Debian / Ubuntu: `sudo apt-get update && sudo apt-get install -y protobuf-compiler`
  * macOS (Homebrew): `brew install protobuf`
* **Optional Hardware** — Intel TDX guest device (`/dev/tdx_guest`) when enabling `hardware-rot` / `tdx` attestation in production (`MockProvider` and `SoftwareOnlyAnchor` cover local development and CI).
* **Optional Ledger Credentials** — A valid Hedera / Hiero account (Testnet or Mainnet) only when running live HCS evidence notarization.

### Local Build and Test Commands

```bash
# 1. Check and build the entire Rust workspace
cargo check --workspace
cargo build --workspace

# 2. Verify the pinned WIMSE interop bundle manifest lock
python3 conformance/wimse-delegation-interop-01/scripts/sync-bundle.py --verify

# 3. Run the WIMSE Delegation Interop Profile (-01) conformance suite
cargo test -p citadel-verifier --test wimse_interop_01

# 4. Run core and gateway crate test suites
cargo test -p sakshi-core
cargo test -p citadel-verifier --lib
cargo test -p citadel-mcp-server
cargo test -p citadel-adapter-hiero
```

To build release artifacts (native `citadel-mcp-server` with `--features tdx` and `sakshi-core` for `wasm32-unknown-unknown`):

```bash
./release.sh
```

### Environment Configuration (`.env` and `vault.json`)

Credential management is decoupled from policy. While `.env` can be used for basic configuration, Citadel prefers the `age`-encrypted **vault.json** managed by `citadel-secrets` for sensitive identity material.

**Example `vault.json` (Identities for Hiero and Telemetry)**

```json
{
  "hiero-governance-id": "0.0.00000000",
  "hiero-governance-key": "xxxxx71684d9c60eb28898de0e1448104df62f604867110db1d6250c6f9cbf191",
  "hiero-operator-id": "0.0.00000000",
  "hiero-operator-key": "xxxxx71684d9c60eb28898de0e1448104df62f604867110db1d6250c6f9cbf191",
  "telemetry-public-key": "yyyybff6b88616a06e7ebff6b886226bff6b88604a8bbff6b886cdadcbff6b886"
}
```

* **`telemetry-public-key`** — The Ed25519 public key used to verify signed telemetry inside the TEE.

### CLI Usage Examples

**CI Notary with specific Admissibility threshold override**

```bash
echo '{...}' | ./target/debug/citadel-mcp-server --logic notary --transport mcp-stdio --lifecycle ephemeral --ve-threshold 0.95
```

**Production Proxy (Persistent SSE / HTTP Gateway using policy threshold)**

```bash
./target/debug/citadel-mcp-server --logic proxy --transport mcp-sse --lifecycle persistent --port 9000
```

---

## WIMSE Delegation Interop Profile (`-01`) Pre-Execution PEP Gateway

The Citadel Gateway (`citadel-mcp-server/src/wimse_gate.rs` and `src/transport/sse.rs`) enforces the **WIMSE Delegation Interop Profile (`-01`)** ahead of tool execution on `POST /mcp`, emitting RFC 9457 `application/problem+json` error payloads, RFC 9449 `WWW-Authenticate` DPoP challenges, and Section 4 structured audit events (`WimseAuditEvent` in `citadel-a2a-connector/src/audit.rs`).

### Delegation Verification and Fail-Closed Policy

* **Chain Integrity and Continuity** — Verifies ES256 / EdDSA Trusted Delegation Authority (TDA) JWKS signatures, byte-for-byte `DT_0.sub` and tenant continuity, cryptographic `parent_hash` links, depth and redelegation bounds, and monotonic attenuation of scopes, audiences, resources, lifetimes, and spend constraints.
* **RFC 9449 DPoP Binding** — Validates `dpop+jwt` proof signatures, `htm`, normalized `htu`, `iat` freshness, `cnf.jkt` thumbprint binding, `ath` access-token hash binding, and proof replay protection.
* **Hop-Opaque Revocation and Availability Hygiene** — Enforces fresh revocation snapshots (`max_status_age_secs` inclusive boundary), returns hop-opaque `401` denials for revoked root, intermediate, or leaf grants, and fails closed (`503`) on stale status snapshots, active global `Stop`, or offline unenforceable aggregate constraints (`max_subtree` / `NEG-13`).
* **Optional Hardware Root of Trust** — `HardwareAnchorVerifier` defaults to `SoftwareOnlyAnchor` and supports Intel TDX provenance (`TdxHardwareAnchor`) when `sakshi-core/hardware-rot` (`citadel-mcp-server --features tdx`) is enabled.

### Three-State Single-Use `jti` Lifecycle

Single-use delegation grants are governed by an atomic three-state machine in `citadel-verifier/src/wimse/jti.rs` (`JtiStateStore` / `InMemoryJtiStore`) to prevent duplicate side effects under concurrent retries, lost responses, UTC month rollovers, and emergency halts:

* **`IN_FLIGHT`** — Acquired atomically prior to downstream dispatch with a bounded lease and continuous exposure reservation. Concurrent retries with the same `operation_id` return HTTP `409` (`urn:ietf:params:wimse:error:operation-in-flight`), while retries with a different `operation_id` return HTTP `409` (`urn:ietf:params:wimse:error:action-in-flight`). Unconfirmed outcomes remain held (`HOLD_AMBIGUOUS`) until reconciled with the downstream provider.
* **`COMMITTED`** — Terminal state entered with an execution digest once downstream acceptance is confirmed. Any subsequent presentation of the grant is rejected with HTTP `403` (`urn:ietf:params:wimse:error:grant-replayed`).
* **`ABORTED`** — Terminal state entered upon pre-dispatch abort or authoritative provider confirmation of non-execution, releasing reserved exposure while permanently retiring the `jti` so reuse still fails closed (`403` `grant-replayed`) and requires a fresh grant.

### RFC 9728 Protected Resource Metadata

The SSE / HTTP gateway exposes RFC 9728 Protected Resource Metadata aligned with MCP Revision `2026-07-28` at:

* `GET /.well-known/oauth-protected-resource`
* `GET /.well-known/oauth-protected-resource/mcp`

Metadata responses advertise the canonical `resource` URI, configured TDA `authorization_servers`, `bearer_methods_supported` (`["header"]`), `dpop_signing_alg_values_supported` (`["ES256", "EdDSA"]`), `dpop_bound_access_tokens_required: true`, aggregated `scopes_supported`, and `mcp_protocol_version: "2026-07-28"`.

### Conformance Fixtures (`wimse_interop_01`)

Deterministic conformance artifacts live under `conformance/wimse-delegation-interop-01/`:

* **`fixtures/positive/` (`POS-01` .. `POS-04`)** — Multi-hop attenuated ES256 + DPoP admission, single-use `jti` commit, post-dispatch lost-response reconciliation, and inclusive cache-age boundary (`299s` / `300s`).
* **`fixtures/negative/` (`NEG-01` .. `NEG-13`)** — Scope widening (`NEG-01`), broken `parent_hash` (`NEG-02`), depth limit exceeded (`NEG-03`), redelegation disallowed (`NEG-04`), audience mismatch (`NEG-05`), DPoP / `ath` failures (`NEG-06`, `NEG-07`), untrusted issuers (`NEG-08`), expiry (`NEG-09`), `jti` lifecycle edge cases (`NEG-10a` committed replay, `NEG-10b` in-flight ambiguous retry, `NEG-10c` reconciliation unavailable, `NEG-10e` aborted re-authorization required), hop-opaque revocation (`NEG-11a`, `NEG-11b`), stale status list (`NEG-12`), and offline `max_subtree` fail-closed (`NEG-13`).
* **`fixtures/retry/` (`RUN-C`, `RUN-D`)** — Two-step retry traces covering `503` status outages with fresh DPoP retry (`RUN-C`) and replayed DPoP proof rejection (`RUN-D`).
* **`fixtures/emilia-stop-cases.json`** — Exposure month rollover (`rollover`), emergency global halt and replacement-worker recovery (`stop`), and incomplete inventory fail-closed evaluation (`missing_source`).
* **`bundles/vectors.json` and `interop-source.lock`** — Pinned upstream 38-vector WIMSE interop bundle (`webMethodMan/wimse-delegation-interop-profile`, `draft-01`) with `bundle_sha256`, `pinned_commit`, and `schema_version`, verified offline via `scripts/sync-bundle.py --verify`.
* **`overlays/citadel-policy-map.json`** — Externalized conformance overlay mapping Citadel reason codes (`reason_code_map`), documenting intentional fixture `id_splits`, `bundle_only_ids`, and cleared `deferred_overrides` following `draft-01` alignment.
* **`schema/fixture.schema.json`** — JSON Schema for conformance fixtures (regenerable deterministically via `cargo run -p citadel-verifier --bin generate_wimse_fixtures`).
* **`citadel-verifier/tests/wimse_interop_01.rs`** — Executes all 23 seed fixtures, validates `interop-source.lock` and `overlays/citadel-policy-map.json` parity against `bundles/vectors.json`, runs concurrent `tokio` EMILIA recovery tests, `emilia-stop-cases.json`, and Section 7 Run C / EZELL-001 multipath receiver-evidence evaluation across direct (`D`) and retry (`R`) routes over `[0, 10] s`.

---

## Workspace Crates and Architecture

The Cargo workspace is modularized to keep hardware-rooted attestation cleanly decoupled from core `no_std` verification logic and gateway transports:

* **`sakshi-core`** — `no_std + alloc` core defining the foundational traits (`Sankalpa`, `Mudra`, `SiliconProvider`, `PramanaRepository`), the `verify_and_gate` orchestration function, and `sakshi_core::wimse` (delegation chain attenuation, exposure tracking, and trait-gated `HardwareAnchorVerifier`). Its optional `hardware-rot` feature gates the dependency on `sakshi-tdx` and enables `TdxHardwareAnchor` and the `SiliconProvider` implementation for `TdxProvider`.
* **`sakshi-tdx`** — Decoupled low-level Intel TDX guest device crate (`/dev/tdx_guest` IOCTL, `TdxProvider`, `TdxReportIdentity`, `TdxError`, and `get_real_mrtd` binary). Kept free of any dependency on `sakshi-core` to eliminate workspace cycles while supplying optional hardware RoT to `sakshi-core` and `citadel-mcp-server`.
* **`citadel-verifier`** — Deterministic verification library for TEE-signed Pramana validation and the WIMSE Delegation Interop Profile (`-01`) verifier (`verify_delegation_request`, JWS, DPoP, revocation freshness, 3-state `jti` store, fixture generator, and `wimse_interop_01` conformance suite).
* **`citadel-mcp-server`** — The Pre-Execution PEP Gateway and MCP server supporting `mcp-stdio`, `mcp-sse` (Axum `/mcp` + RFC 9728 metadata), and `grpc` transports, with configurable features (`tdx`, `sse`, `stdio`, `hiero`, `mock-hardware`).
* **`citadel-a2a-connector`** — Peer-to-peer Agent-to-Agent gRPC handshake bridge (`tonic-build` + `proto/handshake.proto`) and Section 4 WIMSE audit event types (`WimseAuditEvent`, `Decision`, `AuditOutcomeClass`, `HardwareProvenanceTag`).
* **`citadel-adapters/citadel-adapter-hiero`** — Infrastructure adapter for Dual-Topic evidence notarization and Mirror Node verification on the Hiero / Hedera Consensus Service (HCS).
* **`citadel-axum-adapter`** — Drop-in Tower / Axum middleware for protecting downstream HTTP services with Citadel verification.
* **`citadel-secrets`** — Encrypted local vault secret store (`age` encryption for `vault.json` and optional `citadel-secrets-mgr` CLI).

---

## CI Pipeline (`.github/workflows/citadel-gate.yml`)

Every pull request and push targeting `main` runs the `verify-wimse-conformance` job in `.github/workflows/citadel-gate.yml` on `ubuntu-latest`:

1. Checks out the repository (`actions/checkout@v4`), installs the stable Rust toolchain (`dtolnay/rust-toolchain@stable`), and restores Cargo caches (`Swatinem/rust-cache@v2`).
2. Installs `protobuf-compiler` (`protoc`) so `tonic-build` can compile `citadel-a2a-connector/proto/handshake.proto`.
3. Runs `cargo check --workspace` to verify workspace compilation across all crates.
4. Runs `python3 conformance/wimse-delegation-interop-01/scripts/sync-bundle.py --verify` to validate the pinned `interop-source.lock` checksum, `pinned_commit`, and manifest metadata against `bundles/vectors.json`.
5. Runs `cargo test -p citadel-verifier --test wimse_interop_01` to enforce all 23 WIMSE `-01` seed fixtures, overlay and bundle parity, EMILIA recovery cases, and Section 7 Run C receiver-evidence assertions.
6. Runs crate unit and integration suites — `cargo test -p sakshi-core`, `cargo test -p citadel-verifier --lib`, `cargo test -p citadel-mcp-server`, and `cargo test -p citadel-adapter-hiero`.

---

## Architectural Foundations — The Dual-Topic Model

To achieve sub-10ms verification latency on public ledgers without a local database, Citadel employs a **Dual-Topic Domain Boundary** architecture on the Hiero / Hedera Consensus Service (HCS):

* **Topic A — The Pramana Vault (High Throughput)** — Stores every fused Pramana (MTCP Evidence + TEE Hardware Witness). Messages are indexed by a globally unique Sequence Number.
* **Topic B — Policy Governance (High Security)** — Stores cryptographic hashes of authorized rulesets. The Gateway maintains a background-polling cache of this topic for near-instant memory lookups.

### The Sub-10ms $O(1)$ Verification Secret

Instead of linear ledger scans, Citadel leverages the Hedera **Topic Sequence Number**. When a Pramana is notarized, the Gateway receives a unique coordinate (e.g., Sequence #62). This coordinate is handed back to the agent in the **Mudra** seal. Subsequent verification is an $O(1)$ direct REST call to the Mirror Node, meeting strict performance budgets for real-time agentic interactions.

## Separation of Concerns — Telemetry and Validation

The Citadel Protocol operates as a specialized **Validation Layer**. It does not perform model analysis or generate telemetry; these are the purview of 3rd-party MTCP Measurement Nodes. Citadel strictly **reads and verifies** signed telemetry at the ingestion boundary, ensuring that only admissible intents are notarized by the hardware.

## The Lexicon of Citadel — The Sovereign Spine

To resolve the structural fragility of probabilistic governance, we employ a deterministic ontology anchored in Sanskrit:

* **Sankalpa** — The Intention — A cryptographic vow binding identity and intent to the immediate moment of execution.
* **Sakshi** — The Witness — A decoupled, hardware-isolated observer (Intel TDX) that monitors the reasoning chain without possessing the authority to execute.
* **Pramana** — The Admissible Proof — The unforgeable, verifiable artifact proving the model maintained its constraint state throughout generation.
* **Mudra** — The Single-Use Key / Seal — The deterministic bridge connecting logical proof (Pramana) to physical hardware execution via the Iron Floor.

## The Admissibility Gate — Capability-Based Security

Citadel enforces a **Capability-Based Admissibility Gate** to prevent the execution of unstable or unauthorized AI decisions. Every **Sankalpa** (intent bundle) must include structural telemetry:

* **Execution Velocity ($V_e$) Decay** — A telemetry metric measuring model stability.
* **Source-Signed Telemetry (Airgap Integrity)** — Telemetry is signed at the source (MTCP Measurement Node). The host machine acts as a dumb pipe; the signature is verified **inside the TEE** to prevent Layer 2 spoofing.
* **Deterministic Synthesis** — The system enforces a strictly deterministic check (`Current_MTCP_Decay >= Sankalpa_Max_Decay`). This comparison is abstracted into the `PolicyComparator` trait and executed in the `no_std` core.
* **Cryptographic Binding** — The $V_e$ decay, authority identity, and workload integrity hash are structurally bound to the intent payload and hashed together inside the TEE.

## The WORM WELD — Evidence Notarization

Citadel enforces a **Fail-Closed** security posture via the `PramanaRepository`. Every transaction is notarized across multiple lifecycle stages to ensure a complete forensic audit trail:

* **SovereignEvent** — A structured event containing the stage, `sankalpa_hash`, `ve_decay_rate`, `spiffe_id`, and stage-specific data (quotes, response hashes, or error messages).
* **Lifecycle Stages** — Includes `AdmissibilityRefusal` (recorded if the intent fails the pre-hardware threshold check), `SankalpaIntent` (recorded upon successful hardware attestation), `ExecutionCompletion` (recorded after proxy execution), and `SystemFailure` (recorded if an unexpected error occurs).
* **Hiero Consensus Service (HCS)** — The default production repository. It routes events to the **Pramana Vault** or **Policy Governance** topic based on the event stage.
* **Sequence-Based Provenance** — Every notarized event returns a `u64` sequence number, enabling $O(1)$ instantaneous verification.
* **Terminal Refusal** — The gateway applies a strict **50ms timeout** on evidence submission. Failure to notarize triggers a Terminal Refusal.

---

## The Sovereign Spine — Configuration Matrix

### Policy Configuration (`policy.json`)

The `policy.json` file serves as the primary source of truth for the gateway's governance behavior (and optionally carries `wimse_trust_anchors`, `max_status_age_secs`, `clock_skew_secs`, `single_use_tools`, `require_hardware_rot`, `dpop_max_age_secs`, `default_lease_ttl_secs`, and `wimse_resource_uri` for WIMSE PEP enforcement):

```json
{
  "environment": "development",
  "ve_threshold": 0.90,
  "hiero_vault_topic_id": "0.0.8941781",
  "hiero_gov_topic_id": "0.0.8941781",
  "authorized_tools": {
    "webMethods_Flow_Alpha": {
      "hash": "a8dd1f8b061dc276403a9b2a6c354f672958071d72d6d088ca6397b59e665f27",
      "mode": "proxy",
      "target_url": "http://127.0.0.1:8080/invoke/alpha"
    }
  }
}
```

* **`ve_threshold`** — The default $V_e$ stability threshold for the admissibility gate.
* **`hiero_vault_topic_id`** — High-throughput topic for technical integrity evidence (Pramana Vault).
* **`hiero_gov_topic_id`** — High-security topic for authorized ruleset hashes (Policy Governance).
* **`authorized_tools`** — Mapping of tool names to their cryptographic hashes and routing modes.

### Dimensions of Operation

The Citadel Gateway operates on a three-dimensional matrix to support diverse deployment environments:

* **Logic Mode (`--logic`)** — Configured as `notary` (returns a **Mudra** hardware seal to the caller) or `proxy` (intercepts, notarizes, and forwards via a **Provenance-Bound mTLS tunnel**).
* **Transport Mode (`--transport`)** — Supports `mcp-stdio` (JSON-RPC over standard input/output), `mcp-sse` (JSON-RPC over HTTP / Server-Sent Events with WIMSE admission and RFC 9728 metadata), or `grpc` (binary mesh).
* **Lifecycle Mode (`--lifecycle`)** — Operates as `ephemeral` (one transaction and exit) or `persistent` (long-running gateway listening for subsequent requests).

## How It Works — The Gateway

### Architectural Sequence

![Citadel Gateway Sequence Diagram](./assets/citadel-gateway-sequence.png)

1. **Bootstrap** — On startup, Citadel generates a **long-lived session identity** and performs hardware-rooted self-attestation against the Sovereign Anchor on the Hiero ledger.
2. **Intercept** — The Gateway receives an MCP request carrying WIMSE delegation credentials / DPoP proofs and **3rd-party signed telemetry**.
3. **Pre-Execution WIMSE and Admissibility Check** — Evaluates the WIMSE delegation chain, single-use `jti` lease, telemetry signature, and $V_e$ decay against mandated thresholds before downstream invocation.
4. **Governance** — Performs a near-instant cache lookup to verify the **Sankalpa** hash against the Governance Topic.
5. **Hardware Observation (Sakshi)** — The TEE immutably binds the intent, telemetry, and session certificate into a **Pramana**.
6. **Notarization and Handoff** — The Pramana is notarized to the Vault Topic. The resulting **Sequence Number** is returned in the **Mudra** seal, providing the client with precise ledger coordinates for $O(1)$ verification.

## Verification and Validation

The Citadel Protocol undergoes automated and local validation to preserve the technical integrity of the Sovereign Spine:

* **CI Gate Suites** — Workspace compilation (`cargo check --workspace`), offline interop bundle manifest verification (`python3 conformance/wimse-delegation-interop-01/scripts/sync-bundle.py --verify`), the WIMSE `-01` conformance harness (`cargo test -p citadel-verifier --test wimse_interop_01`), and native Rust tests across `sakshi-core`, `citadel-verifier`, `citadel-mcp-server`, and `citadel-adapter-hiero`.
* **Local E2E Suite** — `tests/e2e_master_suite.py` exercises the end-to-end policy notarization and MCP request lifecycle locally outside the standard Rust CI gate in `.github/workflows/citadel-gate.yml`.

### Verified E2E Flow (Scenario 1)

Local verification against Scenario 1 (`SUCCESS - Integrated RIOM`) validates:

1. **Hardware-Rooted Self-Attestation** — The Gateway bootstraps against the Sovereign Anchor on the Hiero ledger.
2. **Policy Integrity** — The `anchor_policy` tool notarizes a policy update for `sphere://demo/light/green-blue-cyan`.
3. **Admissibility and Attestation** — The Gateway verifies the telemetry signature and $V_e$ decay, issuing a valid **Mudra** seal.

## Enterprise Deployment Pattern — Legacy Modernization

The following diagram illustrates how the Citadel Protocol functions as an Airlock when integrating with legacy enterprise environments. In this pattern, the hardware gatekeeper enforces terminal refusal on unauthorized agentic delegations, ensuring that legacy Systems of Record remain protected from non-deterministic agent behavior.

![Hardware Airlock Architecture](./assets/airlock.jpg)

### Key Pattern Characteristics

* **Protocol Switch** — The gateway acts as a protocol mediator, translating high-assurance TEE signals and verified WIMSE delegations into legacy-compatible instructions.
* **Terminal Refusal** — Any action failing cryptographic verification results in an immediate severance of the request chain, preventing lateral movement into the Mainframe or System of Record.
* **Isolated Context** — The MCP server handles local context hydration within the secure boundary, eliminating the need for wide-area VPC traversal.

## Security

This project is in Milestone v0.1.0. All sensitive tool calls MUST pass pre-execution admission and be notarized via the `verify_and_gate` function to ensure technical integrity and hardware-rooted trust.

## Companion Preprint
For the architectural rationale and gap analysis behind this repository, see *Why Agentic Governance Fails at the Seam* (DOI: [10.5281/zenodo.25639373](https://doi.org/10.5281/zenodo.25639373)).

## Research and Academic Citations

The Citadel Protocol is the formal reference implementation of a dual-stack architecture for hardware-enforced agentic governance. For the deep-dive theoretical models, ontologies, and cryptographic foundations, refer to the following published research:

* **A Forensic Lexicon for the Agentic Era — Architectural Primitives of the Sovereign Spine**  
  *Digital Object Identifier* — [https://doi.org/10.5281/zenodo.19775766](https://doi.org/10.5281/zenodo.19775766).  
  This document provides the foundational architectural vocabulary and semantic primitives required to communicate and build within the Sovereign Spine ecosystem.
* **The Citadel Protocol — A Reference Architecture for Hardware-Enforced Agentic Governance**  
  *Digital Object Identifier* — [https://doi.org/10.5281/zenodo.18472859](https://doi.org/10.5281/zenodo.18472859).  
  This reference architecture details the implementation of a hardware-anchored governance layer that cryptographically binds agent identity and action to silicon roots of trust.
* **Fusing Ledger-Based Proof of Reasoning with Hardware Roots of Trust**  
  *Digital Object Identifier* — [https://doi.org/10.5281/zenodo.19431105](https://doi.org/10.5281/zenodo.19431105).  
  This paper explores the technical integration of immutable distributed ledgers with TEE-based security to generate verifiable, forensic audit trails for complex agentic reasoning.

If you are leveraging this framework or its deterministic ontology in an academic or corporate research setting, please cite the blueprints above.
