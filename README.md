# eMuleBB Build Tests

This repository owns the shared interoperability, protocol parity, and package
qualification harness for [eMuleBB Rust](https://github.com/emulebb/emulebb-rust).
It exercises Rust with stock eMule, eMuleBB MFC, upstream aMule, and a local eD2K server.

The offline stock/MFC import tool can run from this checkout alone with Python
and an installed Rust executable or Docker image. Start with
`python -B scripts/import-emule-profile.py --config import.toml` and the
[operator guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-PROFILE-IMPORT/).
Copy a `manifests/profile-import-*.example.toml` job and edit its paths first.
It never starts networking or executes payload hashing.

Development and live-test workflows assume the canonical workspace created by
`python -B -m emule_workspace materialize` from `repos\emulebb-build`.

Portable package-helper downloads belong under
`EMULEBB_WORKSPACE_OUTPUT_ROOT/cache/test-tools-cache`. Omit
`--dependency-cache-root` or supply that exact absolute directory.
Use executable overrides for existing read-only inputs. A refresh stops
on unrecognized files, redirected paths or a mismatched archive receipt.

For local VM work, use the Builder-managed Python environment and the
registered workload volume in the private VM lab inventory. Preview local
Windows x86 placement with
`python -B scripts/qualify-windows-x86-nightly.py --plan-placement`.
The assigned disk can differ from the registered default. Keep the sealed
base, media, run and lease together on the assigned disk. Put admitted BSD
media under `emulebb-lab/media/bsd/<target>` and installed bases under
`emulebb-lab/bases/bsd` on that disk. Hosted runners without the inventory
use `EMULEBB_MECHANICAL_VOLUME_ROOT`. Never redirect a busy workload by
changing the environment. Follow the local VM lab placement rules in
`repos/emulebb-tooling/docs/reference/WORKSPACE-OPERATIONS-POLICY.md`.

Minimum expected roots:

- `EMULEBB_WORKSPACE_ROOT\repos\emulebb-build`
- `EMULEBB_WORKSPACE_ROOT\repos\emulebb-build-tests`
- `EMULEBB_WORKSPACE_ROOT\workspaces\workspace`

Use `repos\emulebb-build\README.md` for the full workspace topology and
materialization contract.

It owns:

- the standalone `emule-tests.vcxproj` project
- shared doctest sources and support headers
- parity and divergence suites for live workspace-to-workspace comparison
- workspace-level build and live-diff scripts
- fixture, manifest, and workspace-state report helpers for future protocol coverage
- the deterministic live-profile seed used by the live REST E2E lane and live UI regressions

The project is built against the canonical app checkout resolved from the invoking workspace manifest. It is intentionally not a runtime dependency like the `eMule-*` third-party dependencies, and it is no longer embedded as a `tests/` submodule inside each workspace.

Test responsibility boundary:

- this repo owns shared eMule profile seeds, UTF-16 INI helpers, profile materialization, preference overlays, release evidence helpers, and common Python harness utilities
- `repos\emulebb-build` owns supported orchestration entrypoints such as `python -m emule_workspace`, not reusable test-profile logic
- cross-product code should depend on this repo's shared helpers by workspace `deps.json` resolution instead of copying profile writers into product repos
- generated eMule profiles are throw-away runtime state by default; keep them only through explicit debug or artifact-retention flags

The harness also supports an explicit `-AppRoot` override when validating a cleanroom rebuild before promotion.

Supported branch:

- `main`

## Rust profile checks

For current local tests, select matching Rust and Harness checkouts. The profile
writer requires both `network.autoSeedDiscovery` and `network.publicStun` and
saves them as disabled. A missing switch fails the setup before profile creation.
The selected schema preflight also checks the upgrade fixtures.

The historical receiver in a desktop upgrade test uses the verified source for
schema 147 or 150. Its server and file transfer are controlled. Manual connection
can still trigger public STUN and DNS, including after migration to desktop
defaults. Use those results for upgrade continuity. A claim of network isolation
requires independent egress controls on both versions. The separate schema 136
Linux check runs disconnected in a loopback-only namespace.

For an exact Debian OCI archive, add `--verify-profile-ownership` to Builder's
`smoke-emulebb-rust-image` command. It checks the live database, lease, second
owner rejection and unexpected profile files. Use the Compose lifecycle results
to check retained data through replacement.

## eMule profile hash import

Use `scripts\export-emule-profile.py` to convert a stopped stock eMule or
eMuleBB MFC profile into the portable manifest consumed by `emulebb-rust`.
The exporter carries reusable `known.met`/`known2*.met` hashes, upload
statistics, Incoming, and shared roots. It intentionally does not migrate
identity, credits, server/Kad state, settings, or partial downloads.

Copy `manifests\emule-profile-import.example.toml` to operator-local or output
storage, then set its source, target platform, manifest path, and optional
`[[path_mappings]]` entries. Windows-to-Windows imports preserve unmatched
paths. Docker/Linux imports require every discovered Windows root to match a
mapping; mappings use longest-prefix, path-boundary matching.

```powershell
$job = Join-Path $env:EMULEBB_WORKSPACE_OUTPUT_ROOT "inputs\emule-profile-import.toml"
$manifest = Join-Path $env:EMULEBB_WORKSPACE_OUTPUT_ROOT "inputs\emule-profile-import.sqlite"
$profile = Join-Path $env:EMULEBB_WORKSPACE_OUTPUT_ROOT "profiles\imported-rust"
$rust = Join-Path $env:EMULEBB_WORKSPACE_OUTPUT_ROOT "tools\emulebb-rust\bin\emulebb-rust.exe"
python scripts\export-emule-profile.py check --config $job
python scripts\export-emule-profile.py export --config $job
& $rust --profile $profile import-emule-profile $manifest
```

Stop both clients before exporting or applying. The Rust command creates a
fresh explicit target profile when needed, merges into an initialized target,
applies bounded SQLite transactions, and exits without starting networking. Re-run
the same command safely when validating or resuming an operator workflow.

Rust live OpenVPN lane:

- `scripts/smoke-rust-openvpn.py` is the preferred public-network live path for
  `emulebb-rust`: it runs under WSL2, starts a plain OpenVPN Docker namespace,
  and places the released Rust image in that namespace without Gluetun.
- VPN configuration and credentials stay outside the workspace, are mounted
  read-only, and are consumed as Docker secrets. Reports and bounded per-search
  PCAPs go below the operator's external output root.
- Server, global and Kad searches allow 60, 90 and 120 seconds of inactivity
  respectively. A search starting to run, a new peak result count or progress
  through the global server list renews the wait. Reports keep the last 128
  samples. Each on-tunnel search capture records up to 32,768 packets with
  up to 2,048 bytes each. Check `packetLimitReached` before interpreting packet
  counts. The tunnel shutdown check uses a separate sensor.
- The lane verifies the release executable hash, `tun0` routing, Rust interface
  binding, eD2K/Kad readiness, and server/global/Kad searches. Use
  `--disable-protocol-obfuscation` only for an explicit wire-diagnostics run.
- For a selected binding, pass one or more `--dns-server IPv4:port` endpoints
  reachable through `tun0`. The runner applies them to the fresh profile and
  verifies the effective settings and kernel route.
- On Windows, run `scripts/run-rust-vpn-smoke-from-windows.py` from the
  selected Harness checkout. For a provider that maps both protocols over
  the tunnel, use `--topology openvpn --shared-port 41662` and the tunnel
  resolver above. Include the expected executable digest. Keep the VPN
  profile outside the workspace and choose a separate report directory
  below the output root. Pass `--skip-complete-transfer` for searches only.
  With [hide.me manual forwarding](https://hide.me/en/help/how-do-i-activate-dynamic-port-forwarding/),
  include `--hideme-forwarding` and `--vpn-guard-config`. The tunnel container
  adds the provider's `@pf` suffix once to the temporary login in private
  memory. It leaves the mounted profile and secrets unchanged. Missing
  TCP or UDP grants before or after the outage make this check inconclusive.
  The report records whether each public route names a next hop and a
  fixed failure category for unanswered requests, absent gateways and
  other errors. A route alone gives no evidence of a mapping service.
  Assess HighID and the two Kad verdicts separately from the leases.
  For strict completion, supply `--inputs` with one exact approved transfer.
  For an operator-approved disposable document check, pass `--document-sample`,
  `--inputs` and `--vpn-guard-config` with `--shared-port`. Apply the
  configured exit networks to tun0 before startup and verify them again
  after recovery. Use one Linux PDF up to 20 MiB from an approved search.
  Only the eD2K identity, size and locally observed digest are available for
  this sample. Treat the contents as untrusted. Never open the file. The
  smoke removes its own data volume, including partial bytes, at teardown.
- Shared listeners use the daemon's PCP/NAT-PMP backend with VPN Guard
  in Block mode and obfuscation enabled. The gateway may translate the
  two protocols differently or grant only one. Compare the per-protocol
  advertisements with the recorded grants, server verdict and independent
  inbound evidence. A completed search alone does not establish inbound
  connectivity. Stopping the namespace owner leaves the daemon isolated.
  The smoke explicitly restarts it to join Docker's new namespace.
- The plain OpenVPN test namespace rejects management TCP on its tunnel
  before starting the daemon. The shared-port check verifies that rule
  again before rejoining. Its control requests bypass configured proxies
  and refuse redirects. A host sensor checks the test veth from before
  tunnel shutdown through the denied reconnect and 45 quiet seconds.
  It excludes only the observed outer OpenVPN flow. Keep all local
  packet captures and provider reports private.
- Use `--tunnel-egress-delay-ms` for a bounded `netem` latency experiment after
  readiness; the delay and its installation are recorded in the JSON report.
- Gluetun and Windows hide.me lanes remain useful topology-specific comparisons,
  but are not the default Rust live-test route.

Workspace branch roles are owned by
`EMULEBB_WORKSPACE_ROOT\repos\emulebb-tooling\docs\WORKSPACE-POLICY.md`. Do not
infer release status from branch names. Baseline workspaces may be edited only
when the change is strictly to enable tests, seams, logging, tracing, or
debugging; they are not feature-development branches.

Current suite model:

- `parity`: cases that must pass in both selected workspaces
- `divergence`: cases that are expected to differ between two explicitly chosen workspace roots
- focused comparison suites may be added when a specific branch-to-branch audit needs a tighter signal than the repo-wide `divergence` bucket

Community core comparison workflow:

- `scripts\run-community-core-coverage.py` is the operator-facing wrapper for the canonical `main` vs `baseline/community-0.72a` comparison
- it runs native coverage for `app\emulebb-main` with `parity` and `community-core-divergence`
- it runs the focused `community-core-divergence` suite for main-only queue-scoring and persistence behavior
- it runs native coverage for `app\emulebb-community-baseline` with `parity`
- it runs `scripts\run-live-diff.py` against those two app roots and keeps the suite-level pass/fail split explicit
- the wrapper writes a combined summary under
  `EMULEBB_WORKSPACE_ROOT\workspaces\workspace\state\test-reports\community-core-coverage`

Current critical comparison slices:

- upload queue entry access parity: `src\upload_queue.tests.cpp`
- upload queue/scoring divergence and FEAT-023 consumer helpers: `src\community_core_divergence.tests.cpp`, `src\upload_score.tests.cpp`
- protocol receive replay parity with fragmented temp-file streams: `src\protocol_receive_flow.tests.cpp`
- long-path and part/met persistence IO: `src\long_path_fs_parity.tests.cpp`, `src\part_file_persistence.tests.cpp`
- R1 REST/WebServer contract and boundary seams: `src\web_api.tests.cpp`
- core socket IO guards: `src\socket_io.tests.cpp`, `src\emsocket_send.tests.cpp`, `src\async_socket_ex.tests.cpp`

Release coverage ownership:

- `manifests\release-coverage\ownership.v1.json` is the release-owned weak-area
  map for the shared harness
- each blocking release-owned area must map to a campaign scenario in
  `manifests\release-campaigns\emulebb-0.7.3.v1.json`
- planned and deferred areas stay visible in that manifest instead of living in
  loose notes
- deterministic file-format goldens live in
  `src\release_file_format_goldens.tests.cpp` and run through the existing
  native `parity` suite when native tests are executed
- deterministic dialog/update seams now own friend/source input parsing,
  direct-download link tokenization, server update URL validation, and IP-filter
  archive member policy without requiring live UI automation
- scheduler policy and comment/Kad-note seams own deterministic coverage for
  scheduler activation, action values, comment filters, and note-search gating

Script inventory:

- Python 3 is the canonical runtime for live/UI harnesses in this repo
- `python -m pip install -e .[dev]` installs the fast pytest harness dependencies
- `python -m pip install -e .[dev,live]` also installs the Win32 live/UI automation dependencies
- Python virtual environments are generated state and must live below
  `EMULEBB_WORKSPACE_OUTPUT_ROOT\venvs`, never in this repository as `.venv`
- default pytest collection is intentionally fast and excludes `native` and `live` marked tests
- Python 3 is the only tracked script runtime in this repo
- operator-facing Python script filenames are hyphenated; importable Python implementation modules stay under `emule_test_harness` with normal snake_case names
- canonical Python entrypoints are documented below; old PowerShell implementations and old underscore script names are not kept as compatibility shims

| Path | Role | Status | Notes |
| --- | --- | --- | --- |
| `scripts\build-emule-tests.py` | operator-facing build wrapper | maintained | builds `emule-tests.exe`, optional run |
| `scripts\guard-tracked-files.py` | operator-facing guard | maintained | privacy/path leak gate before builds, implemented by `repos\emulebb-tooling\ci\policy_guards.py` |
| `scripts\run-native-coverage.py` | operator-facing Python coverage runner | maintained | OpenCppCoverage orchestration |
| `scripts\run-live-diff.py` | operator-facing Python parity runner | maintained | Python-first live-diff implementation |
| `scripts\run-community-core-coverage.py` | operator-facing Python comparison runner | maintained | canonical `main` vs `community` pass |
| `scripts\validate-protocol-catalog.py` | protocol parity guard | maintained | validates the single eD2K/Kad coverage, authority, and evidence catalog |
| `scripts\normalize-protocol-oracle.py` | protocol evidence normalizer | maintained | normalizes UDP/eD2K diagnostic JSONL into candidate evidence |
| `scripts\compare-protocol-oracle.py` | protocol evidence comparator | maintained | compares normalized protocol oracle manifests |
| `scripts\stock-protocol-oracle-proof.py` | stock protocol oracle gate | maintained | validates complete binary/state coverage and pinned stock-source anchors; the overnight form also executes all five Rust packages containing cited proof selectors |
| `scripts\kad-publish-pilot.py` | loopback Kad publication pilot | maintained | sends bounded keyword, source, and note publications to an already ready plaintext Kad receiver and measures matched ACK latency by family |
| `scripts\local-ed2k-server-state-campaign.py` | upstream server dependency gate | maintained | proves stock LowID login, publish, hash/keyword search, plain/obfuscated source replies, and withdrawal with causal wire transcripts. Optional `--search-metadata` checks TCP reoffers, packed ratings, quoted terms and mixed AND/OR queries. A mismatch retains the report and fails the check. Both modes test server behavior only. |
| `scripts\check-rust-openapi-routes.py` | Rust REST contract guard | maintained | compares emulebb-rust route, query, body, Settings section-resource metadata, and section-resource response shapes against the Rust OpenAPI artifact |
| `scripts\protocol-pcap-capture.py` | optional capture helper | maintained | wraps passive `dumpcap` capture when available; raw pcap stays under workspace test reports |
| `scripts\native-windows-parity-campaign.py` | native Rust/MFC parity runner | maintained | fresh builds, protocol/state oracle stages, then sequential direct UPnP and forced-firewalled diagnostics captures |
| `scripts\soak-scripted-capture.py` | capture-then-diff recorder | maintained | VPN solo capture by default; the policy-bounded `--route direct` mode adds isolated profiles, PCAPNG, path audits, exact completion verification, and owned firewall rules |
| `scripts\soak-offline-diff.py` | capture-then-diff adjudicator | maintained | correlates opaque actions and emits parity, divergence, harness-failure, or external-inconclusive verdicts |
| `scripts\persisted-soak-control.py` | persisted full-tunnel diagnostics controller | maintained | starts, observes, watches, reports, and gracefully stops detached Rust-plus-MFC diagnostics against operator-selected persisted profiles |
| `scripts\multi-client-p2p-matrix.py` | operator-facing Windows P2P matrix | maintained | requires deterministic Rust transfers with MFC and current upstream aMule by default and records optional comparison clients |
| `scripts\discover-rust-consumer-pdf.py` | private Rust consumer candidate discovery | maintained | runs one filtered `linux` server search against an existing loopback daemon and writes an ignored exact PDF-under-5-MiB trigger allowlist without printing its identity |
| `scripts\rust-consumer-live.py` | packaged Rust WebUI consumer acceptance | maintained | drives a fresh hosted Windows ZIP through required UPnP TCP/UDP mappings, public server/Kad imports, independent disconnect/reconnect, a rendered-UI synthetic shared-tree reload with eD2K offer and acknowledged Kad keyword/source publishing, safe PDF-only searches, received bytes from a sourced PDF below 5 MiB, visible Stop and confirmed Delete actions, restart persistence, and pass-clean/fail-retain disposal |
| `scripts\run-live-e2e-suite.py` | operator-facing aggregate E2E runner | maintained | sequential UI, REST, and live-wire coverage lane |
| `scripts\publish-harness-summary.py` | shared report publisher | maintained | combines coverage, parity, and optional live status |
| `scripts\harness-cli-common.py` | internal Python helper | maintained | canonical app/report/profile-seed resolution for Python-first live/UI harnesses |
| `scripts\emule-live-profile-common.py` | internal Python helper | maintained | compatibility facade for live-profile launch and trace helpers |
| `scripts\rest-api-smoke.py` | operator-facing Python E2E | maintained | canonical isolated REST live E2E lane |
| `scripts\fake-kad-trust-soak.py` | operator-facing live soak | maintained | long-running Kad search soak for fake-file risk and Kad trust telemetry |

External parity references in the multi-client matrix:

- `cl-stock-emule-004` resolves the fixed `app\emulebb-community-baseline`
  worktree and runs through the deterministic two-client transfer adapter
- `cl-amule-007` uses official `amule-org/amule` from `repos\amule`. Builder
  stages the daemon, EC client, and their build receipt under
  `EMULEBB_WORKSPACE_OUTPUT_ROOT\tools\amule\bin`.
- The harness checks the receipt against the selected upstream revision and
  executable SHA-256 digests before running aMule. Native requester browse also
  checks the GUI executable. Overrides must match the verified build's digests.
- Current eD2K tests use the official `andrey23127/ed2k-server` default branch.
  Builder fetches the advertised commit and builds its archive. The harness
  verifies the staged executable against the receipt and records the upstream
  revision even when the local checkout is older. Explicit historical server
  builds are reserved for replay.
- Use `--require-scenario` for focused runs such as a stock-only transfer.
| `scripts\rust-shared-library-io.py` | operator-facing Rust I/O characterization | maintained | owned 100k-file SSD fixture with long paths, live watcher lifecycle, restart/no-change proof, and offline 1% mutation |
| `scripts\rest-cold-start-dump-stress.py` | operator-facing Python diagnostic E2E | maintained | cold-start REST search/download stress with Sysinternals dump evidence |
| `scripts\live-process-monitor.py` | operator-facing Python diagnostic E2E | maintained | long real-profile CPU/memory monitor with ProcDump, CDB, and optional UMDH evidence |
| `scripts\auto-browse-live.py` | operator-facing Python E2E | maintained | isolated live auto-browse validation with `hide.me` bind and P2P UPnP |
| `scripts\preference-ui-e2e.py` | operator-facing Python E2E | maintained | real Preferences dialog coverage for WebServer fields and Tweaks tree controls |
| `scripts\config-stability-ui-e2e.py` | operator-facing Python E2E | maintained | long `-c` config path, settings save, relaunch, and stability regression |
| `scripts\shared-files-ui-e2e.py` | operator-facing Python E2E | maintained | real Win32 Shared Files regression |
| `scripts\startup-diagnostics-scenarios.py` | operator-facing Python E2E | maintained | Chrome Trace startup-diagnostics scenarios |
| `scripts\create-long-paths-tree.py` | fixture generator | maintained | deterministic long-path tree materialization |
| `scripts\diag-hash-launch.py` | targeted diagnostic | maintained | seeded profile + procdump launcher for hash stall investigations |
| `scripts\parse-dump.py` | targeted diagnostic | maintained | parses `diag-hash-launch` dumps, defaults to `diag-hash-launch\latest` |
| `scripts\resolve-rva.py` | targeted diagnostic | maintained | resolves caller-provided RVAs against a selected debug build |

Workspace quick reference:

- default canonical workspace: `EMULEBB_WORKSPACE_ROOT\workspaces\workspace`
- canonical target app paths are `app\emulebb-main` and `app\emulebb-community-baseline`
- workspace orchestration commands use variant keys, not folder names:
  `main` maps to `app\emulebb-main`, `community` maps to
  `app\emulebb-community-baseline`
- for live-diff runs, point `-TestRunWorkspaceRoot` and `-BaselineWorkspaceRoot` at the two workspace roots you want to compare
- for cleanroom validation, pass both `-WorkspaceRoot` and `-AppRoot` explicitly so reports and build tags stay tied to the selected workspace root

Harness output roots:

- published reports live under
  `EMULEBB_WORKSPACE_ROOT\workspaces\workspace\state\test-reports`
- each suite publishes timestamped UTC `YYYYMMDDTHHMMSSZ` run folders plus a
  stable `<suite>\latest` snapshot
- suite result leaves use `<suite>-result.json`; partial result leaves use
  `<suite>-result.partial.json`; suite summary leaves use
  `<suite>-summary.json`
- scratch artifacts, live profiles, VHD images, admin mount working folders,
  CPU/heap traces, browser data directories, dumps, and child-suite scratch live
  under `EMULEBB_WORKSPACE_ROOT\workspaces\workspace\state\test-artifacts`
- explicit artifact, profile, mount, or report paths below `%TEMP%`, `%TMP%`,
  or `%LOCALAPPDATA%\Temp` are rejected; test outcomes must be predictable and
  workspace-owned
- older repo-local `repos\emulebb-build-tests\reports` and
  `workspaces\workspace\state\live-e2e-artifacts` paths are legacy evidence
  locations only and are not used for new runs

The default seam-enabled baseline for 0.72a comparisons is materialized as
`app\emulebb-community-baseline`. It is test-only and should stay
behavior-preserving during normal app execution. The MFC diagnostics oracle is
the current `app\emulebb-main` build; there is no separate tracing worktree.

Standalone probe mode:

- `build\<tag>\x64\Debug\emule-tests.exe --hash-probe "<full file path>"` runs an isolated non-UI file scan
- by default it executes a buffered scan first and then the shared `MappedFileReader` path
- use `--reader buffered`, `--reader mapped`, or `--reader both` to narrow the probe
- use `--byte-limit <N>` to cap the scan length and `--progress-mib <N>` to control progress output
- `build\<tag>\x64\Debug\emule-tests.exe --full-hash-probe "<full file path>"` runs the offline MD4 plus AICH hashing pipeline without launching `emulebb.exe`
- the full-hash mode also supports `--reader buffered|mapped|both` and `--progress-mib <N>`
- use the full-hash mode when you need to separate raw file access from higher-level `CKnownFile::CreateFromFile` work such as metadata extraction, known-file registration, or UI progress handling

Deterministic live-profile seed:

- `manifests\live-profile-seed\config` stores the canonical test-only profile inputs for live REST E2E and live named-pipe runs
- the seed is intentionally minimal and vendors only the config files the live harness truly depends on: `preferences.ini`, `preferences.dat`, `nodes.dat`, and `server.met`
- the harness validates that exact file allowlist before copying the seed; runtime files such as logs, `shareddir.dat`, caches, and history files belong only in per-run artifacts
- `preferences.ini` is an initialized UTF-16LE-with-BOM profile seed; it must already carry the startup-silencing keys needed to avoid first-run UI such as the language prompt and runtime wizard
- `preferences.dat` carries the deterministic maximized main-window placement used by the live UI and startup-diagnostics harnesses
- importable profile generation lives in `emule_test_harness.live_profiles`; scenario scripts should use that module's typed profile and WebServer specs instead of open-coded `preferences.ini` patch loops
- product-family private/local eMule harness profiles should also use `emule_test_harness.live_profiles`; the shared builder owns UTF-16 `preferences.ini` writing, identity-file preservation, transient cleanup, and private harness defaults
- the builder injects only runtime-specific transport, logging, bind, temp, working-folder, WebServer, and shared-directory settings per run
- runtime working folders are copied from that seed and then expanded with per-run logs, temp files, and other mutable state
- use `--profile-seed-dir <path>` on live harness entrypoints when diagnosing against an alternate seed

Live Arr environment:

- Prowlarr-only live checks require `PROWLARR_URL` and `PROWLARR_API_KEY`
- Radarr/Sonarr live-wire checks additionally require `RADARR_URL`, `RADARR_API_KEY`, `SONARR_URL`, and `SONARR_API_KEY`
- live scripts load process environment variables first, then fall back to an ignored dotenv file selected by `--env-file`; the default fallback is `.env.local`
- `.env.local`, `.env`, and `.env.*` are ignored; do not commit real API keys
- `.env.example` is the tracked redacted template for live Arr/Prowlarr variables
- live-wire runtime search terms, Radarr movie terms, Sonarr series terms, bootstrap hashes, and direct ED2K bootstrap rows live only in an ignored JSON file selected by `--live-wire-inputs-file`; the default is `live-wire-inputs.local.json`
- real-profile process-monitor inputs live only in ignored `live-process-monitor.local.json`; copy `live-process-monitor.example.json` and set `profileDir` locally instead of committing operator paths
- local package install inputs live only in the ignored live-wire JSON under `local_package_install`; use `python -m emule_workspace install-local-package --live-wire-inputs-file repos\emulebb-build-tests\live-wire-inputs.local.json` to rebuild the installer-created full-suite profile under the target install root; `import_profile_dir` bootstraps from an existing profile root only when the suite profile does not already exist, and retired `profile_dir` / `procdump_path` keys are rejected
- do not commit operator-owned live search terms, live transfer hashes, live magnets, or direct ED2K bootstrap rows to tracked files; tracked fixtures and docs must use placeholders or redacted summaries
- `live-wire-inputs.example.json` is the tracked schema example; copy its shape into the ignored local file and replace the placeholder values with operator-owned current inputs; `target_path` may persist `%EMULEBB_LOCAL_INSTALL_PATH%` and `import_profile_dir` may persist `%EMULEBB_LOCAL_TEST_PROFILE_PATH%`
- auto-browse live fallback automatically refreshes the ignored live-wire JSON when it discovers a safe live search result with usable hash, name, size, and source metadata
- persisted live reports redact exact runtime terms, movie titles, magnets, and real transfer hashes, keeping counts, indexes, sizes, and presence flags instead
- ordinary live eMule profiles apply the workspace live-network policy: P2P `BindInterface=hide.me`, empty P2P `BindAddr`, and main P2P `UPnP` enabled; only the policy-bounded native parity campaign uses inherited `X_LOCAL_IP` directly

Persisted full-tunnel diagnostics soak:

- configure the ignored `live-wire-inputs.local.json` with the existing MFC profile and the operator-owned persisted Rust profile; the Rust profile is imported transactionally only when empty and otherwise must already be valid
- configure the ignored `vpn-guard-live.local.json` for `hide.me` and the required public CIDRs; the controller performs a read-only preflight and starts nothing unless hide.me is active, split tunneling is off, representative public routes use hide.me, loopback control is valid, and both diagnostics binaries exist
- run `python scripts\persisted-soak-control.py start --observer-drive-actions --observer-action-success-target-per-method 4` for a detached, until-stopped dual-client diagnostics session; it delegates client lifecycle exclusively to `launch-soak.py`, preserves the profile import/reuse contract, starts the attach-only bounded observer, and starts a bounded rotating health watcher
- run `python scripts\persisted-soak-control.py run-to-gate --observer-action-success-target-per-method 4` for the blocking release form; it starts the same maintained session, requires the owned launcher, observer, and watcher to remain alive while waiting for the durable gate, and always stops and finalizes diagnostics on green, divergence, timeout, failure, or operator interruption
- the observer attaches to the launcher's existing campaign, records complete diagnostic-writer health in bounded checkpoints and cumulative state, and never cleans, launches, or stops either client; `--no-observer` disables it, and an enabled observer requires the watcher
- action driving derives stable campaign-scoped ASCII and NFC Unicode search terms, exercises only eD2K server and Kad search, counts only complete terminal parity evidence, retries public misses, connectivity skips, and incomplete evidence without consuming the success target, and continues alternating both methods after the gate becomes green or failed
- run `python scripts\persisted-soak-control.py gate-status`; it emits the current durable parity gate and exits successfully only after both eD2K server and Kad reach their configured successful-cycle targets with no confirmed divergence
- run `python scripts\persisted-soak-control.py status` for exact launcher/observer/watcher identity, Rust and MFC process counts, loopback REST health, current full-tunnel health, and the latest canonical run state
- run `python scripts\persisted-soak-control.py stop` to request canonical graceful teardown, including MFC preference restoration; only exact still-live launcher, observer, or watcher identities may receive the bounded forced fallback
- controller state, output logs, watch heartbeat, and rotated watch JSONL stay under `EMULEBB_WORKSPACE_OUTPUT_ROOT\soak\control`; the controller never mutates hide.me settings or inherited workspace environment variables

The dual-client and Rust-only watchers retain an active JSONL file and up to
four numbered archives by default, with an 8 MiB limit per file. The Rust-only
`watch-trend` command reads recent complete records across rotation. Detached
Rust-only watches write each sample to history without duplicating it in stdout.

Native Windows Rust/MFC parity campaign:

- put exact download links and share roots in the two ignored `live-wire.local.*-fixtures.txt` files and configure only their filenames, capture selection, and forbidden roots under `native_parity` in ignored `live-wire-inputs.local.json`
- From the canonical workspace checkouts, run `python scripts\native-windows-parity-campaign.py`. It builds Rust regular and diagnostics and MFC Debug, Release and diagnostics. Then it validates the protocol catalog and executes the stock oracle's Rust proofs before recording the four direct-route cases and comparing both pairs offline.
- Either skip option requires a v3 campaign summary with the same revisions and binary hashes and the ordered skipped-stage results. Deterministic reuse also validates the two sibling receipts and their digests. Use the focused Builder lanes for workstream-native proof.
- each direct recording uses a fresh profile, a dynamically resolved Npcap adapter, one exact-protocol-port PCAPNG, converged diagnostics dumps, filtered server/global/Kad Linux PDF searches, approved shares, and every exact eD2K fixture; PCAP acceptance requires Tshark-readable relevant frames and rejects premature or size-limit capture termination
- the ignored configuration plus download/share fixture files are pinned before the campaign and rechecked before every capture and at final adjudication; approved roots must finish hashing and advertise exactly the locally counted files before actions proceed, with bounded retries for non-atomic inventory snapshots while the catalog is growing and fail-fast rejection of malformed or unapproved identities; download action windows stay open through terminal byte/hash verification
- completed payloads are never opened or executed; size and eD2K are verified locally, SHA-256 is compared privately across all four Rust/MFC and UPnP/firewalled copies, and retained summaries expose only counts and booleans; each ZIP is a sanitized report while raw PCAPNG, diagnostics, completion identities, and payloads remain in its `-private-artifacts` sibling for local re-verification and offline diffing
- configured forbidden legacy roots are checked against every selected campaign path, process command/executable, open handle, and before/after metadata fingerprint; unrelated pre-existing eMuleBB/eMule clients are rejected
- firewall rules have unique campaign-owned names and are removed on every exit path; exact campaign ports must be absent before launch, present during UPnP, absent during the forced-firewalled case, and absent again after shutdown; when an UPnP run proved the mappings absent-before and exact-local-while-active, teardown removes only those exact mappings before auditing absence

Terminology:

- live profile seed: the tracked deterministic eMule config baseline under `manifests\live-profile-seed\config`
- startup diagnostics: runtime Chrome Trace output named `emulebb-diagnostics-startup.trace.json`
- REST coverage/stress budget: a test-budget preset selected with `--rest-coverage-budget` or `--rest-stress-budget`

Canonical live REST E2E lane:

- `scripts\rest-api-smoke.py` is the operator-facing entrypoint for the canonical isolated REST live E2E lane
- the Python runner is intentionally strict pass/fail and owns app resolution, report publication, and latest-report mirroring directly
- the lane launches `emulebb.exe` with explicit `-ignoreinstances -c <profile-base>` and enables WebServer REST against one per-run localhost port
- the default REST coverage budget is `contract`, which records safe coverage
  for the broadband `/api/v1` contract; `--rest-coverage-budget smoke` keeps
  the older lighter pass, while `contract-stress` also enables stress unless a
  stress budget is supplied explicitly
- contract coverage is OpenAPI-driven and records safe route counts, method
  counts, success/error outcomes, skipped unsafe operations, and per-family
  coverage in the run report
- `--rest-stress-budget smoke` runs the bounded release-gate stress pass used
  by the aggregate live E2E lane; it mixes read routes with safe no-op mutation
  routes for preferences, missing transfers, source browse, Kad recheck, and
  search start/stop validation; `off` disables stress and `soak` is reserved
  for longer operator-driven runs with explicit duration/concurrency knobs
- each run refreshes `server.met` and `nodes.dat` in the isolated profile from `https://emule-security.org/` / `https://upd.emule-security.org/` before launch, and records file sizes plus SHA-256 hashes in the report; `--skip-live-seed-refresh` keeps the checked-in seed files for offline diagnosis
- the lane requires real server-connect activity, Kad running state, network readiness, and one or more real live search lifecycles through the requested network paths; configured live-wire searches use REST `type=any` so operator-owned open terms are not incorrectly constrained to program-only results
- `--server-search-count <N>` and `--kad-search-count <N>` cycle through the `search_terms.generic_open` values from the live-wire input file for exact per-network live search counts
- `-KeepRunning` leaves the launched isolated eMule instance alive after a passing run and forces artifact retention so the profile can be inspected afterward
- failure artifacts include the failing phase plus the last observed server/Kad state so live-network regressions are diagnosable

Cold-start REST dump stress lane:

- `scripts\rest-cold-start-dump-stress.py` launches a fresh isolated profile,
  drives phased live REST search/download stress, and captures baseline, peak,
  and post-drain diagnostics for memory leak triage
- the lane uses Sysinternals `procdump64`, `handle64`, and `listdlls64` plus
  Windows SDK `cdb` when available; `--enable-umdh` additionally enables
  `gflags` UST before launch, captures UMDH snapshots, and restores the image
  flag before exit
- reports are written under
  `state\test-reports\rest-cold-start-dump-stress\...`; scratch profiles,
  dump files, CDB transcripts, handle snapshots, module inventory, CPU traces,
  and optional UMDH diffs are kept under the matching
  `state\test-artifacts` run tree before publication
- live download triggers actively start safe real downloads and allow archive,
  audio, and video candidates while still blocking executable/script payloads;
  if the live network does not expose enough safe candidates, the lane returns
  inconclusive instead of failing the build
- run it explicitly with `python -m emule_workspace test live-e2e --suite
  rest-cold-start-dump-stress`; it is not part of the default aggregate suite
  because it captures full process dumps

Real-profile process monitor:

- `scripts\live-process-monitor.py` launches the selected `emulebb.exe` with
  `-ignoreinstances -c <profileDir>` and samples CPU, private bytes, working
  set, handles, REST `/api/v1/status` counters when `baseUrl` and `apiKey` are
  configured, ETW/xperf CPU samples by default, delayed spike dumps, and an
  optional final full-memory dump
- runs are intentionally long; `durationSeconds` and `--duration-seconds` must
  be at least 1800 seconds so memory trends are not confused with startup
  transients
- CPU diagnosis should use the default ETW/xperf sampling run first; full spike
  dumps now default to at most two captures after the initial startup delay
- optional `--enable-umdh` wraps the run with `gflags /i emulebb.exe +ust`,
  captures baseline/final UMDH snapshots, diffs them, and disables UST during
  cleanup; UMDH is rejected when combined with ETW CPU profiling or full
  ProcDump captures so heap runs stay separate from CPU runs
- run it directly with `python scripts\live-process-monitor.py --configuration
  Release`, or through the aggregate runner with
  `--suite live-process-monitor`

Rust 100k shared-library I/O characterization:

- `python scripts\rust-shared-library-io.py describe` inventories physical
  disks and prints the exact SSD fixture/report locations without creating the
  fixture. It intentionally omits disk serial numbers.
- `prepare` creates or resumes an owned 100,000-file, 10,485,760,000-byte tree
  below `EMULEBB_WORKSPACE_OUTPUT_ROOT\profiles`. The tree has 100 top-level
  directories, 100 leaves per top level, and 10 generic `.bin` files per leaf;
  a fixed 16-file cohort covers NFC/NFD, compatibility, case, accented, CJK,
  emoji, bracketed, and long-Unicode names without changing the size buckets;
  the final 1,000 files use safe relative paths of at least 300 characters.
  It refuses a non-SSD target unless `--allow-non-ssd` is explicitly supplied.
- `run` uses a fresh isolated profile with ED2K, Kad, NAT, and automatic connect
  disabled. After best-effort initial hashing it drives live create, in-place
  modify, rename, and delete operations over a 1,000-file / 100-MiB cohort split
  evenly between normal and long paths. It then records restart persistence, a
  no-change reload, and an offline 1% mutation followed by incremental reload and
  final restart. No phase claims to be a cold-cache measurement.
- Windows resolves mount points to physical disks and uses verbatim paths only
  for filesystem calls. Native Linux resolves local block devices through
  `findmnt`/`lsblk`; ambiguous composite devices fail instead of being guessed.
  Validation records Windows lengths as UTF-16 code units and Unix lengths as
  encoded bytes, including component maxima and explicit case/normalization
  collision capability dispositions.
  `--watcher-timeout-seconds` and `--watcher-poll-seconds` tune only live watcher
  convergence.
- Reports below `EMULEBB_WORKSPACE_OUTPUT_ROOT\reports\emulebb-rust\shared-library-io`
  contain sanitized path fingerprints, strict REST/SQLite identity evidence,
  reload/hash counters, watcher throughput, REST latency, process and
  physical-disk I/O, SQLite/WAL size, and transfer-directory counts. Functional
  divergence fails the command; performance values are characterization only.
- The fixture is retained for follow-up disk testing. Only
  `cleanup --confirm-delete` removes its owned fixture/profile tree; reports are
  retained.
- `mixed-transfer` uses a fresh loopback receiver with 100,000 retained jobs
  and a separate 64 MiB download capped at 512 KiB/s at the source. It checks
  both upload lists, delivery, removal and durable Kad writes. The retained
  jobs provide history and queue load. Only one transfer carries the payload.
- To observe Downloads in two tabs, install the Harness Playwright dependency
  and its Chromium build, then run
  `python -B -m emule_workspace test rust-shared-library-io mixed-transfer --measure-webui`
  from the registered Builder with the selected workstream. Use a daemon
  with the WebUI embedded. The browser is optional for other runs.
  `transfer.webui` records at least 12 seconds of transfer progress per
  window with one view visible, both hidden, one resumed and both visible.
  Chromium drives the real UI with simulated visibility changes. Compare
  subscriber counts, decoded response bytes for the download list and
  snapshot, and receiver CPU and working set changes. Resume and completion
  observations include polling delays. The figures describe this workload
  and exclude transport overhead and browser resource use.
- `media-describe` and `media-run` extend the same harness to an operator-owned
  `live-wire-emulebb-rust-sharedroots.local.txt`. The file contains one absolute
  existing directory per line and stays ignored. Select up to 16 small,
  quiescent local directories. Each physical disk has one combined budget
  of 128 files, 4 GiB and 256 entries including directories. The metadata
  check rejects an oversized tree in full, nested roots, links and ambiguous
  storage. Use immutable inputs when possible. Repeated metadata checks
  cannot freeze a mutable tree or detect all content changes.
- `media-run` reads those directories with a fresh isolated profile and
  reports aggregate I/O without publishing local paths. After the first
  accepted hash pass and clean shutdown, `--stop-after-initial` preserves a
  checkpoint. Repeat with `--resume-run-id ID` in place of that flag to
  verify the same sources, binary, stopped profile and cohort before the
  metadata-only reload. An interrupted scan can be inspected separately.
- Multi-HDD acceptance requires at least two resolved disks, concurrent hashing
  across disks, no more than one active hash per disk, complete hash plans,
  intact catalog rows, and a no-change reload with zero planned/read payload
  bytes. Use `--roots-file` for another private roots list or `--minimum-disks`
  to raise the topology requirement.
- `media-inspect [--run-id ID]` summarizes the durable hash/catalog evidence
  left by an operator-interrupted multi-HDD run. It distinguishes unique hashes
  from duplicate source paths and reports only aggregate counts, bytes, storage
  integrity, and sanitized log classes. `media-run` checkpoints live progress,
  process I/O, and cumulative per-disk deltas every 30 seconds, and Ctrl+C
  records an explicit `interrupted` report before stopping the isolated daemon.

Fake/Kad trust soak lane:

- run it through the workspace wrapper with
  `python -m emule_workspace test fake-kad-trust-soak`
- the default duration is 10,800 seconds (3 hours), with one Kad search at a
  time and cleanup after every cycle
- the report focuses on fake-file risk invariants, canonical name divergence,
  ignored release-noise tokens, Kad publish-info buckets, result volume,
  failed/zero-result cycles, and process resource/CPU samples
- reports are written under `state\test-reports\fake-kad-trust-soak\...` and
  mirrored to `state\test-reports\fake-kad-trust-soak\latest`

Aggregate live E2E lane:

- `scripts\run-live-e2e-suite.py` is the operator-facing aggregate runner for the maintained UI, REST API, and live-wire scenarios
- the default run sequences Preferences UI, Shared Files UI, config-stability UI, shared-hash UI, startup-diagnostics scenarios, REST live smoke, and auto-browse live coverage
- `--profile release-expanded` is the bounded weak-path release gate: it runs
  Preferences with directory-tree stress, Shared Files, shared-hash shutdown,
  Search UI, shared-directories REST, REST API adversity, cold-start telemetry,
  local dump/crash smoke, and auto-browse coverage
- `--profile multi-client-p2p` runs the deterministic eD2K/Kad matrix for
  eMuleBB MFC, Rust, fixed stock, and current upstream aMule; generic REST and
  qBittorrent-compatible controller coverage remains in the REST API suites
- `--profile release-expanded-quick`, `--profile stabilization-stress-quick`,
  and `--profile cpu-heavy-quick` are the first-pass failure triage gates; they
  keep the same fixture classes and live-profile isolation but reduce REST
  budgets and run the 1k Shared Files tree-refresh scenario instead of the full
  50k tree
- full stress profiles run Shared Files tree-refresh in two stages: the 1k
  smoke fixture (`tree-refresh-smoke-1k`) runs first to catch setup and cache
  regressions quickly, then `tree-refresh-stress-50k` runs as the overnight/full
  capacity check
- `release-expanded` requires 50 server searches plus 50 Kad searches and
  100 successful paused download triggers; success means REST accepted the
  download and the transfer materialized in the queue, not that the download
  completed
- `--profile ui-resource-depth` is the release resource gate for language and
  UI shell coverage: it runs `resource-ui-smoke` across the canonical stock
  language manifest, hard-fails missing release language DLLs, then runs the
  Preferences UI roundtrip
- Shared Files UI is always expanded to include `fixture-three-files`, `generated-robustness-recursive`, and `duplicate-startup-reuse`; config-stability and startup-diagnostics scenarios are also passed explicitly
- REST live smoke defaults to six server searches and six Kad searches using the configured live-wire open-term list, and enables UPnP in the isolated profile so current NAT-mapping behavior is exercised through the live lane
- aggregate reports mark whether REST contract completeness was expected and
  which Arr/Prowlarr live-wire suites were included; expanded/stress reports
  also include a `weak_path_matrix` with adversity, queued-download, UI, and
  integration coverage targets
- aggregate reports classify inconclusive live-network child suites separately
  from blocking harness/app inconclusive states; UI/resource failures are hard
  failures, not accepted inconclusive results
- REST live smoke is invoked with `--rest-coverage-budget contract` and
  `--rest-stress-budget smoke` by default; use the aggregate runner's REST
  budget flags to reduce or expand that budget for a specific run
- REST and auto-browse child runs refresh `server.met` and `nodes.dat` from `https://emule-security.org/` / `https://upd.emule-security.org/` unless `--skip-live-seed-refresh` is supplied
- the aggregate runner continues after child-suite failures by default to expose multiple breaking points in one pass; use `--fail-fast` only when a short diagnostic run is needed
- each child suite keeps its normal report directory, while the aggregate run
  also writes `state\test-reports\live-e2e-suite\...\live-e2e-suite-result.json`
  and refreshes `state\test-reports\live-e2e-suite\latest`

Canonical live auto-browse lane:

- `scripts\auto-browse-live.py` is the operator-facing entrypoint for the isolated remote-share auto-browse validation
- the scenario enables `AutoBrowseRemoteShares=1`, keeps REST on one per-run localhost port, and writes the P2P `BindInterface` preference directly as `hide.me`
- the default P2P bind target is the `hide.me` interface and the scenario always enables the main P2P `UPnP` setting
- the scenario relies on `Autoconnect=1` in the isolated profile and intentionally does not issue overlapping REST connect requests for eD2K or Kad
- the scenario first waits for real browse-capable clients to accumulate naturally after server+Kad autoconnect; transfer/source bootstrap is only a fallback if natural auto-browse never starts succeeding
- the transfer bootstrap path tries configured `auto_browse.bootstrap_transfer_hashes` first, then falls back through the configured open-term list, and refuses `.exe` candidates when selecting a downloadable result
- when the fallback search path finds a safe sourced result, it automatically updates the ignored live-wire input file so future runs can bootstrap from the discovered hash/direct ED2K row
- like the REST smoke lane, each run refreshes `server.met` and `nodes.dat` in the isolated profile from eMule Security unless `--skip-live-seed-refresh` is supplied
- the lane requires:
  - real eD2K server connectivity
  - Kad running state
  - acquisition of one live transfer with sources
  - at least one successful automatic remote-share browse that logs success and persists `.browsecache` output
- `--keep-running` leaves the launched isolated eMule instance alive after a passing run and forces artifact retention so the profile can be inspected afterward
- artifacts are published under `state\test-reports\auto-browse-live\...` with
  the same latest-report mirroring as the other Python-first live harnesses

Shared Files live UI regression:

- `scripts\shared-files-ui-e2e.py` is the operator-facing entrypoint for the real Win32 Shared Files regression
- it launches `emulebb.exe` with explicit `-ignoreinstances -c <profile-base>` so the run stays isolated from local user sessions
- the checked-in seed profile must stay initialized; the Python harness validates the seed keys, writes deterministic maximized window placement, and patches only per-run incoming, temp, and shared-directory paths
- the default UI run now covers two scenarios: the original three-file deterministic smoke case plus a generated recursive robustness tree under the configured long-path shared root
- the regression asserts that the main window starts maximized and exercises exact default-name ordering, size ascending and descending sorts, name ascending and descending sorts after reload, selection-detail updates, reload preservation of the active descending size sort, and large-tree row-count/set/prefix checks driven by the generated manifest
- `--scenario` can be repeated on the Python entrypoint to run only `fixture-three-files` or only `generated-robustness-recursive`
- each run publishes artifacts and `shared-files-ui-e2e-summary.json` under
  `state\test-reports\shared-files-ui-e2e\...` and refreshes
  `state\test-reports\shared-files-ui-e2e\latest`
- the shared `state\test-reports\harness-summary-result.json` now includes a
  `live_ui` section when that regression is run

Config-stability live UI regression:

- `scripts\config-stability-ui-e2e.py` is the operator-facing entrypoint for long `-c` config-path startup, settings-save, and relaunch-stability coverage
- it launches `emulebb.exe` with explicit `-ignoreinstances -c <profile-base>` under a deliberately deep profile root so `profile-base\config\preferences.ini` exceeds normal Win32 path limits
- the default run covers `long-config-settings-roundtrip` and `long-config-shared-stress`
- the roundtrip scenario edits the real Preferences dialog, saves `OnlineSignature`, verifies `preferences.ini`, relaunches the same long-path profile, and confirms persisted UI state
- the stress scenario repeats launch, Preferences save, Shared Files activation, and clean shutdown across multiple cycles while recursively sharing the generated robustness tree under the configured long-path shared root
- each run publishes artifacts and `config-stability-ui-e2e-summary.json` under
  `state\test-reports\config-stability-ui-e2e\...` and refreshes
  `state\test-reports\config-stability-ui-e2e\latest`

Preferences live UI regression:

- `scripts\preference-ui-e2e.py` is the operator-facing entrypoint for the real Preferences dialog regression
- it launches an isolated profile, opens Preferences, drives the WebServer page fields for max upload size and allowed IPs, then drives the Tweaks advanced tree through real tree selection, checkbox/radio activation, and in-place edit controls
- the scenario saves through the dialog and asserts `preferences.ini` persistence for crash dumps, log size/buffer/format, performance logging, text editor command, preview small-block policy, chat/session limits, WebServer max upload, and WebServer allowed IPs
- each run publishes `preference-ui-e2e-summary.json` under
  `state\test-reports\preference-ui-e2e\...` and refreshes
  `state\test-reports\preference-ui-e2e\latest`

Startup-profile scenarios:

- `scripts\startup-diagnostics-scenarios.py` builds deterministic Chrome Trace `emulebb-diagnostics-startup.trace.json` artifacts for multiple live-profile scenarios without changing app behavior
- the trace includes stable readiness, Shared Files hashing, Statistics dialog, and broadband lifecycle phase ids so Perfetto and the JSON summaries can separate startup, UI setup, queue wait, worker-thread bring-up costs, and final shared-hash drain time
- the default run covers `baseline-no-shares`, `fixture-three-files`, `long-paths-root-only`, `long-paths-recursive`, `long-path-output-root-only`, `long-path-output-recursive`, `long-path-emule-fixture-root-only`, `long-path-emule-fixture-recursive`, `shared-files-robustness-root-only`, and `shared-files-robustness-recursive`
- `--scenario` can be repeated on the Python entrypoint to run only the scenarios you want
- `scripts\create-long-paths-tree.py` now lives in this repo and materializes the generated long-path fixture trees plus `generated-fixture-manifest.json` under the configured long-path shared root
- the long-path scenarios target the configured long-path shared root by default, regenerate the repo-owned fixture tree as needed, and expand `shareddir.dat` deterministically in the recursive cases
- each scenario summary now also records shareddir payload metrics plus tree-shape metrics such as depth, longest paths, and counts beyond the Windows path thresholds
- each scenario summary includes highlighted timings, normalized derived timings, and the top slowest startup phases, and the combined summary adds direct delta comparisons between the main long-path, generated output, and Shared Files robustness root-only vs recursive variants
- each run publishes scenario artifacts plus
  `startup-diagnostics-scenarios-result.json` and
  `startup-diagnostics-scenarios-summary.json` under
  `state\test-reports\startup-diagnostics-scenarios\...` and refreshes
  `state\test-reports\startup-diagnostics-scenarios\latest`
- the shared `state\test-reports\harness-summary-result.json` now includes a
  `startup_diagnostics` section when that runner is used

Tracked-file privacy guard:

- `scripts\guard-tracked-files.py` fails when tracked files contain local user-home paths or personal-identifier filename leaks derived from the current environment or an untracked local override file
- the guard implementation is owned by `repos\emulebb-tooling\ci\policy_guards.py`; this repo keeps only a compatibility import facade and operator wrapper
- `scripts\build-emule-tests.py` runs that guard by default before building
- the same guard is enforced in GitHub Actions for pushes and pull requests

Native seam coverage and shared reports:

- `scripts\run-native-coverage.py` builds `emule-tests.exe`, runs the requested doctest suites under OpenCppCoverage, and writes Cobertura plus summary outputs under `state\test-reports\native-coverage`
- `scripts\run-community-core-coverage.py` chains the canonical `main` and `community` native-coverage runs with the workspace live-diff pass and writes a combined summary under `state\test-reports\community-core-coverage`
- Python OpenCppCoverage resolution uses an explicit install root when provided, otherwise discovers `OpenCppCoverage.exe` from `PATH`, and finally falls back to a repo-managed pinned install under `tools\OpenCppCoverage`
- `scripts\run-live-diff.py` writes both text and JSON parity/divergence summaries under `state\test-reports`
- `scripts\publish-harness-summary.py` combines native coverage, parity, optional live-harness manifest data, optional live UI status, and optional startup-diagnostics scenario status into one shared summary under `state\test-reports`
