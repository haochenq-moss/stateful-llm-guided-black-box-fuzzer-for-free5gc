# Go white-box NAS fuzzing: decoder and AMF targets

## Audited pin and exact boundary

The local free5GC checkout at core commit
`48a831b55260a2f7e61d3dc486f8479360abfa70` has an AMF submodule at
`9ba8d971463e7161307cde990f5430b745b7b337`. Its `NFs/amf/go.mod` requires
`github.com/free5gc/nas v1.3.0`; this harness pins that module version.

The decoder arms (`raw`, `valid-seeded`, `llm-seeded`) call
`github.com/free5gc/nas/message.Parse(data, nil)`. This is
the NAS message decoder with a nil security context. It does not run
`nas_security.Decode`, the AMF `HandleNAS` procedure, NGAP decoding, N2 transport,
or any NF-to-NF operation. For protected messages it therefore does not model
normal integrity/ciphering validation. The AMF arms are described under
[AMF targets](#amf-targets).

The upstream decoder recovers some internal panics and returns an error
containing the stack trace. The harness turns that specific error into a
failing fuzz case so Go can save and minimize it. A recovered parser panic is
not the same as process termination and is not, on its own, a vulnerability.

The runner uses Go 1.26.2 and Python 3's standard library. Installing the
Python package requires Python 3.12 or newer as declared in `pyproject.toml`.
If `go` is not on `PATH`, the runner and functional script look in
`$GOROOT/bin`, then `/usr/local/go/bin`. The runner disables Go module
downloads; dependencies must already be present in the local Go module cache.
Decoder arms open no network sockets, and AMF arms use loopback only.
`seeds.py` is the one component that reaches outside the host: it calls the
selected LLM API.

`pins.json` fixes the study's free5GC and AMF commits, Go version, and the NAS
version the AMF requires. `run` refuses to start on a mismatch unless
`--allow-unpinned` is given, and records the mismatches. Each manifest also
records the Go build settings, `go.mod`/`go.sum` hashes, Python version, and
the number of uncommitted entries in both checkouts. A dirty checkout is
recorded, not rejected, for decoder arms, which compile no free5GC source. AMF
arms compile the AMF and refuse uncommitted changes there.

## AMF targets

| Arm | Entry point | What is fixed by the harness |
| --- | --- | --- |
| `amf-registration` | `nas.HandleNAS`, InitialUEMessage | New UE context |
| `amf-authentication` | `nas.HandleNAS`, uplink | A registration request first; state set to Authentication; empty AKA context |
| `amf-session` | `nas.HandleNAS`, uplink | Registered UE, NAS keys, one PDU session; input is the plain 5GMM message, which the harness protects with NIA2/NEA2 at COUNT 0 |
| `amf-security` | `nas_security.Decode` | Upstream `FuzzNASSecurity`, unchanged |

```bash
python3 campaign.py test-amf
python3 campaign.py run --arm amf-session --seconds 60
python3 campaign.py replay results/go-fuzz/<run>
python3 campaign.py coverage results/go-fuzz/<run>
```

The runner copies the pinned AMF module to a temporary directory, adds
`amf/harness_test.go` and `config/amfcfg.yaml`, and tests the copy, so the
checkout is not modified. After every input the first three targets remove all
UE and RAN UE contexts, which the upstream `FuzzHandleNAS*` fixtures do not.
A panic or a call that does not return within 10 s fails the input. Security
header, MAC and COUNT handling are **not** fuzzed by `amf-session`.

**NRF, NSSF and SMF are a loopback stub with canned replies.** A request that
reaches it shows that AMF sent it, nothing about a real NF. No AUSF, UDM or PCF
is emulated, so registration and authentication stop where AMF needs them. NGAP
downlink writes are discarded.

The ordered-trace targets (`amf/trace_test.go`), which add AUSF, UDM and PCF
replies to reach the Registered state, are used only by the
[scheduling experiment](EXPERIMENT.md) and `test-amf`.

The first AMF fuzz build instruments every dependency and takes a long time on
the 1-CPU, 1.9 GB study host, which rebooted once during such a build; the
cause was not confirmed. The runner therefore builds first with `GOGC=30`,
records that time separately, and stops any command when available memory plus
free swap falls below about 200 MB.

### Known hang in the pinned AMF

A registered UE that asks for a new PDU session on a slice for which the AMF
holds no NSI information makes `SelectSmf` look up an NSSF. If the NRF returns
none, the pinned AMF (`9ba8d97`) retries every 2 s without limit.

```bash
python3 campaign.py test-amf --no-nssf   # fails with "hang:" after 10 s
```

- The stub registers an NSSF by default, as a normal core would, so campaigns
  do not stop on this.
- **Not new:** current upstream `free5gc/amf` main calls
  `SelectNssfWithTimeout` here instead.
- From code review only: NGAP tasks go to a fixed worker pool keyed by UE ID
  (by default one per CPU), so a stuck worker would delay other UEs on it. This
  was not tested in a running core, and security impact is undetermined.

## LLM seed generation

Seeds are generated **between** campaigns. Go's mutation loop never calls or
reads the LLM, and the contextual bandit is not part of this pipeline.

```bash
python3 seeds.py explore --mode encode          # structured messages
python3 seeds.py explore --mode mutate          # byte edits to existing seeds
python3 seeds.py refine results/seeds/<generation>
python3 campaign.py run --arm llm-seeded --seed-dir results/seeds/<generation> --seconds 60
python3 campaign.py coverage results/go-fuzz/<run>
python3 seeds.py explore --campaign-run results/go-fuzz/<run> \
  --coverage-summary results/go-fuzz/<run>/coverage.json   # corpus refresh
```

- `encode` accepts RegistrationRequest, IdentityResponse,
  AuthenticationResponse, AuthenticationFailure, Status5GMM, and
  DeregistrationRequest (UE originating) with a restricted set of fields.
  `nastool/` encodes them with the pinned `free5gc/nas` library and keeps only
  output that the same library parses. This shows library-level consistency,
  not 3GPP conformance or acceptance by the AMF. Identities are limited to
  null-scheme IMSI SUCI.
- `mutate` applies `set`, `insert`, `append`, `delete`, `truncate`, or `flip`
  to existing seeds. Outputs are labelled `mutated-malformed` and kept whether
  or not they parse.
- `--no-rag` removes the specification notes. `--source-run` adds an earlier
  generation's accepted seeds as context. `refine` returns to rejected
  proposals, and in `mutate` mode to outputs that did not parse.

Each generation directory holds `generation.json` (model, temperature, prompt
version and hash, latency, token usage, counts, pins), `prompt.txt`,
`response.txt`, `records.jsonl` (one record per proposal, including rejected and
duplicate ones, with its source and SHA-256), and `corpus/`.

`--provider deepseek` (default, model `deepseek-flash`) uses DeepSeek's hosted
API with `DEEPSEEK_API_KEY` from the environment or `../.env`. Prompts leave the
machine: specification notes, seed bytes, and uncovered function names. The API
has no seed parameter and reports no model digest, so generations cannot be
reproduced by rerunning; keep the saved responses. `--provider ollama` records
the local model digest and passes `--seed`, but has not been run here because no
Ollama installation or model is present.

## Comparison arms

Each `run` invocation launches one arm. The arms use the same parser entry
point; run them sequentially with matching `--seconds` and `--parallel`
settings. When multiple manifests are analyzed together, the analyzer rejects
differences in the pinned versions, harness, host metadata, budget, worker
count, and minimization settings. A single-arm report is not a between-arm
comparison, and distinct run directories alone do not prove statistical
independence or identical physical hardware:

- `raw`: one empty byte-string seed.
- `valid-seeded`: four valid NAS examples drawn from upstream
  `free5gc/nas v1.3.0` message tests.
- `llm-seeded`: only the corpora given with `--seed-dir`. The analyzer groups
  these runs by provider, model, mode, RAG, coverage feedback, and seed-set
  hash, so different generations are never pooled.

These are message-level examples, not full stateful procedure traces. The
`mutate` edits happen once during seed preparation; Go native fuzz mutation is
not field-aware. No statistical significance test is run by
the supplied summary. Failed or truncated runs are excluded from throughput
medians, and the analyzer suppresses a per-arm median until at least two
successful runs exist.

## Commands

Run the fixed-vector decoder functional workflow from the project directory:

```bash
sh whitebox/run-functional-tests.sh
```

The workflow runs the valid-seed, decoder-vector, and `nastool` encoder tests,
including parse/encode round trips. It disables module downloads and
automatic Go toolchain downloads; the pinned toolchain and dependencies must
already be installed. It exits nonzero if the tests or build fail. These are
decoder unit tests, not AMF, integration, or security tests; no LLM or API key
is used.

```bash
GOPROXY=off GOSUMDB=off go test -count=1 ./...
python3 campaign.py run --arm raw --seconds 60 --parallel 1
python3 campaign.py run --arm valid-seeded --seconds 60 --parallel 1
python3 campaign.py replay results/go-fuzz/<run-directory>
python3 campaign.py analyze results/go-fuzz/<run-a> results/go-fuzz/<run-b> \
  --output results/go-fuzz/summary.json
```

Each run gets an isolated Go fuzz corpus cache while reusing the normal Go
build cache. The runner preserves Go's actual saved corpus, then removes only
that run's temporary fuzz cache. `replay` copies the harness and saved corpus
to a temporary module and runs `go test -run=^FuzzNAS...$`; this is ordinary
seed replay without fuzz mutation. It replays the saved corpus, not only
selected or minimized interesting inputs. Go's minimization setting applies
to failing inputs; non-failing coverage inputs are not minimized.

After replay, the runner updates each generated candidate record with that
input's individual test outcome and links the replay log/result. This is a
clean corpus replay only; a causal control replay and root-cause classification
still require manual triage. The standalone command
`go test -run='^<target>/<input-hash>$'` applies only when the input is present
under that Go package's `testdata/fuzz/<target>` directory.

The manifest reports Go's live fuzz progress and `new interesting` counts as
native fuzz feedback, not code branch counts. It records the Go-reported
elapsed time and computes average executions/second only for successful
runs. `coverage` replays a saved corpus and writes `coverage.json` with
statement coverage of the `nas/message` and `nas/ie` packages, plus
`amf/internal/...` for AMF arms. That is corpus-replay coverage, not coverage
over time, and no whole-service or downstream-NF coverage is collected.
Percentages from different targets are not comparable. The Go fuzz-time budget
starts after compilation; wall time including compilation is separately
recorded.

## Observed decoder panics

Both were found by fuzzing `message.Parse(data, nil)` with `free5gc/nas v1.3.0`
and Go 1.26.2. The library recovers the panic and returns it as an error, so
neither is a process crash. No security impact has been demonstrated.

| | Max data rate | LADN information |
| --- | --- | --- |
| Input | `2e 30 30 c1` | saved under `results/findings/ladn-information-panic` |
| Location | `ie/integrity_protection_maximum_data_rate.go:11` | `ie/ladn_information.go:30` |
| Reached from | PDU session establishment request (uplink) | Configuration update command (downlink type, still parsed) |
| Cause (code review) | No length check before reading two bytes | `uint8` offsets wrap past bounds checks; TAI length read unchecked |
| Fix | `patches/0001-…` | `patches/0002-…` |
| Replay | Fails unpatched, passes patched | Fails without patch 2, passes with it |

The pinned SMF calls `message.ParseGSM`, which also recovers panics, in
`internal/sbi/processor/pdu_session.go`; that path has not been executed.

### Patched runs

The pinned library stays the default. `--patched` applies every file in
`patches/` to a temporary copy of the module; the module cache and the free5GC
checkout are not modified, so deployed NFs still contain both faults. Each
manifest records the patch hashes, and the analyzer refuses to compare runs
with different ones.

```bash
python3 campaign.py test-patched
python3 campaign.py run --arm raw --patched --seconds 30
python3 campaign.py replay --patched results/go-fuzz/<unpatched-run>
```

Patched runs rebuild the NAS packages from a fresh directory each time, which
takes minutes on a small machine; this is outside the fuzz budget.

After both patches, the raw, valid-seeded, and three LLM-seeded arms each
completed 30 seconds, and one 180-second LLM-seeded probe found no further
panic. That does not show the decoder is free of them: other decoders, for
example `ie/rejected_nssai.go`, index without bounds checks on inspection and
have not been triggered or patched.

## Evaluation status

| Comparison | State |
| --- | --- |
| Raw, valid-seeded, LLM-seeded arms | One 30-second patched run each; no comparative result |
| Four AMF arms | One 30-second smoke run and replay each; no failures, no comparative result |
| With and without specification notes | Supported (`--no-rag`) |
| With and without coverage feedback | Supported (`--coverage-summary`) |
| DeepSeek versus Qwen 3 | Not run; needs an Ollama host |
| Refine, field-aware, minimization ablations | Partly supported; not run |
| Seed acceptance and LLM latency | Recorded per generation; not aggregated by `analyze` |
| Time to first fault, root-cause deduplication | Manual |
| Downstream NF replay | Not implemented |
| Outer scheduling of stateful traces | [Implemented](EXPERIMENT.md); results and their limits are in [reports/](../reports/) |

A meaningful comparison needs repeated, longer runs on an otherwise idle
machine. On the shared one-CPU host used here, the load average exceeded 8 and
throughput varied several-fold between identical runs.

## Source and service graph

```bash
python3 rank.py        # about 5 minutes on the 1-CPU study host
```

It checks `pins.json`, builds the extractor in `callgraph/` (its own Go module,
`golang.org/x/tools v0.54.0`, which must be in the module cache), analyzes AMF
and SMF, runs the three existing AMF targets on their seeds with coverage, and
writes `results/graph/`: per-process graphs, `ranking.csv` with every function
and all three scores, and `summary.json`. Nothing is pruned by rank.

**Nodes** are declared functions and methods (closures merged into their
creator) in the NF's `cmd`, `internal` and `pkg` trees, `free5gc/nas`, and, for
AMF, `free5gc/util/fsm`, whose callback table dispatches GMM messages. Test
files are excluded. Cross-process operations are separate `op:` nodes.

**Edges** point from caller to callee. VTA is the primary analysis and CHA the
comparison.

| Kind | Meaning | Count (VTA) |
| --- | --- | --- |
| `static` | Callee named at every call site found | 5323 |
| `dynamic` | Interface or function value, resolved by analysis | 892 |
| `async-*` | Started with `go` | 23 |
| `service-client` | Function to generated OpenAPI client operation | 60 |
| `service-server` | Operation to NF handler, from `callgraph/services.json` | 3 |

Only the three SMF session routes are joined, by manual review. Other
operations are leaves. From `nas.HandleNAS` the graph reaches 856 AMF functions,
501 SMF functions and 37 operations. No service interaction was observed at run
time, because no testbed is running.

### Measures

Computed on the part reachable from `HandleNAS`: degree (in plus out), exact
directed betweenness, and PageRank (damping 0.85) along call direction, so it
favors widely called functions. Top-20 results:

| Measure | Stable with 10% / 30% of edges removed | Same top 20 under CHA | Executed by existing targets |
| --- | --- | --- | --- |
| Degree | 0.93 / 0.93 | 0.43 | 55% |
| PageRank | 0.80 / 0.62 | 0.38 | 60% |
| Betweenness | 0.57 / 0.28 | 0.29 | 20% |

The first two numeric columns are mean or direct Jaccard overlap, 1 meaning
identical. "Executed" is the share of the top 20 AMF functions run by any target
seed; for all reachable AMF functions it is 25%. The measures barely agree with
each other (Jaccard 0.03 to 0.18; random sets would give 0.007).

- PageRank mostly lists getters and bit helpers, so it is a weak basis for
  choosing targets here.
- Betweenness lists `SendEvent`, `transport5GSMMessage`,
  `HandleULNASTransport`, the SMF client calls and the SMF session handlers,
  mostly unexercised by existing targets. That suggests a session-path target.
  It is partly built into the graph, since every path into SMF crosses one of
  three joined routes, and it is the least stable measure.
- CHA reaches 2203 nodes against 1394 for VTA. Rankings depend heavily on this
  choice, so report it with any result.

None of this shows that a highly ranked function is more likely to be faulty.
These figures were computed before the `amf-session` target existed; "existing
targets" means the three upstream AMF fuzz tests.

### Possible missed paths

Every AMF function executed by a target but not statically reachable from its
entry is explained by fixtures or seed builders, except: `fsm.NewFSM` and
`context.GetSelf` (package initialization), and `SecHdrType.String`, which `fmt`
calls through an interface from `nas_security/security.go`. The last is a real
gap: calls from unanalyzed libraries back into analyzed code are invisible, as
are reflective calls. This check covers only executed functions, not edges, and
SMF was not executed. NGAP/SCTP, PFCP, and SMF-to-AMF callbacks are not
modeled.

### Methods taken from the literature

| Source | Idea | Decision |
| --- | --- | --- |
| Borglund 2026, centrality on a CVE-CWE-CPE graph | Compare degree, PageRank, betweenness separately | Adopted |
| | Test sensitivity to removed edges and to graph design | Adopted (VTA against CHA) |
| | Sampled betweenness | Changed: exact, the graph is small |
| | Validate against EPSS and KEV | Rejected: they do not label functions |
| | Centrality as vulnerability priority | Rejected: the thesis finds it too weak |
| Mir 2025, ML-assisted software analysis | Check static call graphs against executions | Adopted |
| | ML pruning of call edges | Rejected: no Go training data, and missed edges matter more |

## Target scheduling

This is the earlier fixed-allocation scheduler over the four campaign targets.
[EXPERIMENT.md](EXPERIMENT.md) describes the windowed experiment, which has its
own targets and replaces these centrality features with per-message slices of
the GMM state machine (`graphmap.py`).

```bash
python3 schedule.py plan --budget 120      # features and allocations only
python3 schedule.py compare --budget 120 --repeats 2 --measure betweenness
```

`schedule.py` divides a budget of fuzz seconds among the four AMF targets. It is
an outer scheduler: inside each run Go's mutation and coverage feedback are
unchanged, and the allocation is fixed before the runs.

- **Features.** Three targets share the `HandleNAS` entry, so static
  reachability cannot separate them. Each target instead gets the functions its
  seeds execute plus their direct AMF callees in the VTA graph.
- **Score.** The sum of those functions' centrality, each divided by the number
  of targets that have it.
- **Allocation.** Every target is guaranteed 25% of the uniform share
  (`--floor`); the rest follows the score. `uniform` and an optional seeded
  `random` policy are the baselines.
- **Outcome.** Functions executed by the union of the four saved corpora, over
  the same packages for every policy. Schedules with a failed slot are reported
  and not pooled. Policy order alternates between repeats.

`plan.json` records the features, scores, top contributing functions, reasons,
allocations for all three measures, and the feature overhead. Degree is the
default measure because it was the most stable in the graph test.

## Existing test baseline

Run on the pinned checkout and toolchain; all passed:

| Where | Command | Scope |
| --- | --- | --- |
| `NFs/amf` | `go test -p 1 -vet=off -count=1 -timeout 15m ./...` | 13 packages with tests, including AMF fuzz seeds without mutation |
| Copy of `free5gc/nas v1.3.0` | `go test -p 1 -vet=off -count=1 ./...` | 6 packages, unpatched and with `patches/` |

Other NFs' tests were not run.

## Next steps

1. Run the [scheduling experiment](EXPERIMENT.md) with repeats on an idle host.
2. Verify actual registration and PDU-session routes in this pinned free5GC
   revision before attempting local deployment replay.
3. Implement an explicit replay harness and evidence capture for process,
   timeout, and NF-to-NF outcomes; do not infer downstream impact from AMF
   handler behavior against a stub.
4. Add root-cause review and per-axis triage fields before reporting unique
   defects, security impact, or CWE.
