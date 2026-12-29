# Go NAS decoder fuzzing vertical slice

## Audited pin and exact boundary

The local free5GC checkout at core commit
`48a831b55260a2f7e61d3dc486f8479360abfa70` has an AMF submodule at
`9ba8d971463e7161307cde990f5430b745b7b337`. Its `NFs/amf/go.mod` requires
`github.com/free5gc/nas v1.3.0`; this harness pins that module version.

The fuzz target calls `github.com/free5gc/nas/message.Parse(data, nil)`. This is
the NAS message decoder with a nil security context. It does not run
`nas_security.Decode`, the AMF `HandleNAS` procedure, NGAP decoding, N2 transport,
or any NF-to-NF operation. For protected messages it therefore does not model
normal integrity/ciphering validation.

The upstream decoder recovers some internal panics and returns an error
containing the stack trace. The harness turns that specific error into a
failing fuzz case so Go can save and minimize it. A recovered parser panic is
not the same as process termination and is not, on its own, a vulnerability.

The runner uses Go 1.26.2 and Python 3's standard library. Installing the
Python package requires Python 3.12 or newer as declared in `pyproject.toml`.
The runner disables Go module downloads; dependencies must already be present
in the local Go module cache. `campaign.py` only targets the local parser and
never opens network sockets. `seeds.py` is the one component that does: it
calls the selected LLM API.

The pinned AMF source already contains `FuzzHandleNAS` and `FuzzHandleNAS2` in
`NFs/amf/internal/nas/fuzz_test.go`. They are not wired into this campaign yet:
the second target mutates the package-global `service.AMF` and uses a mocked
AMF application consumer. Their reset/isolation guarantees and real downstream
NF behavior need separate verification before treating them as stable
procedure or cross-NF experiments.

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
statement coverage of the `nas/message` and `nas/ie` packages. That is
corpus-replay coverage, not coverage over time, and no whole-service or
downstream-NF coverage is collected. The Go fuzz-time budget starts after
compilation; wall time including compilation is separately recorded.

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
| With and without specification notes | Supported (`--no-rag`) |
| With and without coverage feedback | Supported (`--coverage-summary`) |
| DeepSeek versus Qwen 3 | Not run; needs an Ollama host |
| Refine, field-aware, minimization ablations | Partly supported; not run |
| Seed acceptance and LLM latency | Recorded per generation; not aggregated by `analyze` |
| Time to first fault, root-cause deduplication | Manual |
| Downstream NF replay | Not implemented |

A meaningful comparison needs repeated, longer runs on an otherwise idle
machine. On the shared one-CPU host used here, the load average exceeded 8 and
throughput varied several-fold between identical runs.

## Next steps

1. Build and check the existing AMF fuzz tests (they need
   `github.com/stretchr/testify`, which is not in the local module cache);
   establish a state-isolated, deterministic handler seam and identify service
   globals and external consumers before adding an AMF target.
2. Verify actual registration and PDU-session routes in this pinned free5GC
   revision before attempting local deployment replay.
3. Implement an explicit replay harness and evidence capture for process,
   timeout, and NF-to-NF outcomes; do not infer downstream impact from AMF
   decoder behavior.
4. Add root-cause review and per-axis triage fields before reporting unique
   defects, security impact, or CWE.
