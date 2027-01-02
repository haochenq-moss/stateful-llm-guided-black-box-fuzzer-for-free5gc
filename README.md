# free5GC NAS fuzzing research prototype

The active research direction is **LLM-Seeded White-Box Fuzzing and Cross-NF
Fault Attribution for NAS Processing in free5GC**. Implemented so far: LLM seed
generation for the `github.com/free5gc/nas` parser, Go coverage-guided fuzz
targets for that parser and for AMF NAS handling, and an AMF/SMF call graph.
Cross-NF replay is not implemented.

## What is implemented

- `whitebox/decoder_test.go` calls `github.com/free5gc/nas/message.Parse(data, nil)`
  from the pinned `v1.3.0` module.
- `FuzzNASRaw` and `FuzzNASSeeded` use Go's native `testing.F` fuzz API and the
  same parser entry point.
- `whitebox/campaign.py` runs one arm with a bounded time/worker budget, records
  actual Go output and repository/toolchain metadata, saves Go's interesting
  corpus, replays that corpus as ordinary tests, and summarizes real manifests.
- Seed examples are taken from the pinned NAS module's parser tests. The test
  checks that the valid examples parse before including them in the seeded arm.
- `whitebox/amf/harness_test.go` fuzzes the pinned AMF's `nas.HandleNAS` for
  initial registration, authentication, and a registered UE's session messages,
  removing UE state after each input. NRF, NSSF and SMF are a loopback stub.
- `whitebox/rank.py` builds an AMF/SMF call and service graph and ranks its
  functions by centrality, as a heuristic for choosing targets.
- `whitebox/experiment.py` compares outer schedulers over stateful AMF trace
  targets, using lifecycle and coverage feedback, call-graph slices per GMM
  state and message (`graphmap.py`) and validated live LLM seeds (`llm.py`,
  `llm_seeds.py`). It checkpoints every window, and `scripts/remote_*.sh` run it
  on another host. See [whitebox/EXPERIMENT.md](whitebox/EXPERIMENT.md) and the
  results in [reports/](reports/).
- `whitebox/seeds.py` turns LLM proposals (DeepSeek API or Ollama) into a
  provenance-tracked corpus, using `llm_client.py` and `spec_rag.py`. Messages
  are encoded by the pinned NAS library (`whitebox/nastool/`); malformed byte
  edits are a separate, labelled mode. See [whitebox/README.md](whitebox/README.md).

This is **in-process fuzzing**, not end-to-end NAS testing. No target uses NGAP
transport, an actual UE, or a real downstream network function. It does not
claim that parser errors or recovered panics are security vulnerabilities.

## Run

The standalone runner uses Go 1.26.2 (matching the checked-out free5GC AMF
module) and Python 3's standard library. Installing the Python package requires
Python 3.12 or newer as declared in `pyproject.toml`. The runner disables Go
module downloads; dependencies must already be present in the local Go module
cache. Fuzzing uses no network beyond loopback; only seed generation calls an
LLM API.

From this directory:

```bash
cd whitebox
GOPROXY=off GOSUMDB=off go test -count=1 ./...
python3 campaign.py run --arm raw --seconds 60 --parallel 1
python3 campaign.py run --arm valid-seeded --seconds 60 --parallel 1
python3 campaign.py replay results/go-fuzz/<run-directory>
python3 campaign.py analyze results/go-fuzz/<raw-run> results/go-fuzz/<seeded-run> \
  --output results/go-fuzz/summary.json
```

The installed Python package's old simulated LLM runner and CSV analyzer are
retained under explicitly named `*-legacy` commands. The white-box CLI is the
standalone `whitebox/campaign.py` script above.

Go's `new interesting` and corpus totals are recorded as Go fuzz-engine
feedback; they are not reported as branch counts. `campaign.py coverage`
reports corpus-replay statement coverage of the NAS library; coverage over time
is not collected. Campaign summaries do not infer uncollected faults,
downstream-NF reachability, or vulnerability impact.

## Legacy prototype

The original sequence-synthesis client code, mock encoder, simulated UE proxy,
controllers, and black-box-style mock runner remain in the package for
historical experiments. They are not part of this white-box pipeline and must
not be used as evidence about real NAS encoding or free5GC behavior. The
white-box pipeline reuses only the seed functions in `llm_client.py` and the
specification notes in `spec_rag.py`. The two Word proposals under
`doc/` describe the current white-box and cross-NF study design, despite their
older “Black-Box” filenames. They are a plan, not evidence that the proposed
AMF, integration-replay, or evaluation features are implemented.
`doc/nas_schema_and_controller.py` is part of the legacy black-box prototype.

## Not implemented yet

- Field-aware mutation inside Go's fuzz loop.
- AMF fuzzing of varied AUSF/UDM/PCF responses (the trace targets use fixed
  successful replies), fuzzed security headers or NAS COUNT.
- Deployment replay, process recovery, AMF-to-NF route evidence, and downstream
  NF fault attribution.
- Root-cause deduplication, security-impact assessment, CWE assignment, and
  whole-service/per-NF coverage.

Only fuzz a researcher-controlled local checkout. Do not direct this harness or
future replay tooling at public or production networks.
