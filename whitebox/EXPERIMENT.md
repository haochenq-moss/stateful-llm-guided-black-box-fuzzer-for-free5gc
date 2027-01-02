# Campaign scheduling experiment

**Lifecycle-aware, call-graph-informed campaign scheduling for stateful NAS
fuzzing of the free5GC AMF, with validated LLM seeds.**

```
outer scheduler -> one target (seed family) -> Go native fuzzing for one window
       ^                                                   |
       +------ transitions, lifecycle, coverage <----------+
```

`experiment.py` only chooses which target runs next. Go's `testing.F` does all
mutation and corpus selection inside a window.

## Targets

One target per GMM state a UE can be left in. The harness sends the fixed prefix
as real NAS messages, then the fuzzed trace in the same UE context, then removes
the UE.

| Target (`amf/trace_test.go`) | Fixed prefix | State when fuzzing starts |
| --- | --- | --- |
| `FuzzTraceRegistration` | none | Deregistered |
| `FuzzTraceAuthentication` | registration request | Authentication |
| `FuzzTraceSecurityMode` | + authentication response | SecurityMode |
| `FuzzTraceContextSetup` | + security mode complete | ContextSetup |
| `FuzzTraceSession` | + registration complete | Registered |

A trace is at most 8 messages, each prefixed by a 2-byte big-endian length.

## Arms

Defined in `scheduler.json`.

| Arm | Fuzzed messages per input | Scheduler | LLM |
| --- | --- | --- | --- |
| `B0` single-message | 1 | round-robin | no |
| `B1` stateful traces | up to 8 | round-robin | no |
| `B2` + lifecycle tracking | up to 8 | novelty, lifecycle, exploration | no |
| `B3` + call graph | up to 8 | B2 factors x graph weight | no |
| `B4` + LLM seeds | up to 8 | as B3 | one generation round before fuzzing |
| `Full` | up to 8 | B2 factors + coverage + productivity, x graph weight | B4's round, and a refinement halfway |
| `random` (not in `all`) | up to 8 | random | no |

All arms use the same targets, prefixes, stubs and verified seeds. `B0` differs
from `B1` only in that the harness executes one fuzzed message
(`WHITEBOX_MAX_STEPS=1`) and gets no multi-message flows as seeds.

## Scheduler

Every arm first gives each target one window, in an order fixed by
`--order-seed` and the repetition, so no target is pruned. A `score` arm then
picks the largest

    (sum of weight_f * factor_f) * (5 * graph_share) ^ graph_exponent

| Factor | Meaning (last `recent_windows` windows of the target) |
| --- | --- |
| `novelty` | new 5GMM, PDU-session and lifecycle observations, / largest window |
| `lifecycle` | share of the stages its start state can complete that it has not observed |
| `coverage` | newly hit statement blocks, / largest window |
| `productivity` | Go "new interesting" inputs, / largest window |
| `exploration` | sqrt(ln windows / windows of this target): equal windows, so time already spent |

Weights are in `scheduler.json` and were not tuned on results. The graph weight
is applied only by `B3`, `B4` and `Full`. Each decision, with its factor values,
is a line of `decisions.jsonl`.

## Call graph

### Why the earlier shares were flat (0.31, 0.32, 0.38)

1. `util/fsm` dispatches every event through `SendEvent`. VTA resolves that call
   to all six state callbacks, and each callback calls `SendEvent` again, so
   every handler statically reaches every other one.
2. Features came from functions the seeds executed, including each target's
   unfuzzed prefix, about 600 functions of which 3 to 62 were specific.
3. Shared functions were split equally between targets, which pulls every share
   towards one third.

### What replaces it

`callgraph/` (`go/packages`, SSA, VTA refined from CHA) additionally emits, from
the pinned source: the FSM transition table, the calls and events of every
(state, event, message type) case, every constant `SendEvent`, and dynamic call
sites with no resolved callee.

`graphmap.py` removes `SendEvent` from the graph. A **unit** is one
(state, message type) case. Its functions are found from the case and the
message's decoder; an event is followed through the transition table, and each
function gets the number of state transitions needed before it runs. For a
target:

    score = sum over functions f of
            decay^(messages to get there + transitions) * ln(units / units containing f)

with fractional unit counts discounted the same way, and functions that run for
any message (decoding, NAS security, dispatch) weighted zero. `graph_decay` is
0.5. The score is a scheduling heuristic, **not** a vulnerability score.

Each experiment writes `mapping.md` (evidence per target: case site, handler
calls, events, next states, stubbed SMF/NF operations), `graph-features.json`,
`families.json` and `runtime-report.json` (static against executed functions).

### Limitations

- `Registration` has no first-handler function of its own: the `Registered`
  state also handles registration requests. The targets share most of the AMF.
- All branches of a case are followed. Conditions such as "the security context
  is already valid" are ignored, so static reachability over-approximates.
- One event send is not constant (`HandleSecurityModeComplete`) and is not
  followed. Unresolved dynamic call sites add no edge.
- The message carried into a state's entry action is not tracked; all its
  message branches are included.
- SMF code is in `rank.py`'s service graph but cannot run in this harness.
- `rank.py`'s centrality ranking and `schedule.py` are unchanged and are not
  used by this experiment.

## LLM seeds

`llm.py` is an OpenAI-compatible chat-completions client. Settings come from the
environment or `../.env`:

| Variable | Meaning |
| --- | --- |
| `LLM_PROVIDER` | `deepseek`, `openai`, `openai-compatible` or `offline` (cache only, labelled) |
| `LLM_API_KEY` | required; `DEEPSEEK_API_KEY` also works for `deepseek` |
| `LLM_BASE_URL`, `LLM_MODEL` | provider defaults; DeepSeek uses `deepseek-flash` |
| `LLM_TIMEOUT`, `LLM_MAX_RETRIES` | 180 s, 3; a truncated reply is not retried |
| `LLM_MAX_TOKENS` | 8000 |
| `LLM_THINKING` | DeepSeek only, `disabled` by default: reasoning counts against the token limit and left replies empty |
| `LLM_PRICE_INPUT`, `LLM_PRICE_OUTPUT` | per million tokens; without them cost is `null` |

A missing key is an error. If no request of the first round succeeds, the run
pauses instead of continuing as a non-LLM arm.

`llm_seeds.py` sends, per target: the state, prefix, handled message types,
their IE structs and handler source from the pinned modules, existing seeds and,
in the refinement, rejected proposals and handler functions not yet run. Each
proposal must pass, in order:

1. JSON schema (`target`, `message_type`, `session_family`, `seed_hex`,
   `reasoning_summary`, `expected_context`, `generation_id`)
2. hexadecimal, 3 to 4096 bytes per message, 1 to 8 messages
3. the pinned NAS decoder, plain 5GMM header
4. declared message type equals the decoded one
5. trace format
6. first message handled in the target's start state
7. not already a seed
8. one execution in the real harness. A panic or hang there is kept as a
   candidate failure, not thrown away.

Rejections are recorded with stage and reason. The cache key holds model, prompt
version, prompt hash, temperature, experiment, repetition, round and target, so
a resume pays nothing again and `B4` and `Full` of a repetition share round one.

**Budget.** Request latency plus validation time is taken out of the arm's
budget before windows are run. A cached answer is charged its original latency.

## Running

From `whitebox/`, with Go 1.26.2 and Python 3.8 or newer:

```bash
../scripts/make_snapshot.sh ~/free5gc ../.work/free5gc   # pinned sources, once
python3 rank.py --free5gc-root ../.work/free5gc --output-dir results/graph-v2
python3 campaign.py test-amf --free5gc-root ../.work/free5gc
python3 experiment.py run --arm all --repetitions 3 --budget 900 --window 30 \
    --free5gc-root ../.work/free5gc
python3 experiment.py status  results/experiment/<id>
python3 experiment.py resume  results/experiment/<id>
python3 experiment.py analyze results/experiment/<id> [more matched runs]
python3 experiment.py replay  <target> <input file>      # exit 1 if it fails
```

`--budget` and `--window` are seconds per arm and per decision. Arms run one
after another. Wall time is well above the budget: coverage snapshots and
builds are not part of it.

Go replays the whole saved corpus at the start of every window, and
`-fuzztime` includes that. The replay time of a target's previous window is
added to its next one and charged to the budget (`corpus_replay_seconds`), so
`--window` is the time meant for new inputs. Check
`windows_without_progress` before trusting a comparison.

### Checkpoints

| File in `results/experiment/<id>/` | Written |
| --- | --- |
| `experiment.json` | once: commits, versions, host, configuration, hashes, LLM provider and model |
| `state.json`, `sessions.jsonl` | every step, atomically |
| `rep<N>/<arm>/decisions.jsonl` | after each window, atomically |
| `rep<N>/<arm>/corpus/` | by Go as it fuzzes |
| `rep<N>/<arm>/arm.json` | when the arm is complete; it is never rerun |
| `llm-cache/`, `rep<N>/<arm>/llm/` | each generation and its validation records |
| `report.json`, `runtime-report.json` | after each arm |

`SIGTERM`, a `STOP` file, `--max-hours` and `--min-free-disk-mb` stop the run
with exit status 75. `resume` redoes only the interrupted window (set aside as
`*.interrupted-*`), and refuses if the harness, runner or checkout changed.

### Remote execution

```bash
cp scripts/remote.env.example scripts/remote.env   # edit host and limits
ssh-copy-id -i ~/.ssh/id_ed25519.pub USER@HOST     # once, interactive
./scripts/remote_start.sh      # check, deploy, verify, smoke test, start
./scripts/remote_status.sh
./scripts/remote_logs.sh       # Ctrl-C stops following only
./scripts/remote_stop.sh       # after the current window; --now at once
./scripts/remote_resume.sh
./scripts/remote_fetch.sh      # copy results back
```

The job runs under Slurm (resubmitting itself at the time limit), a lingering
`systemd --user` service, or `tmux`. With `COPY_ENV=1` the API key is copied to
the remote `repo/.env` with mode 600; on a shared cluster its administrators can
read it.

## What is measured

Per arm and repetition (`arm.json`), with medians in `report.json`:

- **Protocol:** unique 5GMM transitions (state, message, state, security
  change), PDU-session transitions (the AMF's `SmContext` only), lifecycle
  stages, and distinct effective transition sequences within one UE
  (`trace_paths`). `transition_context` records the messages that first reached
  each.
- **Coverage:** corpus-replay statement blocks and functions after each window,
  per target and union, blocks only one target hits, and coverage over fuzz
  time. It includes the prefix. Go has no branch coverage.
- **Productivity:** executions per second, Go "new interesting" inputs, time to
  first new transition, and time to first new coverage (window granularity).
- **LLM:** proposals, schema-valid, decoder-valid, accepted, seeds whose own
  replay hits a block the verified seeds do not, tokens, latency, cost.
- **Failures:** reproducible, deduplicated by panic line, time to first.

`report.json` gives both views: `end_to_end` (equal total budget, LLM time
included) and `fuzzing_only` (coverage at the smallest common fuzz time).

### Oracle and defects

The oracle is a Go panic, fatal error, harness failure or a `HandleNAS` call
that does not return in 10 s. Log errors, rejects and odd responses are not
failures. A failing input is replayed twice; if it fails the same way it is a
**candidate**, minimized by deleting steps and bytes. It is a confirmed defect
only after someone reproduces it independently and traces it to the AMF rather
than the harness or a stub. Security impact stays unknown until then.

## Harness boundaries

**Real free5GC code:** `nas.HandleNAS`, the NAS decoder, NAS security and MAC
check, the GMM state machine and handlers, and the AMF's consumer clients.

**Fixtures:**

- NRF, AUSF, UDM, PCF, NSSF and SMF are one loopback stub with canned replies.
  Authentication uses fixed values, the SUPI is fixed and no 5G-AKA is computed.
- The gNB is fake: one TA and slice, all downlink discarded, no context release
  answer.
- The UE side copies the keys the AMF derived and protects each message itself.
  Security headers, MAC and NAS COUNT are not fuzzed once security is on; the
  configuration selects NEA0.
- Timers are stopped at cleanup. No NGAP transport, concurrent UEs, non-3GPP
  access or EAP-AKA'.

This is in-process AMF testing. It does not test a 5GC lifecycle end to end.

`harness_test.go` still holds the earlier `FuzzIso*` targets for `campaign.py`;
`FuzzIsoSession` sets UE state directly and is not used here.

## Related work not measured

CoreCrisis drives a deployed core over the air interface through a modified
UERANSIM. Its budget, target and observations cannot be matched by this
in-process harness, so it is not a measured baseline.
