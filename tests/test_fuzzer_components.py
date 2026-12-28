"""Unit tests for LLM client, TS 24.501 SpecRAG, ablation controllers, and MockUEProxy."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

import pytest

from stateful_llm_guided_black_box_fuzzer_for_free5gc import (
    ACTION_COST,
    ACTIONS,
    ContextualBanditController,
    ControllerProtocol,
    EXPLORE_TEMPERATURE,
    ExecutionFeedback,
    FixedScheduleController,
    MockUEProxy,
    NAS_SEQUENCE_JSON_SCHEMA,
    ObservableState,
    OllamaClient,
    OllamaClientError,
    QLearningController,
    REFINE_TEMPERATURE,
    RandomController,
    SemanticStateTracker,
    SpecRAG,
    TraceRecord,
    build_explore_prompt,
    build_refine_prompt,
    mutate_grammar_and_sec_header,
    reorder_or_replay,
)


def _sample_nas_sequence(msg_type: str = "RegistrationRequest", protocol: str = "5GMM") -> Dict[str, Any]:
    return {
        "goal": f"Probe {msg_type}",
        "target_state": "AUTH_PENDING",
        "messages": [
            {
                "protocol": protocol,
                "msg_type": msg_type,
                "security_header": "plain",
                "ies": {"registration_type": 1, "ngksi": 0},
            }
        ],
    }


def _mock_encode(seq_json: Dict[str, Any]) -> List[bytes]:
    """Lightweight deterministic mock encoder for unit testing without nas_encoder.py."""
    frames: List[bytes] = []
    for msg in seq_json["messages"]:
        payload = f"{msg['protocol']}:{msg['msg_type']}:{msg['security_header']}".encode("utf-8")
        if "CRASH" in msg.get("ies", {}):
            payload += b":CRASH"
        frames.append(payload)
    return frames


# ---------------------------------------------------------------------------
# 1. Ollama Client & Prompt Template Tests
# ---------------------------------------------------------------------------


def test_ollama_client_structured_json_and_seed() -> None:
    captured: Dict[str, Any] = {}
    seq = _sample_nas_sequence()

    def fake_transport(url: str, body: bytes, timeout: float) -> bytes:
        captured["url"] = url
        captured["body"] = json.loads(body.decode("utf-8"))
        captured["timeout"] = timeout
        return json.dumps(
            {
                "model": "qwen3:14b",
                "response": json.dumps(seq),
                "prompt_eval_count": 120,
                "eval_count": 48,
            }
        ).encode("utf-8")

    client = OllamaClient(seed=42, transport=fake_transport)
    payload, stats = client.generate_json(
        model="qwen3:14b",
        prompt="test prompt",
        temperature=EXPLORE_TEMPERATURE,
    )

    assert captured["url"] == "http://localhost:11434/api/generate"
    assert captured["body"]["format"] == NAS_SEQUENCE_JSON_SCHEMA
    assert captured["body"]["stream"] is False
    assert captured["body"]["options"] == {"temperature": 0.7, "seed": 42}
    assert payload == seq
    assert stats.prompt_eval_count == 120
    assert stats.eval_count == 48
    assert stats.attempts == 1
    assert stats.latency_sec >= 0.0


def test_ollama_client_strips_think_tags_and_retries() -> None:
    seq = _sample_nas_sequence("SecurityModeComplete")
    attempts = {"count": 0}

    def flaky_transport(url: str, body: bytes, timeout: float) -> bytes:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise TimeoutError("transient timeout")
        wrapped = f"<think>reasoning about TS 24.501</think>\n{json.dumps(seq)}"
        return json.dumps({"response": wrapped, "prompt_eval_count": 50, "eval_count": 30}).encode("utf-8")

    client = OllamaClient(max_retries=3, retry_backoff_sec=0.0, transport=flaky_transport)
    payload, stats = client.generate_json(
        model="deepseek-r1:14b",
        prompt="refine prompt",
        temperature=REFINE_TEMPERATURE,
        seed=7,
    )

    assert payload["messages"][0]["msg_type"] == "SecurityModeComplete"
    assert stats.attempts == 2
    assert stats.seed == 7


def test_ollama_client_raises_after_max_retries() -> None:
    def failing_transport(url: str, body: bytes, timeout: float) -> bytes:
        return json.dumps({"response": "not-valid-json"}).encode("utf-8")

    client = OllamaClient(max_retries=2, retry_backoff_sec=0.0, transport=failing_transport)
    with pytest.raises(OllamaClientError):
        client.generate_json("qwen3:14b", "prompt", 0.7)


def test_prompt_templates_include_state_cause_and_spec() -> None:
    state = ObservableState("SMC_PENDING", "SEC_INIT", False)
    rag = SpecRAG(use_rag=True)
    spec = rag.lookup(state.mm_stage, cause_code=24, msg_type="SecurityModeComplete")

    explore_p = build_explore_prompt(state, spec, recent_responses=["AuthenticationRequest"])
    assert "SMC_PENDING:SEC_INIT:0" in explore_p
    assert "TS 24.501" in explore_p
    assert "AuthenticationRequest" in explore_p

    refine_p = build_refine_prompt(
        state=state,
        rejected_sequence=_sample_nas_sequence("SecurityModeComplete"),
        cause_code=24,
        response_type="SecurityModeReject",
        spec_snippet=spec,
    )
    assert "#24" in refine_p
    assert "SecurityModeReject" in refine_p
    assert "minimal repair" in refine_p.lower()


# ---------------------------------------------------------------------------
# 2. 3GPP TS 24.501 SpecRAG Tests
# ---------------------------------------------------------------------------


def test_spec_rag_lookup_and_ablation(tmp_path: Path) -> None:
    rag_on = SpecRAG(use_rag=True)
    text = rag_on.lookup("REGISTERED", cause_code=27, msg_type="ULNASTransport", protocol="5GSM")
    assert "5GMM-REGISTERED" in text
    assert "ULNASTransport" in text
    assert "5GSM #27" in text

    rag_off = SpecRAG(use_rag=False)
    assert rag_off.lookup("REGISTERED", cause_code=27, msg_type="ULNASTransport") == ""

    custom_kb = tmp_path / "custom_kb.json"
    custom_kb.write_text(
        json.dumps({"causes_5gmm": {"98": "Custom 5GMM #98 rule"}}),
        encoding="utf-8",
    )
    rag_custom = SpecRAG(use_rag=True, kb_path=custom_kb)
    assert "Custom 5GMM #98 rule" in rag_custom.lookup("DEREGISTERED", cause_code=98, protocol="5GMM")


# ---------------------------------------------------------------------------
# 3. Controllers & Ablation Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "controller",
    [
        ContextualBanditController(),
        QLearningController(seed=123),
        FixedScheduleController(),
        RandomController(seed=123),
    ],
)
def test_all_controllers_implement_protocol_and_consistent_rewards(
    controller: ControllerProtocol,
) -> None:
    assert isinstance(controller, ControllerProtocol)
    state = ObservableState("DEREGISTERED", "NO_SEC", False)
    fb = ExecutionFeedback(
        next_state=ObservableState("AUTH_PENDING", "NO_SEC", False),
        response_type="AuthenticationRequest",
        crashed_or_hung=False,
        spec_deviation=False,
    )

    act = controller.select_action(state, None, stagnation=0)
    assert act in ACTIONS
    reward = controller.compute_reward(act, is_new_state_or_cause=True, progressed_deeper=True, fb=fb)
    expected = 2.0 + 1.5 - 0.8 * ACTION_COST[act]
    assert reward == pytest.approx(expected)
    controller.update(state, None, 0, act, reward)


def test_controller_ablations_and_determinism() -> None:
    state = ObservableState("AUTH_PENDING", "NO_SEC", False)

    # w/o State Tracker & w/o Cost Penalty & w/o Explore
    ucb_ablation = ContextualBanditController(
        actions=("refine", "mutate", "reorder"),
        delta_cost=0.0,
        use_state_context=False,
    )
    assert ucb_ablation._context_key(state, None, 5) == "GLOBAL"
    act = ucb_ablation.select_action(state, None, 5)
    assert act in ("refine", "mutate", "reorder")
    fb = ExecutionFeedback(next_state=state, response_type="Status5GMM", cause_code=98)
    assert ucb_ablation.compute_reward("refine", False, False, fb) == pytest.approx(0.0)

    # Q-Learning updates Q-table and decays epsilon
    ql = QLearningController(epsilon=0.5, epsilon_decay=0.5, min_epsilon=0.1, seed=1)
    ql.update(state, None, 0, "mutate", 3.5, next_state=ObservableState("SMC_PENDING", "SEC_INIT", False))
    assert ql.q_table[("AUTH_PENDING:cause=0:stag=0", "mutate")] == pytest.approx(0.7)
    assert ql.epsilon == pytest.approx(0.25)

    # FixedScheduleController cycles deterministically with disabled action filtered out
    sched = FixedScheduleController(actions=("explore", "mutate", "reorder"))
    seq = [sched.select_action(state, None, 0) for _ in range(5)]
    assert seq == ["explore", "mutate", "mutate", "reorder", "explore"]

    # RandomController reproducibility
    r1 = RandomController(seed=99)
    r2 = RandomController(seed=99)
    assert [r1.select_action(state, None, 0) for _ in range(10)] == [
        r2.select_action(state, None, 0) for _ in range(10)
    ]


# ---------------------------------------------------------------------------
# 4. End-to-End Mock UE Proxy Fuzz Loop Test
# ---------------------------------------------------------------------------


def test_end_to_end_mock_ue_proxy_fuzz_loop() -> None:
    proxy = MockUEProxy(use_live_context=True)
    tracker = SemanticStateTracker()
    rag = SpecRAG(use_rag=True)
    controller = ContextualBanditController()

    # Bootstrap with one benign Deregistered seed
    seed_seq = _sample_nas_sequence("RegistrationRequest")
    tracker.bootstrap([TraceRecord(sequence=seed_seq, state=proxy.state)])

    progression = [
        "RegistrationRequest",
        "AuthenticationResponse",
        "SecurityModeComplete",
        "PDUSessionEstablishmentRequest",
    ]
    step_idx = {"i": 0}

    def scripted_transport(url: str, body: bytes, timeout: float) -> bytes:
        msg_name = progression[min(step_idx["i"], len(progression) - 1)]
        step_idx["i"] += 1
        return json.dumps({"response": json.dumps(_sample_nas_sequence(msg_name))}).encode("utf-8")

    client = OllamaClient(seed=42, transport=scripted_transport)

    state = proxy.state
    last_fb = None
    for _ in range(8):
        action = controller.select_action(state, last_fb, tracker.stagnation_steps)
        seed = tracker.pick_seed(state.key())
        assert seed is not None

        if action == "explore":
            prompt = build_explore_prompt(state, rag.lookup(state.mm_stage))
            seq_json, _ = client.generate_json("qwen3:14b", prompt, EXPLORE_TEMPERATURE)
        elif action == "refine":
            cause = last_fb.cause_code if last_fb else None
            prompt = build_refine_prompt(
                state,
                seed.sequence,
                cause,
                last_fb.response_type if last_fb else "None",
                rag.lookup(state.mm_stage, cause),
            )
            seq_json, _ = client.generate_json("deepseek-r1:14b", prompt, REFINE_TEMPERATURE)
        elif action == "mutate":
            seq_json = mutate_grammar_and_sec_header(seed.sequence)
        else:
            seq_json = reorder_or_replay(seed.sequence)

        frames = _mock_encode(seq_json)
        fb = proxy.send_in_live_context(frames)
        trace = TraceRecord(sequence=seq_json, state=state, feedback=fb)
        is_new, deeper = tracker.record(state, action, trace)
        reward = controller.compute_reward(action, is_new, deeper, fb)
        controller.update(state, last_fb, tracker.stagnation_steps, action, reward)

        if fb.crashed_or_hung or fb.spec_deviation:
            proxy.log_and_minimize(trace)
            proxy.reset_target_if_unhealthy()

        state = fb.next_state
        last_fb = fb

    assert len(proxy.sent_batches) == 8
    assert len(tracker.visited_states) >= 1


def test_mock_ue_proxy_live_context_ablation_and_bug_reset() -> None:
    # w/o Live-Context ablation: SMC fails with cause #24
    proxy_no_ctx = MockUEProxy(use_live_context=False)
    proxy_no_ctx.send_in_live_context(_mock_encode(_sample_nas_sequence("RegistrationRequest")))
    proxy_no_ctx.send_in_live_context(_mock_encode(_sample_nas_sequence("AuthenticationResponse")))
    fb_smc = proxy_no_ctx.send_in_live_context(_mock_encode(_sample_nas_sequence("SecurityModeComplete")))
    assert fb_smc.response_type == "SecurityModeReject"
    assert fb_smc.cause_code == 24

    # Crash triggers Availability Oracle and reset
    crash_seq = _sample_nas_sequence("RegistrationRequest")
    crash_seq["messages"][0]["ies"]["CRASH"] = True
    fb_crash = proxy_no_ctx.send_in_live_context(_mock_encode(crash_seq))
    assert fb_crash.crashed_or_hung is True
    proxy_no_ctx.log_and_minimize(TraceRecord(sequence=crash_seq, state=proxy_no_ctx.state, feedback=fb_crash))
    proxy_no_ctx.reset_target_if_unhealthy()
    assert len(proxy_no_ctx.logged_bugs) == 1
    assert proxy_no_ctx.reset_count == 1
    assert proxy_no_ctx.state.key() == "DEREGISTERED:NO_SEC:0"


# ---------------------------------------------------------------------------
# 5. Deterministic JSON-to-NAS Encoder Tests
# ---------------------------------------------------------------------------


def test_nas_encoder_security_headers_and_5gsm_and_mutate_hints() -> None:
    from stateful_llm_guided_black_box_fuzzer_for_free5gc import (
        CSV_COLUMNS,
        EPD_5GMM,
        EPD_5GSM,
        SECURITY_HEADER_MAP,
        NASEncoder,
        encode_json_to_nas_frames,
    )

    assert len(CSV_COLUMNS) == 15
    encoder = NASEncoder(seed=42)

    # All security_header types for 5GMM
    for sec_name, sec_code in SECURITY_HEADER_MAP.items():
        seq = _sample_nas_sequence("RegistrationRequest", "5GMM")
        seq["messages"][0]["security_header"] = sec_name
        res = encoder.encode(seq)
        assert res.valid_encoded is True
        assert len(res.frames) == 1
        frame = res.frames[0]
        assert frame[0] == EPD_5GMM
        assert frame[1] == sec_code
        if sec_code == 0x00:
            assert frame[2] == 0x41  # RegistrationRequest
        else:
            assert frame[7] == EPD_5GMM
            assert frame[9] == 0x41

    # 5GSM plain encoding
    pdu_seq = _sample_nas_sequence("PDUSessionEstablishmentRequest", "5GSM")
    pdu_frames = encode_json_to_nas_frames(pdu_seq, seed=42)
    assert len(pdu_frames) == 1
    assert pdu_frames[0][0] == EPD_5GSM
    assert pdu_frames[0][3] == 0xC1

    # mutate_hints + explicit_omit
    mut_seq = _sample_nas_sequence("RegistrationRequest", "5GMM")
    mut_seq["messages"][0]["ies"]["ngksi"] = "explicit_omit"
    mut_seq["messages"][0]["mutate_hints"] = ["registration_type"]
    mut_res = encoder.encode(mut_seq)
    assert mut_res.valid_encoded is True

    # Unknown message type yields valid_encoded=False
    bad_seq = _sample_nas_sequence("NonExistentMsg", "5GMM")
    bad_res = encoder.encode(bad_seq)
    assert bad_res.valid_encoded is False
    assert bad_res.errors


# ---------------------------------------------------------------------------
# 6. Pluggable Dual Oracle Tests
# ---------------------------------------------------------------------------


def test_dual_oracle_availability_and_spec_deviation() -> None:
    from stateful_llm_guided_black_box_fuzzer_for_free5gc import (
        AvailabilityOracle,
        DualOracle,
        SpecDeviationOracle,
    )

    avail = AvailabilityOracle(consecutive_timeout_limit=2, health_probe=lambda: True)
    spec = SpecDeviationOracle()
    oracle = DualOracle(availability=avail, spec_deviation=spec)

    s_reg = ObservableState("REGISTERED", "SEC_ON", False)
    plain_seq = _sample_nas_sequence("ULNASTransport", "5GMM")
    plain_seq["messages"][0]["security_header"] = "plain"

    # Plain NAS accepted under SEC_ON -> SpecDeviationOracle flags it
    fb_plain_acc = ExecutionFeedback(next_state=s_reg, response_type="DLNASTransport")
    ev1 = oracle.evaluate(s_reg, plain_seq, fb_plain_acc)
    assert ev1.spec_deviation is True
    assert ev1.deviation_id == "PLAIN_NAS_ACCEPTED_UNDER_SEC_ON"

    # Stage skip (DEREGISTERED -> REGISTERED directly)
    s_dereg = ObservableState("DEREGISTERED", "NO_SEC", False)
    skip_seq = _sample_nas_sequence("CustomProbe", "5GMM")
    fb_skip = ExecutionFeedback(next_state=s_reg, response_type="RegistrationAccept")
    ev2 = oracle.evaluate(s_dereg, skip_seq, fb_skip)
    assert ev2.spec_deviation is True
    assert ev2.deviation_id is not None and ev2.deviation_id.startswith("STAGE_SKIP_TRANSITION")

    # Consecutive timeouts -> AvailabilityOracle flags hang
    fb_to = ExecutionFeedback(next_state=s_dereg, response_type="Timeout", timed_out=True)
    ev_to1 = oracle.evaluate(s_dereg, skip_seq, fb_to)
    assert ev_to1.crashed_or_hung is False
    ev_to2 = oracle.evaluate(s_dereg, skip_seq, fb_to)
    assert ev_to2.crashed_or_hung is True
    assert ev_to2.deviation_id == "CONSECUTIVE_TIMEOUT_HANG"


# ---------------------------------------------------------------------------
# 7. Experiment Runner & CSV Logger Tests
# ---------------------------------------------------------------------------


def test_runner_executes_offline_black_box_study_and_writes_csv(tmp_path: Path) -> None:
    import csv
    from stateful_llm_guided_black_box_fuzzer_for_free5gc import (
        CSV_COLUMNS,
        ExperimentConfig,
        run_experiment,
    )

    cfg = ExperimentConfig(
        controller="ucb",
        model="qwen3:14b",
        budget_steps=15,
        seed=42,
        use_rag=True,
        use_state_context=True,
        use_live_context=True,
        delta_cost=0.8,
        output_dir=tmp_path,
        mock_llm=True,
    )
    csv_path, summary = run_experiment(cfg)
    assert csv_path.exists()
    assert summary["steps"] == 15
    assert summary["unique_states"] >= 2

    with csv_path.open("r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        assert tuple(reader.fieldnames or ()) == CSV_COLUMNS
        rows = list(reader)
        assert len(rows) == 15
        assert all(row["valid_encoded"] == "1" for row in rows)


def test_offline_results_analysis_and_effect_size(tmp_path: Path) -> None:
    import csv
    from stateful_llm_guided_black_box_fuzzer_for_free5gc.analyze_results import (
        analyze_files,
        load_run_metrics,
        mann_whitney_u,
    )

    headers = [
        "step", "timestamp", "elapsed_sec", "arm", "trial", "model", "state",
        "action", "response_type", "cause_code", "valid_encoded", "llm_latency_sec",
        "crashed_or_hung", "spec_deviation", "reset_sec", "repair_passed", "ttfb_sec",
    ]
    paths = []
    cases = {
        "bandit_primary_llm": [
            ("DEREGISTERED:NO_SEC:0", "explore", "1", "0", "0"),
            ("AUTH_PENDING:NO_SEC:0", "mutate", "1", "1", "20"),
        ],
        "q_learning": [
            ("DEREGISTERED:NO_SEC:0", "random", "0", "0", "96"),
            ("DEREGISTERED:NO_SEC:0", "mutate", "1", "0", ""),
        ],
    }
    for arm, values in cases.items():
        path = tmp_path / f"{arm}_trial1.csv"
        paths.append(path)
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=headers)
            writer.writeheader()
            for index, (state, action, valid, crash, cause) in enumerate(values):
                writer.writerow({
                    "step": index,
                    "timestamp": f"2026-01-01T00:00:0{index}+00:00",
                    "elapsed_sec": index * 10,
                    "arm": arm,
                    "trial": "1",
                    "model": "fixture-model",
                    "state": state,
                    "action": action,
                    "response_type": "Status5GMM",
                    "cause_code": cause,
                    "valid_encoded": valid,
                    "llm_latency_sec": "2.5",
                    "crashed_or_hung": crash,
                    "spec_deviation": "0",
                    "reset_sec": "1" if crash == "1" else "",
                    "repair_passed": "1" if cause == "20" else "",
                    "ttfb_sec": "0.5",
                })

    metrics = load_run_metrics(paths)
    bandit = next(run for run in metrics if run.arm == "bandit_primary_llm")
    assert bandit.unique_observable_states == 2
    assert bandit.valid_nas_pct == pytest.approx(100.0)
    assert bandit.rejection_to_pass_pct == pytest.approx(100.0)
    assert bandit.ttfb_sec == pytest.approx(0.5)
    assert bandit.unique_crashes == 1

    stats = mann_whitney_u([6.0, 7.0, 8.0, 9.0, 10.0], [1.0, 2.0, 3.0, 4.0, 5.0])
    assert stats["a12"] == pytest.approx(1.0)
    assert stats["p_value"] is not None and stats["p_value"] < 0.05

    output_dir = tmp_path / "analysis"
    result = analyze_files(paths, output_dir, make_plots=False)
    assert result["analysis_scope"] == "post_hoc_only"
    assert (output_dir / "summary.json").exists()
    assert "unique_observable_states" in (output_dir / "summary.md").read_text(encoding="utf-8")
    assert (output_dir / "summary.tex").exists()
    assert result["summary"]["bandit_primary_llm"]["metrics"]["ttfb_sec"]["n"] == 1
