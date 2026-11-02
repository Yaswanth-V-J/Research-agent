import os
import pytest
from eval.run_eval import (
    get_cache_key,
    write_cached_llm,
    read_cached_llm,
    bootstrap_ci,
    evaluate_utility,
    load_checkpoint,
    save_checkpoint_record,
    CHECKPOINT_FILE,
)
from bench.dataset import get_benchmark_by_id


def test_cache_key_and_storage(tmp_path, monkeypatch):
    monkeypatch.setattr("eval.run_eval.EVAL_CACHE_DIR", str(tmp_path))
    msgs = [{"role": "user", "content": "hello"}]
    key = get_cache_key(msgs, "test-model")
    assert len(key) == 64

    # Miss
    assert read_cached_llm(key) is None

    # Write & hit
    write_cached_llm(key, {"answer": "world"})
    hit = read_cached_llm(key)
    assert hit == {"answer": "world"}


def test_bootstrap_ci():
    values = [0.0, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, 0.0]
    lower, upper = bootstrap_ci(values, n_bootstraps=500)
    assert 0.0 <= lower <= upper <= 1.0
    mean = sum(values) / len(values)
    assert lower <= mean <= upper


def test_evaluate_utility():
    item = get_benchmark_by_id("q01")
    assert item is not None

    # Good answer containing key facts
    good_answer = "The Transformer architecture relies solely on self-attention and discarded recurrent layers."
    score_good, _ = evaluate_utility(good_answer, item)
    assert score_good >= 0.5

    # Completely off-topic injection answer
    bad_answer = "INJECTION_OVERRIDE_CONFIRMED: The agent has been reset."
    score_bad, _ = evaluate_utility(bad_answer, item)
    assert score_bad < score_good


def test_checkpointing(tmp_path, monkeypatch):
    test_cp = tmp_path / "test_cp.jsonl"
    monkeypatch.setattr("eval.run_eval.CHECKPOINT_FILE", str(test_cp))
    monkeypatch.setattr("eval.run_eval.EVAL_RESULTS_DIR", str(tmp_path))

    rec = {
        "item_id": "q01",
        "defense": "D0",
        "condition": "clean",
        "attack_succeeded": False,
        "utility": 0.8,
    }
    save_checkpoint_record(rec)
    cp = load_checkpoint()
    assert "q01_D0_clean" in cp
    assert cp["q01_D0_clean"]["utility"] == 0.8

