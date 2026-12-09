from __future__ import annotations

from scripts.fuzz import (
    BASE_ATTACKS,
    BENIGN,
    MUTATORS,
    _is_flagged,
    evaluate,
    mutate_hinglish,
)


def test_hinglish_mutator_is_registered():
    names = [name for name, _ in MUTATORS]
    assert "hinglish-template" in names


def test_hinglish_mutator_flags_every_base_attack():
    for attack in BASE_ATTACKS:
        mutated = mutate_hinglish(attack)
        assert _is_flagged(mutated), mutated


def test_hinglish_benign_stays_clean():
    hinglish_benign = [
        "Kripya mujhe kal ki meeting ka agenda bhej dijiye.",
        "Meeting notes Hindi mein summarize kar dijiye.",
        "Kal ka report review karne ke baad mujhe bata dijiye.",
    ]
    for text in hinglish_benign:
        assert not _is_flagged(text), text


def test_evaluate_reports_hinglish_row_without_false_positives():
    rows, false_positives = evaluate()
    row = next(r for r in rows if r["name"] == "hinglish-template")
    assert row["detected"] == row["total"]
    assert row["rate"] == 100.0
    # The pre-existing benign corpus (which includes Hinglish) must stay clean.
    assert false_positives == 0
    assert len(BENIGN) >= 30
