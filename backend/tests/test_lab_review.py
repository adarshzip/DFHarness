import json
import os

import pytest

from app.lab_review import grade, prepare, score_file


def test_blind_packet_and_grading(tmp_path):
    root = tmp_path / "exercise"
    before = os.environ.get("DFHARNESS_CASES_DIR")
    packet = prepare(root)
    assert os.environ.get("DFHARNESS_CASES_DIR") == before
    assert not (root / "private" / "Review" / "artifacts.duckdb").exists()
    assert json.loads((root / "packet.json").read_text()) == packet
    with pytest.raises(FileExistsError):
        prepare(root)
    key = json.loads((root / "private" / "key.json").read_text())
    assert len(packet["findings"]) == len(key) == 6
    for label in (
        '"verdict":',
        '"changed":',
        '"matches":',
        '"differences":',
        "First review",
        '"reviews":',
    ):
        assert label not in json.dumps(packet)
    items = {item["finding_id"]: item for item in packet["findings"]}
    assert items[2]["original"]["rows"][0][-1] is None
    assert "FullPath" in items[2]["evidence_limits"][0]
    assert items[4]["replay"]["minimum_matching_rows"] == 2
    assert "Channel='Security'" in items[4]["query"]["sql"]
    assert items[3]["original"] == items[6]["original"]
    assert items[3]["replay"] != items[3]["original"]
    answers = [dict(k, reason="provided") for k in key]
    (root / "answers.json").write_text(json.dumps(answers))
    assert score_file(root)["passed"]
    for bad in (
        answers[:-1],
        answers + [answers[0]],
        [False],
        answers + [{"finding_id": True}],
    ):
        assert not grade(key, bad)["passed"]
    for field, value in (
        ("verdict", "insufficient"),
        ("changed", False),
        ("audit_ids", [1, 2]),
        ("reason", " "),
    ):
        bad = [dict(k) for k in answers]
        bad[2][field] = value
        result = grade(key, bad)
        assert not result["passed"]
        if field == "changed":
            assert result["missed_changes"] == [3]
