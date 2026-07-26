from darkbrute.checkpoint import Checkpoint


def test_checkpoint_persists_across_instances(tmp_path):
    cp_path = tmp_path / "cp.json"
    cp = Checkpoint(cp_path)
    assert not cp.is_done("a1")
    cp.mark_done("a1")
    cp.mark_done("a2")
    assert cp.is_done("a1")
    assert cp.is_done("a2")
    assert cp.completed() == ["a1", "a2"]

    # New instance loads from disk (simulates resume after interruption).
    cp2 = Checkpoint(cp_path)
    assert cp2.is_done("a1")
    assert cp2.is_done("a2")
    assert not cp2.is_done("a3")


def test_checkpoint_reset(tmp_path):
    cp = Checkpoint(tmp_path / "cp.json")
    cp.mark_done("a1")
    assert cp.is_done("a1")
    cp.reset()
    assert not cp.is_done("a1")


def test_checkpoint_corrupt_file_starts_fresh(tmp_path):
    cp_path = tmp_path / "cp.json"
    cp_path.write_text("not json {{{", encoding="utf-8")
    cp = Checkpoint(cp_path)
    assert not cp.is_done("a1")
    cp.mark_done("a1")
    assert cp.is_done("a1")


def test_checkpoint_none_path_is_in_memory():
    cp = Checkpoint(None)
    cp.mark_done("a1")
    assert cp.is_done("a1")
    assert cp.completed() == ["a1"]
