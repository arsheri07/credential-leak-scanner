import json

from credscan.cli import main


def test_baseline_hides_known_but_not_new(tmp_path, fake, capsys):
    f = tmp_path / "a.py"
    f.write_text(f"k='{fake['github']}'\n")
    base = tmp_path / "base.json"

    assert main([str(tmp_path), "--write-baseline", str(base)]) == 0
    assert fake["github"] not in base.read_text()  # only a hash is stored
    capsys.readouterr()

    assert main([str(tmp_path), "--baseline", str(base)]) == 0

    # moving the secret to another line is still the same finding
    f.write_text(f"\n\nk='{fake['github']}'\n")
    assert main([str(tmp_path), "--baseline", str(base)]) == 0

    # a new secret still fails
    (tmp_path / "b.py").write_text(f"k='{fake['aws_id']}'\n")
    assert main([str(tmp_path), "--baseline", str(base)]) == 1


def test_bad_baseline_is_usage_error(tmp_path, capsys):
    base = tmp_path / "base.json"
    base.write_text("not json")
    assert main([str(tmp_path), "--baseline", str(base)]) == 2
    assert main([str(tmp_path), "--baseline", str(tmp_path / "missing.json")]) == 2
