from __future__ import annotations

import json

import pytest

from pentr_verify import cli, signing


def test_good_locker_exits_zero(good_locker, capsys):
    code = cli.run([str(good_locker)])

    assert code == 0
    out = capsys.readouterr().out
    assert "PASS" in out


def test_unpinned_run_warns_about_provenance(good_locker, capsys):
    cli.run([str(good_locker)])

    out = capsys.readouterr().out
    assert "UNPINNED" in out
    assert "--key" in out


def test_pinned_run_does_not_warn(good_locker, locker_material, tmp_path, capsys):
    keyfile = tmp_path / "org.pem"
    keyfile.write_text(signing.public_key_pem(locker_material["public_raw"]))

    code = cli.run([str(good_locker), "--key", str(keyfile)])

    assert code == 0
    assert "UNPINNED" not in capsys.readouterr().out


def test_tampered_locker_exits_one(good_locker, locker_material, capsys):
    sha = next(iter(locker_material["blobs"]))
    (good_locker / "artifacts" / sha).write_bytes(b"tampered")

    code = cli.run([str(good_locker)])

    assert code == 1
    out = capsys.readouterr().out
    assert "FAIL" in out
    assert sha in out


def test_nonexistent_path_exits_two(tmp_path, capsys):
    code = cli.run([str(tmp_path / "nope")])

    assert code == 2


def test_format_error_raised_during_verification_exits_two(malformed_entry_locker,
                                                           capsys):
    """The subtlest path in the exit-code contract: a LockerFormatError raised
    by verify_locker (not by open_locker) is still "this is not a locker I can
    process" (exit 2), never "your evidence was tampered with" (exit 1)."""
    code = cli.run([str(malformed_entry_locker)])

    assert code == 2
    assert "size" in capsys.readouterr().err


def test_json_output_shape(good_locker, capsys):
    code = cli.run([str(good_locker), "--json"])

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["pinned"] is False
    assert len(payload["entries"]) == 2
    assert payload["failures"] == []


def test_quiet_suppresses_per_artifact_lines(good_locker, capsys):
    cli.run([str(good_locker), "--quiet"])

    out = capsys.readouterr().out
    assert "PASS" in out
    assert "command_log" not in out


def test_hex_key_file_is_accepted(good_locker, locker_material, tmp_path):
    keyfile = tmp_path / "org.hex"
    keyfile.write_text(locker_material["public_raw"].hex())

    assert cli.run([str(good_locker), "--key", str(keyfile)]) == 0


PARTIAL_LINE = ("PARTIAL RUN: the run stopped before completion; this locker "
                "holds the evidence gathered up to that point")


def test_complete_locker_has_no_partial_line(good_locker, capsys):
    cli.run([str(good_locker)])

    assert "PARTIAL RUN" not in capsys.readouterr().out


@pytest.mark.parametrize("locker_material", ["partial"], indirect=True)
def test_partial_locker_prints_notice_and_exits_zero(good_locker, capsys):
    code = cli.run([str(good_locker)])

    assert code == 0
    out = capsys.readouterr().out
    assert "PASS" in out
    assert PARTIAL_LINE in out


@pytest.mark.parametrize("locker_material", ["partial"], indirect=True)
def test_partial_locker_json_reports_completeness(good_locker, capsys):
    code = cli.run([str(good_locker), "--json"])

    assert code == 0
    assert json.loads(capsys.readouterr().out)["completeness"] == "partial"


def test_pinned_directory_with_unsealed_extras_exits_two(good_locker, locker_material,
                                                         tmp_path, capsys):
    """Unsealed files added to an unpacked locker (root and nested) must not
    yield a pinned PASS; the zip form already refused this tree."""
    keyfile = tmp_path / "org.pem"
    keyfile.write_text(signing.public_key_pem(locker_material["public_raw"]))
    (good_locker / "findings-summary.txt").write_text("no findings")
    (good_locker / "artifacts" / "nested").mkdir()
    (good_locker / "artifacts" / "nested" / "extra-evidence.txt").write_text("x")

    code = cli.run([str(good_locker), "--key", str(keyfile)])

    assert code == 2
    captured = capsys.readouterr()
    assert "PASS" not in captured.out


def test_pinned_zip_with_duplicate_signed_member_exits_two(good_locker, locker_material,
                                                          tmp_path, capsys):
    """A forged copy ahead of a sealed artifact: first-match readers return it,
    zipfile returns the genuine one. The verdict must not be a PASS."""
    import warnings
    import zipfile

    keyfile = tmp_path / "org.pem"
    keyfile.write_text(signing.public_key_pem(locker_material["public_raw"]))
    sha = next(iter(locker_material["blobs"]))
    zpath = tmp_path / "tampered.zip"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(zpath, "w") as zf:
            zf.writestr(f"artifacts/{sha}", b"FORGED EVIDENCE")
            for p in sorted(good_locker.rglob("*")):
                if p.is_file():
                    zf.write(p, p.relative_to(good_locker).as_posix())

    code = cli.run([str(zpath), "--key", str(keyfile)])

    assert code == 2
    assert "PASS" not in capsys.readouterr().out
