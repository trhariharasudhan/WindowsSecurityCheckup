import json
from pathlib import Path

from wsc.checks import evaluate, score
from wsc.collectors import CollectorError, collect
from wsc.report import markdown, to_html, to_json

FIX = Path(__file__).parent / "fixtures"


def load(name):
    return json.loads((FIX / f"{name}.json").read_text(encoding="utf-8"))


def by_id(findings):
    return {f.id: f for f in findings}


def test_healthy_pc_scores_full():
    f = evaluate(load("healthy"))
    assert all(x.status in ("ok", "info") for x in f), [(x.id, x.status) for x in f]
    assert score(f) == 100


def test_risky_pc_flags_the_right_things():
    f = by_id(evaluate(load("risky")))
    assert f["defender"].status == "fail"
    assert f["firewall"].status == "fail" and "Public" in f["firewall"].detail
    assert f["updates"].status == "fail"
    assert f["restart"].status == "warn"
    assert f["uac"].status == "fail"
    assert f["smb1"].status == "fail"
    assert f["rdp"].status == "warn"
    assert f["ports"].status == "warn" and "3389" in f["ports"].detail and "8080" not in f["ports"].detail
    assert f["guest"].status == "warn"
    assert f["bitlocker"].status == "unknown" and "administrator" in f["bitlocker"].advice


def test_failures_are_listed_first():
    f = evaluate(load("risky"))
    assert f[0].status == "fail"
    assert [x.status for x in f] == sorted((x.status for x in f), key=["fail", "warn", "unknown", "info", "ok"].index)


def test_single_object_and_list_json_shapes_both_work():
    data = load("healthy")
    data["firewall"] = {"Name": "Public", "Enabled": True}
    assert by_id(evaluate(data))["firewall"].status == "ok"


def test_missing_guest_account_is_fine():
    data = load("healthy")
    data["guest"] = {"error": "User Guest was not found."}
    assert by_id(evaluate(data))["guest"].status == "ok"


def test_collect_keeps_errors_per_check():
    def runner(script):
        if "Get-BitLockerVolume" in script:
            raise CollectorError("Access denied")
        return None

    data = collect(runner)
    assert data["bitlocker"] == {"error": "Access denied"}
    assert data["firewall"] is None


def test_reports_escape_html_and_render():
    data = load("risky")
    data["ports"] = [{"LocalPort": 3389, "Process": "<script>alert(1)</script>"}]
    f = evaluate(data)
    page = to_html(f)
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "Fix first" in markdown(f)
    assert json.loads(to_json(f))["score"] == score(f)


def test_cli_refuses_politely_off_windows(monkeypatch, capsys):
    from wsc.__main__ import main

    monkeypatch.setattr("sys.platform", "linux")
    assert main([]) == 2
    assert "Windows only" in capsys.readouterr().err
