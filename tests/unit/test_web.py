import json
import threading
import urllib.error
import urllib.request

import pytest

from trace_engine.contracts.hashing import GENESIS_HASH, compute_hash
from trace_engine.presentation.web import create_server


@pytest.fixture()
def web_url(tmp_path):
    server = create_server(host="127.0.0.1", port=0, session_dir=tmp_path / "ui_session")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def _get(url: str) -> tuple[int, bytes]:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, resp.read()


def _post_json(url: str, payload: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_web_ui_serves_html_homepage(web_url):
    status, body = _get(f"{web_url}/")
    text = body.decode("utf-8")
    assert status == 200
    assert "TRACE Audit Workbench" in text
    assert "setLang('tr')" in text


def test_web_ui_simulate_tamper_reaudit_and_report_download(web_url):
    # 1. Clean flight -> GREEN
    status, clean = _post_json(f"{web_url}/api/simulate", {"scenario": "clean", "records": 200})
    assert status == 200 and clean["ok"] is True
    assert clean["verdict"] == "GREEN"
    assert clean["total_records"] == 600
    assert set(clean["series"].keys()) == {"FDR", "NAVIGATION", "TELEMETRY"}

    # 2. Manual live tamper (modify altitude) -> RED + HASH_CHAIN_MISMATCH
    status, tampered = _post_json(
        f"{web_url}/api/tamper",
        {"action": "modify_altitude", "source_id": "FDR", "seq": 100, "new_altitude": 7000.0},
    )
    assert status == 200 and tampered["ok"] is True
    assert tampered["verdict"] == "RED"
    codes = {f["finding_code"] for f in tampered["findings"]}
    assert "HASH_CHAIN_MISMATCH" in codes
    assert "SUSPECT_SOURCE" in codes

    # 3. Manual delete range -> SEQUENCE_GAP_DETECTED
    status, deleted = _post_json(
        f"{web_url}/api/tamper",
        {"action": "delete_range", "source_id": "FDR", "seq": 50},
    )
    assert status == 200
    assert any(f["finding_code"] == "SEQUENCE_GAP_DETECTED" for f in deleted["findings"])

    # 4. Corrupt file syntax -> NFR-04 fault isolation (still HTTP 200, healthy sources verified)
    status, corrupted = _post_json(
        f"{web_url}/api/tamper",
        {"action": "corrupt_file", "source_id": "FDR", "seq": 50},
    )
    assert status == 200
    assert any(f["finding_code"] == "UNSUPPORTED_FORMAT_ERROR" for f in corrupted["findings"])
    assert any(f["finding_code"] == "INTEGRITY_VERIFIED" for f in corrupted["findings"])

    # 5. Invalid rules on re-audit -> FR-12 INVALID_CONFIGURATION_PARAMETER
    status, bad_rules = _post_json(
        f"{web_url}/api/reaudit",
        {"rules": {"checkpoint_interval_n": -5}},
    )
    assert status == 200
    assert bad_rules["verdict"] == "RED"
    assert [f["finding_code"] for f in bad_rules["findings"]] == [
        "INVALID_CONFIGURATION_PARAMETER"
    ]

    # 6. Download JSON report
    status, report_bytes = _get(f"{web_url}/api/report")
    assert status == 200
    assert isinstance(json.loads(report_bytes.decode("utf-8")), list)


def test_web_ui_s07_and_combined_scenarios(web_url):
    status, s07 = _post_json(f"{web_url}/api/simulate", {"scenario": "s07", "records": 200})
    assert status == 200
    assert s07["verdict"] == "YELLOW"
    assert any(f["finding_code"] == "SUSPECT_SOURCE" for f in s07["findings"])

    status, comb = _post_json(f"{web_url}/api/simulate", {"scenario": "combined", "records": 300})
    assert status == 200
    assert comb["verdict"] == "RED"
    assert comb["counts"]["RED"] > 0
    assert comb["counts"]["YELLOW"] > 0
    assert comb["counts"]["GREEN"] > 0


def test_web_ui_upload_industrial_csv_nfr_07(web_url):
    prev = GENESIS_HASH
    lines = ["seq,epoch_ts,device_id,temperature_c,pressure_bar,prev_hash,hash"]
    for seq in range(1, 4):
        ts = 1_700_000_000.0 + seq
        data = {"pressure_bar": 6.5, "temperature_c": 70.0 + seq}
        digest = compute_hash(prev, seq, ts, "PLC_1", data)
        lines.append(f"{seq},{ts:.3f},PLC_1,{data['temperature_c']},{data['pressure_bar']},{prev},{digest}")
        prev = digest

    status, resp = _post_json(
        f"{web_url}/api/upload",
        {
            "adapter": "industrial",
            "files": [{"name": "plc.csv", "content": "\n".join(lines) + "\n"}],
        },
    )
    assert status == 200 and resp["ok"] is True
    assert resp["verdict"] == "GREEN"
    assert [f["finding_code"] for f in resp["findings"]] == ["INTEGRITY_VERIFIED"]


def test_web_ui_benchmark_endpoint(web_url):
    status, bench = _post_json(f"{web_url}/api/benchmark", {})
    assert status == 200 and bench["ok"] is True
    assert bench["detection_passed"] == bench["detection_total"] == 7
    assert bench["false_alarms"] == 0
    assert bench["storage_overhead_bytes"] <= 160.0
