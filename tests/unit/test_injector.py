import csv
import json

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditRules
from trace_engine.simulation.generator import generate
from trace_engine.simulation.injector import (
    inject_s01_value_modification,
    inject_s02_record_deletion,
    inject_s03_forged_insertion,
    inject_s04_reordering,
    inject_s05_duplication,
    inject_s06_partial_loss,
    inject_s07_cross_source_contradiction,
    write_scenario_package,
)
from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair


def test_injectors_do_not_mutate_input_and_write_labels():
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=50, public_key_hex=pub_hex)
    chained, checkpoints = chain_and_checkpoint(generate(100), rules, priv)
    snapshot = {sid: list(stream) for sid, stream in chained.items()}

    s1, lbl1 = inject_s01_value_modification(chained, seq=42)
    assert lbl1[0]["expected_code"] == FindingCode.HASH_CHAIN_MISMATCH.value
    assert s1["FDR"][41].data["altitude_ft"] == 7000.0

    s2, lbl2 = inject_s02_record_deletion(chained, start_seq=10, end_seq=20)
    assert lbl2[0]["expected_code"] == FindingCode.SEQUENCE_GAP_DETECTED.value
    assert len(s2["FDR"]) == 89

    s3, lbl3 = inject_s03_forged_insertion(chained, checkpoints, insert_seq=25)
    assert lbl3[0]["expected_code"] == FindingCode.CHECKPOINT_SIGNATURE_INVALID.value
    assert (lbl3[0]["start_seq"], lbl3[0]["end_seq"]) == (1, 50)
    assert len(s3["FDR"]) == 101

    s4, lbl4 = inject_s04_reordering(chained, seq=15)
    assert lbl4[0]["expected_code"] == FindingCode.SEQUENCE_ORDER_ANOMALY.value
    assert (s4["FDR"][14].sequence_no, s4["FDR"][15].sequence_no) == (16, 15)

    s5, lbl5 = inject_s05_duplication(chained, seq=12)
    assert lbl5[0]["expected_code"] == FindingCode.DUPLICATE_RECORD_DETECTED.value
    assert len(s5["FDR"]) == 101

    s6, lbl6 = inject_s06_partial_loss(chained, cut_from_seq=80)
    assert lbl6[0]["expected_code"] == FindingCode.RECOVERABLE_FROM_SECONDARY.value
    assert len(s6["FDR"]) == 79

    s7, cps7, lbl7 = inject_s07_cross_source_contradiction(
        chained, checkpoints, rules, priv, start_seq=40, end_seq=45
    )
    assert lbl7[0]["expected_code"] == FindingCode.SUSPECT_SOURCE.value
    assert len(cps7) == len(checkpoints)
    assert s7["NAVIGATION"][39].data["altitude_ft"] != chained["NAVIGATION"][39].data["altitude_ft"]

    # Original input remains unchanged.
    assert chained == snapshot


def test_write_scenario_package_creates_expected_files(tmp_path):
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=10, public_key_hex=pub_hex)
    chained, checkpoints = chain_and_checkpoint(generate(20), rules, priv)
    tampered, labels = inject_s01_value_modification(chained, seq=5)

    out_dir = tmp_path / "s01"
    write_scenario_package(out_dir, tampered, checkpoints, labels)

    for sid in ("fdr", "telemetry", "navigation"):
        json_data = json.loads((out_dir / f"{sid}.json").read_text(encoding="utf-8"))
        assert len(json_data) == 20
        with (out_dir / f"{sid}.csv").open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
            assert len(rows) == 20
            assert list(rows[0].keys()) == [
                "sequence_no",
                "timestamp",
                "source_id",
                "altitude_ft",
                "speed_kt",
                "prev_hash",
                "hash",
            ]

    cp_data = json.loads((out_dir / "checkpoints.json").read_text(encoding="utf-8"))
    assert len(cp_data) == 6
    lbl_data = json.loads((out_dir / "labels.json").read_text(encoding="utf-8"))
    assert lbl_data == labels
