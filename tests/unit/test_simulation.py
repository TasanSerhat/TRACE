import pytest

from trace_engine.contracts.codes import FindingCode
from trace_engine.contracts.models import AuditRules
from trace_engine.domain.consistency import check_consistency
from trace_engine.domain.integrity import verify_integrity
from trace_engine.simulation.generator import SOURCES, generate
from trace_engine.simulation.recorder import chain_and_checkpoint, generate_keypair


def test_generate_produces_three_consistent_sources():
    streams = generate(120)
    assert tuple(streams.keys()) == SOURCES
    for sid, stream in streams.items():
        assert len(stream) == 120
        assert [r.sequence_no for r in stream] == list(range(1, 121))
        assert all(r.source_id == sid for r in stream)
        assert all("altitude_ft" in r.data and "speed_kt" in r.data for r in stream)

    findings = check_consistency(streams, AuditRules())
    assert [f.finding_code for f in findings] == [FindingCode.CONSISTENT]


def test_generate_edge_cases():
    empty = generate(0)
    assert all(stream == [] for stream in empty.values())
    assert generate(25, seed=7) == generate(25, seed=7)
    with pytest.raises(ValueError):
        generate(-1)


def test_chain_and_checkpoint_dict_and_list():
    priv, pub_hex = generate_keypair()
    rules = AuditRules(checkpoint_interval_n=50, public_key_hex=pub_hex)
    raw = generate(120)

    chained_dict, cps_dict = chain_and_checkpoint(raw, rules, priv)
    assert set(chained_dict.keys()) == set(SOURCES)
    assert len(cps_dict) == 6  # 2 checkpoints per source (120 // 50 == 2)

    flat_in = raw["FDR"] + raw["TELEMETRY"] + raw["NAVIGATION"]
    chained_list, cps_list = chain_and_checkpoint(flat_in, rules, priv)
    assert len(chained_list) == 360
    assert cps_list == cps_dict

    integrity_findings = verify_integrity(chained_list, cps_list, rules)
    assert len(integrity_findings) == 3
    assert all(f.finding_code is FindingCode.INTEGRITY_VERIFIED for f in integrity_findings)


def test_chain_and_checkpoint_rejects_non_positive_interval():
    priv, _ = generate_keypair()
    with pytest.raises(ValueError):
        chain_and_checkpoint(generate(10), AuditRules(checkpoint_interval_n=0), priv)
