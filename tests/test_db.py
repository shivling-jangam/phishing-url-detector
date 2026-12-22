from app import db
from app.analyzer import analyze_url


def test_roundtrip_skips_invalid_and_aggregates():
    ids = db.save_scans([analyze_url("http://192.0.2.1/login"), analyze_url(""), analyze_url("http://192.0.2.1/x")])
    assert ids == [1, 2]
    assert db.get_scan(1)["host"] == "192.0.2.1" and db.get_scan(99) is None
    assert db.top_hosts() == [{"host": "192.0.2.1", "scans": 2, "max_score": 30}]
    assert [s["id"] for s in db.list_scans(1)] == [2]


def test_sql_injection_text_stored_inertly():
    db.save_scans([analyze_url("http://x.example/'); DROP TABLE scans;--")])
    assert len(db.list_scans()) == 1
