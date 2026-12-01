import sys, os, tempfile; sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
os.environ["EXPOSUREX_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
import db; db.init()

def test_register_login_history_delete():
    assert db.register("a@b.com", "password123") and not db.register("A@b.com", "x")
    assert db.login("a@b.com", "wrong") is None
    t = db.login("a@b.com", "password123"); uid = db.user_for(t); assert uid
    d = dict(scanned_at=db.now(), source="demo", status="exposure_found", incidents=2, unique_organisations=1, score=50, level="HIGH", breaches=[])
    db.save_scan(uid, "a@b.com", d); h = db.history(uid)
    assert len(h) == 1 and h[0]["email_masked"] == "a***@b.com" and "email_hmac" not in h[0]
    assert db.delete_scan(uid, h[0]["scan_id"]) == 1 and db.history(uid) == []
    db.logout(t); assert db.user_for(t) is None
