import sys, os; sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
import features as f

R = dict(status="exposure_found", incidents=1, unique_organisations=1, score=36, level="MODERATE", source="XposedOrNot",
         scanned_at="2026-11-30T10:00:00+00:00", breaches=[dict(breach="Cutout <b>Pro</b>", domain="cutout.pro", date="2024", data=["Names", "Passwords"])],
         factors=[dict(factor="Incidents", points=5, max=25, why="1 incident")], recommendations=[dict(priority="high", title="Change passwords", description="x")])

def test_pdf_is_valid_and_masks_email():
    pdf = f.make_pdf("someone@gmail.com", R); assert pdf.startswith(b"%PDF") and len(pdf) > 1500
    assert f.mask("someone@gmail.com") == "s***@gmail.com"

def test_pdf_handles_markup_in_provider_text():
    assert f.make_pdf("a@b.com", R).startswith(b"%PDF")

def test_spf_and_dmarc():
    assert f.spf_eval(["v=spf1 include:x -all"])["found"] and not f.spf_eval(["hello"])["found"]
    assert "Strict" in f.spf_eval(["v=spf1 -all"])["note"]
    assert f.dmarc_eval(["v=DMARC1; p=reject; rua=x"])["policy"] == "reject" and not f.dmarc_eval([])["found"]

def test_domain_validation():
    import asyncio
    try: asyncio.run(f.domain_check("not a domain")); assert False
    except ValueError: pass
