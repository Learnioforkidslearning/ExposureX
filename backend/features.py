"""PDF report + email-domain security (SPF / DKIM / DMARC) for ExposureX."""
import asyncio, io, re
from datetime import datetime, timezone
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

DOH = "https://cloudflare-dns.com/dns-query"
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim"]

def mask(email):
    u, d = email.split("@", 1)
    return (u[0] if u else "") + "***@" + d

# ---------------- PDF ----------------
def make_pdf(email, r):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18*mm, rightMargin=18*mm, topMargin=16*mm, bottomMargin=16*mm,
                            title="ExposureX Security Report", author="ExposureX")
    st = getSampleStyleSheet()
    H = ParagraphStyle("H", parent=st["Heading2"], textColor=colors.HexColor("#1b3a8a"), spaceBefore=10)
    B = ParagraphStyle("B", parent=st["BodyText"], fontSize=9.5, leading=13)
    P = lambda t, s=B: Paragraph(escape(str(t)), s)
    sample = str(r.get("source", "")).upper().startswith("SAMPLE")
    el = [Paragraph("<b>ExposureX</b> Security Report", ParagraphStyle("T", parent=st["Title"], textColor=colors.HexColor("#0b2a6b"))),
          P("Know Your Exposure. Strengthen Your Security.")]
    if sample:
        el += [Spacer(1, 4), P("SAMPLE DEMO DATA: this report was not generated from a real lookup.", ParagraphStyle("W", parent=B, textColor=colors.HexColor("#b45309")))]
    el.append(Spacer(1, 6))
    meta = [["Report generated", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")],
            ["Scan date", str(r.get("scanned_at", ""))[:19].replace("T", " ") + " UTC"],
            ["Email (masked)", mask(email)], ["Source", r.get("source", "")],
            ["Incidents / organisations", f'{r.get("incidents", 0)} / {r.get("unique_organisations", 0)}'],
            ["Risk score", f'{r.get("score", "-")} / 100 ({r.get("level", "-")})']]
    t = Table([[P(a), P(b)] for a, b in meta], colWidths=[50*mm, 120*mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.lightgrey), ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#eef3ff"))]))
    el += [t, Paragraph("Breach incidents returned", H)]
    rows = [[P("Company / service"), P("Website"), P("Year reported"), P("Data categories")]]
    for b in r.get("breaches", []):
        rows.append([P(b.get("breach", "")), P(b.get("domain") or "-"), P(b.get("date") or "not reported"), P(", ".join(b.get("data", [])) or "-")])
    if len(rows) == 1: rows.append([P("None returned"), P(""), P(""), P("")])
    t = Table(rows, colWidths=[40*mm, 35*mm, 25*mm, 70*mm], repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.lightgrey), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dfe8ff")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    el += [t, Paragraph("How the score was calculated", H)]
    for f in r.get("factors", []):
        el.append(P(f'{f.get("factor")}: {f.get("points")}/{f.get("max")}. {f.get("why")}'))
    el.append(Paragraph("Recommended actions", H))
    for x in r.get("recommendations", []):
        el.append(P(f'[{str(x.get("priority", "")).upper()}] {x.get("title")}: {x.get("description")}'))
    el += [Paragraph("Important limitations", H),
           P("Only records returned by the breach provider are shown. A clean result does not guarantee an email is safe. "
             "The risk score is a project-defined heuristic, not a probability of being hacked. ExposureX never changes any account setting for you."),
           P("Source: XposedOrNot public breach data (when not sample data).")]
    doc.build(el)
    return buf.getvalue()

# ---------------- Domain security ----------------
def spf_eval(txts):
    recs = [t for t in txts if t.lower().startswith("v=spf1")]
    if not recs: return dict(found=False, record=None, note="No SPF record found. Anyone may be able to spoof this domain more easily.")
    rec = recs[0]; end = rec.split()[-1].lower() if rec.split() else ""
    note = {"-all": "Strict: unauthorised senders are rejected.", "~all": "Soft fail: unauthorised mail is flagged, not rejected.",
            "?all": "Neutral: weak protection.", "+all": "Allows ANY sender: very weak."}.get(end, "SPF record present.")
    return dict(found=True, record=rec, note=note, multiple=len(recs) > 1)

def dmarc_eval(txts):
    recs = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if not recs: return dict(found=False, record=None, policy=None, note="No DMARC record found.")
    m = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", recs[0], re.I); pol = m.group(1).lower() if m else None
    note = {"reject": "Strong: failing mail is rejected.", "quarantine": "Good: failing mail goes to spam.", "none": "Monitoring only: no enforcement."}.get(pol, "DMARC record present.")
    return dict(found=True, record=recs[0], policy=pol, note=note)

async def _txt(c, name):
    r = await c.get(DOH, params={"name": name, "type": "TXT"}, headers={"accept": "application/dns-json"})
    r.raise_for_status()
    out = []
    for a in r.json().get("Answer", []) or []:
        if a.get("type") == 16: out.append(re.sub(r'"\s*"', "", a.get("data", "")).strip('"'))
    return out

async def domain_check(domain):
    d = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(d): raise ValueError("Enter a valid domain, like example.com.")
    import httpx  # imported here so PDF/DNS helpers can be tested without network libraries
    async with httpx.AsyncClient(timeout=10) as c:
        res = await asyncio.gather(_txt(c, d), _txt(c, "_dmarc." + d), *[_txt(c, f"{s}._domainkey.{d}") for s in DKIM_SELECTORS], return_exceptions=True)
    if isinstance(res[0], Exception) or isinstance(res[1], Exception):
        return dict(status="unable_to_assess", domain=d, message="DNS lookup failed. Try again later.")
    found = [s for s, r in zip(DKIM_SELECTORS, res[2:]) if not isinstance(r, Exception) and any("p=" in t or "v=dkim1" in t.lower() for t in r)]
    return dict(status="ok", domain=d, spf=spf_eval(res[0]), dmarc=dmarc_eval(res[1]),
                dkim=dict(found=bool(found), selectors=found,
                          note=("Key found for selector(s): " + ", ".join(found)) if found else
                          "No key found among common selectors. DKIM may still be set up with a custom selector, so this is not proof it is missing."),
                source="Cloudflare DNS-over-HTTPS (public DNS records)")
