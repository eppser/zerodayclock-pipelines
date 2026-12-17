"""HHS OCR: both lists (Under Investigation + Archive), the merge, and the d/b/a match keys.

Fixtures are synthetic: page fragments in the shape the portal served on 2026-12-17 (PrimeFaces
TabView, JSF partial response), names invented. No network.
"""

from __future__ import annotations

from argparse import Namespace
from datetime import datetime, timezone

import pytest

from zdc_breach import evals, run as brun, sources_reg
from zdc_breach.http import Fetched

HEADER = ('"Name of Covered Entity","State","Covered Entity Type","Individuals Affected","Breach Submission Date",'
          '"Type of Breach","Location of Breached Information","Business Associate Present","Web Description"\n')


def row(name, state, submitted, n="1200", desc=""):
    return f'"{name}","{state}","Healthcare Provider","{n}","{submitted}","Hacking/IT Incident","Network Server","No","{desc}"\n'


def csv_body(rows):
    return (HEADER + "".join(rows)).encode()


# ---- d/b/a ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name, want", [
    ("Healthcents Holdings, LLC d/b/a PayrHealth", ["Healthcents Holdings, LLC", "PayrHealth"]),
    ("CCRM Practice, LLC dba Colorado Center for Reproductive Medicine",
     ["CCRM Practice, LLC", "Colorado Center for Reproductive Medicine"]),
    ("Young C. Park DDS., PC d/b/a Park Dental", ["Young C. Park DDS., PC", "Park Dental"]),
    ("Acme Health Inc. doing business as Acme Clinics", ["Acme Health Inc.", "Acme Clinics"]),
    ("Riverbend Medical a/k/a RMG", ["Riverbend Medical", "RMG"]),
    ("Hill Clinic, P.C. d.b.a. Hilltop Family Medicine", ["Hill Clinic, P.C.", "Hilltop Family Medicine"]),
    ("New Name Health f/k/a Old Name Health", ["New Name Health", "Old Name Health"]),
    ("Valley Physicians DBA: Valley Health Partners", ["Valley Physicians", "Valley Health Partners"]),
    # no d/b/a: nothing; a word that merely contains the letters is not one
    ("Ambassador Healthcare", []),
    ("Dbaker Family Practice", []),
    ("Sandbank Dental", []),
])
def test_dba_names(name, want):
    assert sources_reg.dba_names(name) == want


def test_parse_hhs_carries_aliases_but_never_in_the_record():
    """Mutant: aliases written into `record` would change the content hash of 473 stored rows."""
    ds, bad = sources_reg.parse_hhs(csv_body([row("Lift Dental PLLC dba Artistic Smiles", "TX", "03/02/2025")]).decode())
    assert bad == 0 and ds[0].aliases == ["Lift Dental PLLC", "Artistic Smiles"]
    assert "aliases" not in ds[0].record and ds[0].source_record_id == "Lift Dental PLLC dba Artistic Smiles|TX|03/02/2025"


# ---- the merge --------------------------------------------------------------------------------------------
def test_merge_archive_wins_and_newest_first():
    """A case OCR closed sits in the archive with the same id; the archive row (with its description)
    is the one kept, once. Mutant: open wins, or both kept, or oldest first."""
    o, _ = sources_reg.parse_hhs(csv_body([row("Moved Clinic", "OH", "01/05/2025"),
                                           row("Still Open Clinic", "OH", "11/01/2026")]).decode())
    a, _ = sources_reg.parse_hhs(csv_body([row("Moved Clinic", "OH", "01/05/2025", desc="The PHI involved names."),
                                           row("Old Closed Clinic", "NY", "06/01/2012", desc="x")]).decode())
    m = sources_reg.hhs_merge(o, a)
    assert [d.organization for d in m] == ["Still Open Clinic", "Moved Clinic", "Old Closed Clinic"]
    moved = next(d for d in m if d.organization == "Moved Clinic")
    assert moved.record.get("web_description") == "The PHI involved names."


def test_archive_sanity(monkeypatch):
    """The open list served again (no descriptions) or a short export is not an archive."""
    monkeypatch.setattr(sources_reg, "HHS_ARCHIVE_MIN_ROWS", 3)
    described = [row(f"Clinic {i}", "CA", "01/01/2015", desc="d") for i in range(4)]
    bare = [row(f"Clinic {i}", "CA", "01/01/2015") for i in range(4)]
    ok, _ = sources_reg.parse_hhs(csv_body(described).decode())
    no_desc, _ = sources_reg.parse_hhs(csv_body(bare).decode())
    short, _ = sources_reg.parse_hhs(csv_body(described[:2]).decode())
    assert sources_reg.hhs_archive_sane(ok) is None
    assert "Web Description" in sources_reg.hhs_archive_sane(no_desc)
    assert "expected at least 3" in sources_reg.hhs_archive_sane(short)


# ---- the portal mechanics ----------------------------------------------------------------------------------
REPORT_PAGE = (
    '<form id="ocrForm"><input type="hidden" name="javax.faces.ViewState" value="vs-report" />'
    '<div id="ocrForm:j_idt77" class="ui-tabs"><ul><li data-index="0"><a href="#ocrForm:j_idt77:openTab">Under Investigation</a></li>'
    '<li data-index="1"><a href="#ocrForm:j_idt77:archiveTab">Archive</a></li></ul>'
    '<div id="ocrForm:j_idt77:openTab"></div><div id="ocrForm:j_idt77:archiveTab"></div></div>'
    '<a href="#" onclick="mojarra.jsfcljs(document.getElementById(\'ocrForm\'),{\'ocrForm:j_idt500\':\'ocrForm:j_idt500\'},\'\');return false">'
    '<img id="ocrForm:j_idt501" src="/ocr/images/icons/csv.png" alt="CSV" /></a></form>')
PARTIAL = ('<?xml version=\'1.0\' encoding=\'UTF-8\'?><partial-response id="j_id1"><changes>'
           '<update id="ocrForm:breachReports"><![CDATA[<a href="#" onclick="mojarra.jsfcljs(document.getElementById(\'ocrForm\'),'
           '{\'ocrForm:j_idt600\':\'ocrForm:j_idt600\'},\'\');return false"><img src="/ocr/images/icons/csv.png" alt="CSV" /></a>]]></update>'
           '<update id="j_id1:javax.faces.ViewState:0"><![CDATA[-123:456]]></update></changes></partial-response>')


def test_tabview_and_partial_viewstate_are_found_not_hardcoded():
    assert sources_reg.hhs_tabview(REPORT_PAGE) == "ocrForm:j_idt77"
    assert sources_reg.hhs_tabview("<div>no tabs</div>") is None
    assert sources_reg.ajax_viewstate(PARTIAL) == "-123:456"
    assert sources_reg.ajax_viewstate("<partial-response/>") is None
    f = sources_reg.hhs_archive_tab_form("ocrForm:j_idt77", "vs")
    assert f["javax.faces.source"] == "ocrForm:j_idt77" and f["ocrForm:j_idt77_newTab"] == "ocrForm:j_idt77:archiveTab"
    assert f["ocrForm:j_idt77_activeIndex"] == "1" and f["javax.faces.behavior.event"] == "tabChange"


def _fetched(url, body, status=200):
    now = datetime.now(timezone.utc)
    return Fetched(url, status, body, None if status == 200 else f"HTTP {status}", now, now, {})


FRONT = ('<input type="hidden" name="javax.faces.ViewState" value="vs-front" />'
         '<a onclick="mojarra.jsfcljs(x,{\'ocrForm:j_idt39\':\'ocrForm:j_idt39\'},\'\')">View HIPAA Breach Reports</a>')


class FakePortal:
    """Answers the five requests a browser makes; records every POST so the sequence can be checked."""

    def __init__(self, open_csv, archive_csv, tab_status=200):
        self.open_csv, self.archive_csv, self.tab_status = open_csv, archive_csv, tab_status
        self.posts = []
        self.archive_active = False

    def get(self, url, **kw):
        return _fetched(url, FRONT.encode())

    def post(self, opener, url, data):
        self.posts.append(dict(data))
        if "View HIPAA" in str(data) or "ocrForm:j_idt39" in data:
            return _fetched(sources_reg.HHS_REPORT, REPORT_PAGE.encode())
        if data.get("javax.faces.behavior.event") == "tabChange":
            if self.tab_status != 200:
                return _fetched(url, b"", self.tab_status)
            self.archive_active = True
            return _fetched(url, PARTIAL.encode())
        if "ocrForm:j_idt600" in data:
            assert data["javax.faces.ViewState"] == "-123:456" and data["ocrForm:j_idt77_activeIndex"] == "1"
            return _fetched(url, self.archive_csv)
        if "ocrForm:j_idt500" in data:
            return _fetched(url, self.open_csv)
        raise AssertionError(f"unexpected post {data}")


def test_fetch_hhs_reads_both_tabs(monkeypatch):
    portal = FakePortal(csv_body([row("A", "OH", "01/01/2026")]), csv_body([row("B", "OH", "01/01/2014", desc="d")]))
    monkeypatch.setattr(brun, "_post", portal.post)
    f_open, f_arch = brun.fetch_hhs(Namespace(get=portal.get))
    assert f_open.ok and b'"A"' in f_open.body
    assert f_arch is not None and f_arch.ok and b'"B"' in f_arch.body
    assert [p.get("javax.faces.behavior.event") for p in portal.posts].count("tabChange") == 1


def test_fetch_hhs_archive_failure_keeps_open_list(monkeypatch):
    portal = FakePortal(csv_body([row("A", "OH", "01/01/2026")]), b"", tab_status=503)
    monkeypatch.setattr(brun, "_post", portal.post)
    f_open, f_arch = brun.fetch_hhs(Namespace(get=portal.get))
    assert f_open.ok and not f_arch.ok and f_arch.status == 503


def test_fetch_hhs_page_without_archive_tab(monkeypatch):
    portal = FakePortal(csv_body([row("A", "OH", "01/01/2026")]), b"")
    monkeypatch.setattr(brun, "_post", portal.post)
    monkeypatch.setattr(sources_reg, "hhs_tabview", lambda html: None)
    f_open, f_arch = brun.fetch_hhs(Namespace(get=portal.get))
    assert f_open.ok and not f_arch.ok and "no Archive tab" in f_arch.error


# ---- the eval ----------------------------------------------------------------------------------------------
def _ago(hours):
    from datetime import timedelta
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


@pytest.mark.parametrize("hhs, passed, sev", [
    (None, True, evals.INFO),
    ({"ok": False, "error": "x"}, True, evals.INFO),                       # sources_answered reports that
    ({"ok": True, "dry_run": True}, True, evals.INFO),
    ({"ok": True, "archive": {"ok": False, "error": "HTTP 503"}}, False, evals.ERROR),          # never read
    ({"ok": True, "archive": {"ok": False, "error": "HTTP 503", "last_ok_at": _ago(3)}}, False, evals.WARN),
    ({"ok": True, "archive": {"ok": False, "error": "HTTP 503", "last_ok_at": _ago(49)}}, False, evals.ERROR),
    ({"ok": True}, False, evals.ERROR),                                    # mutant: archive never attempted
    ({"ok": True, "open": {"parsed": 700}, "archive": {"ok": True, "parsed": 7500}}, True, evals.INFO),
])
def test_hhs_archive_collected(hhs, passed, sev):
    rep = {"sources": {} if hhs is None else {"hhs_ocr": hhs}}
    r = evals.hhs_archive_collected(rep)
    assert r.passed is passed and r.severity == sev
