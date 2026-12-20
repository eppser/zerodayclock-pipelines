"""HHS archive against the migrated schema: one incident per case across both lists, provenance per
record, d/b/a match keys, the 180-day duplicate window, and the raw -> incident reconciliation eval.

Gated on BREACH_TEST_DATABASE_URL like test_breach_db.py. The portal is faked at fetch_hhs.
"""

from __future__ import annotations

import os
from argparse import Namespace
from datetime import date, datetime, timedelta, timezone

import pytest

psycopg = pytest.importorskip("psycopg")
DSN = os.environ.get("BREACH_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DSN, reason="BREACH_TEST_DATABASE_URL not set")

from zdc_breach import evals, resolve, run as brun, sources_reg  # noqa: E402
from zdc_breach.http import Fetched  # noqa: E402
from test_breach_hhs_archive import csv_body, row  # noqa: E402

NOW = datetime.now(timezone.utc)
US = lambda d: d.strftime("%m/%d/%Y")  # noqa: E731
DAY = lambda n: (NOW - timedelta(days=n)).date()  # noqa: E731


def args(**kw):
    a = dict(sources="hhs_ocr", force=True, max_docs=10, sec_days=3, trigger="test", dry_run=False, report=None,
             max_apply=2000, deadline_minutes=15)
    a.update(kw)
    return Namespace(**a)


@pytest.fixture()
def conn():
    c = psycopg.connect(DSN, autocommit=False)
    with c.cursor() as cur:
        cur.execute("""truncate breach_core.claims, breach_core.incident_cves, breach_core.incident_facts, breach_core.cve_links,
                       breach_core.source_pii_hashes,
                       breach_core.incident_sources, breach_core.match_overrides, breach_core.takedown_requests,
                       breach_core.leak_claims, breach_core.extractions, breach_core.llm_calls,
                       breach_core.incidents, breach_core.organizations, breach_core.source_state,
                       breach_raw.documents, breach_raw.source_records, breach_raw.fetches cascade""")
    c.commit()
    yield c
    c.close()


def q(conn, sql, *p):
    with conn.cursor() as cur:
        cur.execute(sql, p)
        return cur.fetchall()


def portal(monkeypatch, open_rows, archive_rows, archive_status=200):
    def fake(ctx):
        t = datetime.now(timezone.utc)
        o = Fetched(sources_reg.HHS_REPORT, 200, csv_body(open_rows), None, t, t, {})
        a = Fetched(sources_reg.HHS_REPORT, archive_status, csv_body(archive_rows) if archive_status == 200 else b"",
                    None if archive_status == 200 else f"HTTP {archive_status}", t, t, {})
        return o, a
    monkeypatch.setattr(brun, "fetch_hhs", fake)
    monkeypatch.setattr(sources_reg, "HHS_ARCHIVE_MIN_ROWS", 2)


def no_get(url, **kw):
    raise AssertionError("the portal is faked at fetch_hhs")


def run(conn, **kw):
    return brun.run(conn, args(**kw), getter=no_get, llm=None, fx=None)


def ev(rep, name):
    return next(e for e in rep["evals"] if e["name"] == name)


def test_moved_case_stays_one_incident_and_each_record_names_its_export(conn, monkeypatch):
    """Run 1: the archive fails, the open list still lands and the run is red. Run 2: the case has
    moved to the archive with a description; it updates its own incident (version 2) instead of
    making a second one, and its record points at the archive's fetch.
    Mutant: new record id for archive rows, or open/archive fetch ids swapped, or open list dropped."""
    moved = row("Moved Clinic", "OH", US(DAY(400)))
    portal(monkeypatch, [moved, row("Open Clinic", "OH", US(DAY(10)))], [], archive_status=503)
    rep = run(conn)
    assert ev(rep, "hhs_archive_collected")["passed"] is False
    assert rep["sources"]["hhs_ocr"]["new"] == 2

    portal(monkeypatch, [row("Open Clinic", "OH", US(DAY(10)))],
           [row("Moved Clinic", "OH", US(DAY(400)), desc="The PHI involved names."),
            row("Closed Long Ago", "NY", "06/01/2012", desc="d")])
    rep = run(conn)
    assert ev(rep, "hhs_archive_collected")["passed"] is True
    assert ev(rep, "regulator_records_linked")["passed"] is True
    inc = q(conn, """select count(distinct s.incident_id) from breach_core.incident_sources s
                      where s.source_id = 'hhs_ocr' and s.source_record_id like 'Moved Clinic|%%'""")
    assert inc == [(1,)]
    assert q(conn, "select count(*) from breach_core.incidents") == [(3,)]
    ver = q(conn, """select r.version, r.record ? 'web_description', f.n_records
                       from breach_raw.source_records r join breach_raw.fetches f using (fetch_id)
                      where r.source_record_id like 'Moved Clinic|%%' order by version""")
    assert [v[:2] for v in ver] == [(1, False), (2, True)]
    assert ver[1][2] == 2           # the archive fetch (two rows), not the open one
    fetches = q(conn, """select r.source_record_id, f.n_records from breach_raw.source_records r
                           join breach_raw.fetches f using (fetch_id) where r.source_record_id like 'Closed%%'""")
    assert fetches[0][1] == 2


def test_dba_finds_the_organisation_a_state_filing_named(conn, monkeypatch):
    """A state AG filing names the trading name; HHS files 'Legal Name LLC d/b/a Trading Name'. Same
    organisation, the HHS filing a possible duplicate (counted once), and NOTHING written to alias_norms
    (that column feeds the country-blind leak-claim join). Mutant: aliases ignored -> two organisations."""
    with conn.cursor() as cur:
        r = resolve.Resolver(cur)
        org, how = r.org(name="Colorado Fertility Partners", country="US")
        r.incident(org_id=org, org_how=how, source_id="ca_ag", record_id="ca-1", event_date=None,
                   public_date=DAY(40))
        r.flush()
    conn.commit()
    portal(monkeypatch, [row("CFP Practice, LLC dba Colorado Fertility Partners", "CO", US(DAY(20)))],
           [row("Elsewhere Clinic", "CO", "01/01/2013", desc="d"), row("Another", "CO", "01/01/2014", desc="d")])
    run(conn)
    assert q(conn, "select count(*) from breach_core.organizations where cardinality(alias_norms) > 0") == [(0,)]
    pairs = q(conn, """select count(*), count(*) filter (where possible_duplicate_of is null)
                         from breach_core.incidents i join breach_core.organizations o using (org_id)
                        where o.norm_name = 'colorado fertility partners'""")
    assert pairs == [(2, 1)]


def _org(r, name, sector=None, country="US"):
    return r.org(name=name, country=country, sector=sector)


@pytest.mark.parametrize("existing, alias_name, found", [
    ([("Smile", None)], "Smile", False),                                         # one word
    ([("Smileworksdental", None)], "Smileworksdental", False),                   # one word, long
    ([("Oak Dental", None)], "Oak Dental", False),                                   # too short
    ([("Family Dental Care", None), ("Family Dental Care", "Health")], "Family Dental Care", False),  # not unique
    ([("Riverside Auto Group", "Retail")], "Riverside Auto Group", False),       # not health
    ([("Riverside Medical Group", "Health: Healthcare Provider")], "Riverside Medical Group", True),
    ([("Riverside Medical Group", None)], "Riverside Medical Group", True),
])
def test_alias_must_be_distinctive(conn, existing, alias_name, found):
    """Mutants: any of the four conditions dropped (word count, length, uniqueness, sector)."""
    with conn.cursor() as cur:
        r = resolve.Resolver(cur)
        ids = [_org(r, n, sec, country="US" if k == 0 else "GB")[0] for k, (n, sec) in enumerate(existing)]
        mine, how = r.org(name=f"Jane Roe PC dba {alias_name}", country="US", aliases=["Jane Roe PC", alias_name])
    assert (how == "alias" and mine == ids[0]) is found


def test_alias_never_takes_a_private_organisation(conn):
    with conn.cursor() as cur:
        r = resolve.Resolver(cur)
        oid, _ = _org(r, "Lakeshore Women Health")
        r.private_orgs.add(oid)
        mine, how = r.org(name="LWH LLC dba Lakeshore Women Health", country="US",
                          aliases=["LWH LLC", "Lakeshore Women Health"])
    assert mine != oid and how == "new"


@pytest.mark.parametrize("gap, dup", [(150, True), (200, False)])
def test_hhs_duplicate_window(conn, gap, dup):
    """HHS and a state AG hear of one breach on their own clocks (HHS_DUP_WINDOW = 180 days). Within it the
    HHS filing is a possible duplicate - counted once - and NEVER merged; past it, a separate breach.
    Mutant: the window back at 90 days (150 not linked), or a merge instead of a link."""
    with conn.cursor() as cur:
        r = resolve.Resolver(cur)
        org, how = r.org(name="Gap Test Hospital", country="US")
        first, _ = r.incident(org_id=org, org_how=how, source_id="ca_ag", record_id="ca-g", event_date=None,
                              public_date=date(2025, 1, 1))
        org2, how2 = r.org(name="Gap Test Hospital", country="US")
        second, m = r.incident(org_id=org2, org_how=how2, source_id="hhs_ocr", record_id="hhs-g", event_date=None,
                               public_date=date(2025, 1, 1) + timedelta(days=gap))
        r.flush()
    assert second != first and m == "new"
    got = q(conn, "select possible_duplicate_of from breach_core.incidents where incident_id = %s", second)
    assert (got[0][0] == first) is dup


@pytest.mark.parametrize("earlier_source", ["hhs_ocr", "news_hipaajournal", "hibp"])
def test_the_hhs_window_reaches_state_ag_rows_only(conn, earlier_source):
    """Two OCR cases 150 days apart are two cases; a press or index row 150 days earlier must not take an
    HHS filing out of the regulator series. Mutant: the source-of-target condition dropped."""
    with conn.cursor() as cur:
        r = resolve.Resolver(cur)
        org, how = _org(r, "Window Target Health")
        r.incident(org_id=org, org_how=how, source_id=earlier_source, record_id="x", event_date=None,
                   public_date=date(2025, 1, 1))
        second, _ = r.incident(org_id=org, org_how=how, source_id="hhs_ocr", record_id="h", event_date=None,
                               public_date=date(2025, 5, 31))
        r.flush()
    assert q(conn, "select possible_duplicate_of from breach_core.incidents where incident_id = %s", second) == [(None,)]


@pytest.mark.parametrize("earlier_source, dup", [("hhs_ocr", False), ("news_hipaajournal", False), ("hibp", False),
                                                  ("ca_ag", True)])
def test_inside_the_public_window_too_an_hhs_filing_waits_for_a_state_ag_row(conn, earlier_source, dup):
    """Owner 2026-12-20 (0215): 30 days apart, inside PUBLIC_WINDOW, an HHS filing is still a possible duplicate of a
    state-AG row only; a HIPAA Journal article about the filing must not take it out of the regulator series, and a
    press row filed AFTER it is the duplicate instead. Mutant: the hhs_ocr branch inside the window removed (the
    90-day name rule hides the filing behind the press row)."""
    with conn.cursor() as cur:
        r = resolve.Resolver(cur)
        org, how = _org(r, "Close Window Clinic")
        first, _ = r.incident(org_id=org, org_how=how, source_id=earlier_source, record_id="x", event_date=None,
                              public_date=date(2025, 1, 1))
        hhs, _ = r.incident(org_id=org, org_how=how, source_id="hhs_ocr", record_id="h", event_date=None,
                            public_date=date(2025, 1, 31))
        later, _ = r.incident(org_id=org, org_how=how, source_id="news_hipaajournal", record_id="later", event_date=None,
                              public_date=date(2025, 2, 10))
        r.flush()
    assert q(conn, "select possible_duplicate_of from breach_core.incidents where incident_id = %s", hhs) == [(first if dup else None,)]
    assert q(conn, "select possible_duplicate_of from breach_core.incidents where incident_id = %s", later)[0][0] is not None


def test_the_hhs_window_takes_the_nearest(conn):
    """Mutant: the oldest candidate (first in date order) kept."""
    with conn.cursor() as cur:
        r = resolve.Resolver(cur)
        org, how = _org(r, "Nearest Pick Hospital")
        r.incident(org_id=org, org_how=how, source_id="ca_ag", record_id="far", event_date=None,
                   public_date=date(2025, 1, 1))
        near, _ = r.incident(org_id=org, org_how=how, source_id="wa_ag", record_id="near", event_date=None,
                             public_date=date(2025, 3, 1))
        hhs, _ = r.incident(org_id=org, org_how=how, source_id="hhs_ocr", record_id="h", event_date=None,
                            public_date=date(2025, 6, 20))
        r.flush()
    assert q(conn, "select possible_duplicate_of from breach_core.incidents where incident_id = %s", hhs) == [(near,)]


def test_deferred_or_failed_archive_is_due_next_hour(conn, monkeypatch):
    """CADENCE_H is 24 h for HHS; a run that deferred rows or missed the archive leaves the source due.
    Mutant: watermark not passed to mark_source, or due() ignoring it."""
    portal(monkeypatch, [row("Due One", "OH", US(DAY(3)))],
           [row("Old One", "NY", "01/01/2010", desc="d"), row("Mid One", "NY", "01/01/2018", desc="d")])
    run(conn, max_apply=2)
    with conn.cursor() as cur:
        assert brun.due(cur, "hhs_ocr", force=False)
    run(conn, max_apply=2)
    with conn.cursor() as cur:
        assert not brun.due(cur, "hhs_ocr", force=False)
    portal(monkeypatch, [row("Due One", "OH", US(DAY(3)))], [], archive_status=503)
    rep = run(conn)
    e = ev(rep, "hhs_archive_collected")
    assert e["passed"] is False and e["severity"].lower() == "warn"
    with conn.cursor() as cur:
        assert brun.due(cur, "hhs_ocr", force=False)


def test_the_window_is_hhs_only(conn):
    """A state filing 150 days from another keeps the 90-day rule. Mutant: window applied to every source."""
    with conn.cursor() as cur:
        r = resolve.Resolver(cur)
        org, how = r.org(name="Other Window Co", country="US")
        r.incident(org_id=org, org_how=how, source_id="ca_ag", record_id="a", event_date=None, public_date=date(2025, 1, 1))
        second, _ = r.incident(org_id=org, org_how=how, source_id="wa_ag", record_id="b", event_date=None,
                               public_date=date(2025, 5, 31))
        r.flush()
    assert q(conn, "select possible_duplicate_of from breach_core.incidents where incident_id = %s", second) == [(None,)]


def test_regulator_records_linked_fails_on_a_stored_unapplied_record(conn, monkeypatch):
    """Proved by mutating the DATA: a raw record with no incident_sources row."""
    portal(monkeypatch, [row("Linked Clinic", "OH", US(DAY(5)))],
           [row("A", "NY", "01/01/2013", desc="d"), row("B", "NY", "01/01/2014", desc="d")])
    run(conn)
    with conn.cursor() as cur:
        assert evals.regulator_records_linked(cur).passed
        cur.execute("delete from breach_core.incident_sources where source_record_id like 'Linked Clinic|%%'")
        r = evals.regulator_records_linked(cur)
    assert not r.passed and r.detail == {"hhs_ocr": 1}
    conn.rollback()


def test_first_fill_takes_newest_first(conn, monkeypatch):
    """max_apply caps a run; the newest filings land first so the recent years complete before 2009.
    Mutant: hhs_merge sorted oldest first."""
    portal(monkeypatch, [row("New One", "OH", US(DAY(3)))],
           [row("Old One", "NY", "01/01/2010", desc="d"), row("Mid One", "NY", "01/01/2018", desc="d")])
    rep = run(conn, max_apply=2)
    assert rep["sources"]["hhs_ocr"]["deferred"] == 1
    held = {r[0].split("|")[0] for r in q(conn, "select source_record_id from breach_raw.source_records")}
    assert held == {"New One", "Mid One"}
