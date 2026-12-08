"""A KEV catalogue row that says "not exploited" is not a listing (2026-12-08).

CIRCL keeps an entry after its origin drops it and marks it in the entry itself:
status.exploited = false, status_reason = 'withdrawn'. The upsert stored exploited = false
but reset withdrawn_at to null, and consolidation reads only withdrawn_at, so the retraction
was counted as a listing. GHSA-G35W-6R6V-H4R7 then blocked every enrich run from 2026-11-30.

Runs only when KEV_TEST_DATABASE_URL points at a THROWAWAY migrated database (CI's service
container). Everything happens in one transaction that is rolled back. Synthetic data only.
"""

from __future__ import annotations

import os
import pathlib
from datetime import date

import psycopg
import pytest

from zdc_kev import db

DSN = os.environ.get("KEV_TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="needs KEV_TEST_DATABASE_URL")


@pytest.fixture
def conn():
    with psycopg.connect(DSN) as c:
        yield c
        c.rollback()


def _seed(cur) -> None:
    cur.execute("insert into raw.pipeline_runs (pipeline, mode, trigger) values ('test-wd', 'full', 'test') "
                "returning run_id")
    run_id = cur.fetchone()[0]
    cur.execute("""insert into raw.source_fetches (run_id, source_id, url, request_mode, ok, http_status)
                   values (%s, 'circl', 'https://example.invalid/wd.ndjson', 'full', true, 200)
                   returning fetch_id""", (run_id,))
    fetch_id = cur.fetchone()[0]
    withdrawn = ('{"status": {"exploited": false, "status_reason": "withdrawn", '
                 '"status_updated_at": "2030-01-11T09:00:00+00:00"}}')
    rows = [
        # (source, upstream, entry id, vuln, exploited, raw payload)
        ("circl", "kevintel", "WD-1#0", "TEST-WD-1", False, withdrawn),   # sole assertion, retracted by its source
        ("circl", "kevintel", "WD-2#0", "TEST-WD-2", False, withdrawn),   # retracted here ...
        ("cisa", "cisa", "WD-2", "TEST-WD-2", True, "{}"),                # ... but another catalogue still lists it
        ("circl", "kevintel", "WD-3#0", "TEST-WD-3", True, "{}"),         # a live listing: must not be touched
        # review of #214: the rule is scoped to what has been observed
        ("circl", "kevintel", "WD-4#0", "TEST-WD-4", False, '{"status": {"exploited": false}}'),  # no withdrawn reason
        ("euvd", "euvd", "WD-5", "TEST-WD-5", False, withdrawn),          # another source's false is not a retraction
    ]
    for source, upstream, entry, vuln, exploited, payload in rows:
        cur.execute(
            """insert into core.kev_entries
                   (source_id, upstream_source, source_entry_id, vuln_id, vuln_id_type, exploited,
                    signal, date_added, raw, content_hash, first_fetch_id, last_fetch_id)
               values (%s, %s, %s, %s, 'other', %s, 'unspecified', date '2030-01-10',
                       %s::jsonb, md5(%s), %s, %s)""",
            (source, upstream, entry, vuln, exploited, payload, entry + source, fetch_id, fetch_id))


def _consolidated(cur) -> dict[str, str]:
    """Live listings only. A fully withdrawn vulnerability stays in kev_consolidated with
    all_withdrawn = true (every chart and the cohort tables filter on it), so that flag, not
    the row's absence, is what "no longer a listing" means."""
    cur.execute("select derived.rebuild_kev_consolidated('test', date '2030-12-31')")
    cur.execute("select vuln_id, first_kev_source from derived.kev_consolidated "
                "where vuln_id like 'TEST-WD-%' and not all_withdrawn")
    return dict(cur.fetchall())


@needs_db
def test_a_retraction_by_its_own_source_is_not_a_listing(conn):
    with conn.cursor() as cur:
        _seed(cur)
        before = _consolidated(cur)
        assert set(before) == {"TEST-WD-1", "TEST-WD-2", "TEST-WD-3", "TEST-WD-4", "TEST-WD-5"}   # the defect, reproduced

        assert db.apply_source_declared_withdrawals(conn) == 2
        after = _consolidated(cur)
        assert "TEST-WD-1" not in after                  # its only assertion was retracted
        assert after.get("TEST-WD-2") == "cisa"          # the other catalogue's listing stands
        assert "TEST-WD-3" in after                      # a live listing is untouched
        assert "TEST-WD-4" in after                      # no explicit withdrawn reason: left alone
        assert "TEST-WD-5" in after                      # only CIRCL's retraction is acted on
        cur.execute("select withdrawn_at from core.kev_entries where source_entry_id = 'WD-1#0'")
        assert str(cur.fetchone()[0].date()) == "2030-01-11"   # dated by the source, not by the run


@needs_db
def test_it_holds_after_the_upsert_resets_withdrawn_at(conn):
    """The upsert sets withdrawn_at = null on everything a full dump still carries, so the
    withdrawal must be re-applied on every run, not once."""
    with conn.cursor() as cur:
        _seed(cur)
        db.apply_source_declared_withdrawals(conn)
        cur.execute("update core.kev_entries set withdrawn_at = null where vuln_id like 'TEST-WD-%'")
        assert db.apply_source_declared_withdrawals(conn) == 2
        assert db.apply_source_declared_withdrawals(conn) == 0   # idempotent within a run
        assert "TEST-WD-1" not in _consolidated(cur)


def test_the_kev_run_applies_it_before_consolidating():
    """Wired between the recorded withdrawals and the rebuild; anywhere later and the
    published table would carry the retraction for a whole run."""
    src = (pathlib.Path(__file__).resolve().parents[1] / "zdc_kev" / "run.py").read_text()
    call = src.find("db.apply_source_declared_withdrawals(conn)")
    assert call != -1
    assert src.find("db.apply_assertion_withdrawals(conn)") < call < src.find("db.rebuild_consolidated(")
