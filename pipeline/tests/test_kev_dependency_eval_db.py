"""observer_dependencies_applied asks what the rebuild asks (2026-12-19).

KEVIntel is discounted where CISA LIVE-lists the same vulnerability (0027). On 2026-12-19
CISA withdrew CVE-2026-80325 and -80326; the rebuild correctly stopped discounting
KEVIntel there, while the eval still read canonical_sources (which keeps withdrawn
assertions for provenance), called the discount "missed", and turned KEV red for three
runs on correct data.

Runs only when KEV_TEST_DATABASE_URL points at a THROWAWAY migrated database (CI's service
container). Everything happens in one transaction that is rolled back. Synthetic data only.
"""

from __future__ import annotations

import os

import psycopg
import pytest

from zdc_kev.evals import check_observer_dependencies_applied

DSN = os.environ.get("KEV_TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DSN, reason="needs KEV_TEST_DATABASE_URL")


@pytest.fixture
def conn():
    with psycopg.connect(DSN) as c:
        yield c
        c.rollback()


def _seed(cur, *, cisa_withdrawn: bool) -> None:
    cur.execute("insert into raw.pipeline_runs (pipeline, mode, trigger) values ('test-dep', 'full', 'test') "
                "returning run_id")
    run_id = cur.fetchone()[0]
    cur.execute("""insert into raw.source_fetches (run_id, source_id, url, request_mode, ok, http_status)
                   values (%s, 'cisa', 'https://example.invalid/dep.json', 'full', true, 200)
                   returning fetch_id""", (run_id,))
    fetch_id = cur.fetchone()[0]
    cur.execute("""insert into core.observer_dependencies (dependent_observer, dominant_observer, basis, measured_at)
                   values ('kevintel', 'cisa', 'test', date '2030-01-01') on conflict do nothing""")
    rows = [  # (source, upstream, entry id, vuln)
        ("cisa", "cisa", "DEP-1", "TEST-DEP-1"),
        ("circl", "kevintel", "DEP-1#0", "TEST-DEP-1"),
        ("vulncheck", "vulncheck", "DEP-1#v", "TEST-DEP-1"),
    ]
    for source, upstream, entry, vuln in rows:
        cur.execute(
            """insert into core.kev_entries
                   (source_id, upstream_source, source_entry_id, vuln_id, vuln_id_type, exploited,
                    signal, date_added, withdrawn_at, raw, content_hash, first_fetch_id, last_fetch_id)
               values (%s, %s, %s, %s, 'other', true, 'unspecified', date '2030-01-10', %s,
                       '{}'::jsonb, md5(%s), %s, %s)""",
            (source, upstream, entry, vuln,
             "2030-02-01T00:00:00+00:00" if (cisa_withdrawn and source == "cisa") else None,
             entry + source, fetch_id, fetch_id))
    cur.execute("select derived.rebuild_kev_consolidated('test', date '2030-12-31')")


def _row(cur):
    cur.execute("select canonical_sources, discounted_sources from derived.kev_consolidated "
                "where vuln_id = 'TEST-DEP-1'")
    return cur.fetchone()


@needs_db
@pytest.mark.parametrize("cisa_withdrawn", [False, True])
def test_the_eval_passes_on_what_the_rebuild_produces(conn, cisa_withdrawn):
    with conn.cursor() as cur:
        _seed(cur, cisa_withdrawn=cisa_withdrawn)
        canonical, discounted = _row(cur)
        assert "cisa" in canonical                       # provenance kept either way
        assert ("kevintel" in discounted) is (not cisa_withdrawn)
    result = check_observer_dependencies_applied(conn)
    assert result.passed, result.summary


@needs_db
def test_a_missed_discount_still_fails(conn):
    with conn.cursor() as cur:
        _seed(cur, cisa_withdrawn=False)
        cur.execute("update derived.kev_consolidated set discounted_sources = '{}', "
                    "independent_source_count = independent_source_count + 1 "
                    "where vuln_id = 'TEST-DEP-1'")
    result = check_observer_dependencies_applied(conn)
    assert not result.passed and result.detail["missed"] >= 1


@needs_db
def test_a_discount_after_the_withdrawal_still_fails(conn):
    with conn.cursor() as cur:
        _seed(cur, cisa_withdrawn=True)
        cur.execute("update derived.kev_consolidated set discounted_sources = '{kevintel}', "
                    "independent_source_count = independent_source_count - 1 "
                    "where vuln_id = 'TEST-DEP-1'")
    result = check_observer_dependencies_applied(conn)
    assert not result.passed and result.detail["over_applied"] >= 1
