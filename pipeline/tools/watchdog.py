"""Fail loudly when a pipeline stops running at all.

Every other freshness check in this project runs INSIDE the pipeline it watches, so a
pipeline that stops firing runs no check and reports nothing. The only signal was a human
opening the Actions tab. That is v1's silent-collector death moved up a level — from a
source to a whole workflow.

Three decisions worth keeping:

  IT IS ITS OWN WORKFLOW, not an eval inside enrich. An eval there would turn enrich red
  because PATCH is late, and a pipeline going red for another's absence is the
  alert-fatigue pattern that let the observation pipeline sit red for four days.

  IT MEASURES THE LAST *SUCCESSFUL* RUN, not the last attempt. A pipeline failing every
  run on schedule is still silent about its data — that is exactly what obs and enrich
  did for two days — and a watchdog satisfied by an attempt would have said nothing.

  IT READS ITS EXPECTATIONS FROM THE DATABASE (core.pipeline_expectations, 0069), so the
  thresholds are data with a recorded calibration rather than constants here. A pipeline
  nobody registered is reported as UNREGISTERED rather than ignored: an unwatched
  pipeline is the failure this exists to prevent, so silence about one is not acceptable.

Usage:
    python -m tools.watchdog            report; exit 1 if any pipeline is overdue
    python -m tools.watchdog --json     same, machine-readable
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import psycopg

#: Pipelines that write a run row. Anything here without a row in
#: core.pipeline_expectations is reported, never silently skipped.
KNOWN_RUNS_TABLES = ("raw.pipeline_runs", "obs_raw.pipeline_runs")


def collect(conn) -> list[dict]:
    with conn.cursor() as cur:
        cur.execute("""select pipeline, display_name, runs_table, workflow, cron,
                              max_silence_hours, monitor_from, enabled
                         from core.pipeline_expectations order by pipeline""")
        expectations = cur.fetchall()

        # One query per distinct table, not one per pipeline: the set is tiny and fixed,
        # and this keeps the last-OK lookup identical for every pipeline in a table.
        last_ok: dict[str, object] = {}
        for table in KNOWN_RUNS_TABLES:
            cur.execute(f"""select pipeline, max(started_at) filter (where ok),
                                   max(started_at)
                              from {table} group by pipeline""")   # noqa: S608 — fixed set
            for name, ok_at, any_at in cur.fetchall():
                last_ok[f"{table}:{name}"] = (ok_at, any_at)

        # 0195: some pipelines count only the modes that collect (netthreat: 'full'; a score-only
        # re-run fetches nothing and must not reset the clock). Same rule as public.pipeline_health.
        cur.execute("""select exists (select 1 from information_schema.columns where table_schema = 'core'
                          and table_name = 'pipeline_expectations' and column_name = 'counted_modes')""")
        has_counted = bool(cur.fetchone()[0])          # a database before 0195 counts every mode
        if has_counted:
            cur.execute("""select pipeline, runs_table, counted_modes from core.pipeline_expectations
                            where counted_modes is not null""")
        for name, table, modes in (cur.fetchall() if has_counted else []):
            if table not in KNOWN_RUNS_TABLES:
                continue
            cur.execute(f"""select max(started_at) filter (where ok and mode = any(%s))
                              from {table} where pipeline = %s""", (list(modes), name))   # noqa: S608
            ok_at = cur.fetchone()[0]
            any_at = last_ok.get(f"{table}:{name}", (None, None))[1]
            last_ok[f"{table}:{name}"] = (ok_at, any_at)

        cur.execute("select now()")
        now = cur.fetchone()[0]

    rows = []
    registered = set()
    for (pipeline, display, table, workflow, cron,
         max_hours, monitor_from, enabled) in expectations:
        registered.add(f"{table}:{pipeline}")
        ok_at, any_at = last_ok.get(f"{table}:{pipeline}", (None, None))
        silent_h = None if ok_at is None else (now - ok_at).total_seconds() / 3600
        # Not yet due: registered so recently that even a healthy pipeline need not have
        # run. Distinguished from OK so the report never claims evidence it lacks.
        in_grace = (now - monitor_from).total_seconds() / 3600 < max_hours
        if not enabled:
            state = "DISABLED"
        elif ok_at is None:
            state = "PENDING" if in_grace else "NEVER RAN"
        elif silent_h > max_hours:
            state = "OVERDUE"
        else:
            state = "OK"
        rows.append({
            "pipeline": pipeline, "display_name": display, "workflow": workflow,
            "cron": cron, "state": state, "max_silence_hours": max_hours,
            "hours_since_ok": None if silent_h is None else round(silent_h, 1),
            "last_ok": ok_at.isoformat() if ok_at else None,
            "last_attempt": any_at.isoformat() if any_at else None,
            "failing_since_last_ok": bool(ok_at and any_at and any_at > ok_at),
        })

    for key in sorted(set(last_ok) - registered):
        table, name = key.split(":", 1)
        ok_at, any_at = last_ok[key]
        rows.append({
            "pipeline": name, "display_name": f"{name} (in {table})", "workflow": None,
            "cron": None, "state": "UNREGISTERED", "max_silence_hours": None,
            "hours_since_ok": None, "last_ok": ok_at.isoformat() if ok_at else None,
            "last_attempt": any_at.isoformat() if any_at else None,
            "failing_since_last_ok": bool(ok_at and any_at and any_at > ok_at),
        })
    return rows


def render(rows: list[dict]) -> str:
    width = max((len(r["pipeline"]) for r in rows), default=8)
    out = []
    for r in sorted(rows, key=lambda r: (r["state"] == "OK", r["pipeline"])):
        since = "never" if r["hours_since_ok"] is None else f"{r['hours_since_ok']}h ago"
        limit = "" if r["max_silence_hours"] is None else f" (limit {r['max_silence_hours']}h)"
        note = "  [failing since]" if r["failing_since_last_ok"] else ""
        out.append(f"  {r['state']:<12} {r['pipeline']:<{width}}  last ok {since}{limit}{note}")
    return "\n".join(out)


#: Database size (READINESS D, 2026-10-21). ONE database serves staging and production; at 5.7 GB in October 2026,
#: mostly raw.payloads, a plan's disk limit is the slow failure no pipeline sees. Thresholds are environment knobs.
#: 2026-12-20: disk raised by the owner from 12 GB to 20 GB (Supabase Pro, gp3; autoscale adds 1.5x at 90%, read-only
#: at 95%). Warn at 12 GB, fail at 15 GB: room for months of ~1 GB/month growth before the disk itself is at risk.
DB_WARN_GB = float(os.environ.get("WATCHDOG_DB_WARN_GB", "12"))
DB_FAIL_GB = float(os.environ.get("WATCHDOG_DB_FAIL_GB", "15"))


def size_state(size_bytes: int, warn_gb: float = DB_WARN_GB, fail_gb: float = DB_FAIL_GB) -> str:
    gb = size_bytes / 1e9
    return "TOO LARGE" if gb >= fail_gb else "LARGE" if gb >= warn_gb else "OK"


def db_size(conn) -> int:
    with conn.cursor() as cur:
        cur.execute("set statement_timeout = '60s'")
        cur.execute("select pg_database_size(current_database())")
        return int(cur.fetchone()[0])


#: CHART FRESHNESS (owner, 2026-12-27: every chart must stay current). A pipeline can pass while the table behind a chart
#: stands still: the About page's overlap grid was 11 weeks old with every run green. So the newest data point of each
#: chart is checked too. (chart, query for its newest date, most days it may be old, does a stale one fail the run).
#: Limits allow for the period the chart waits to close: a weekly chart shows the last FULL week.
CHARTS = [
    ("KEV listings", "select max(first_kev_date) from derived.kev_consolidated", 7, True),
    ("CVE / KEV weekly", "select max(week_start) from derived.corpus_weekly", 16, True),
    ("Scanning, daily", "select max(observed_on) from derived.cve_scanning_daily", 7, True),
    ("Scanning by age", "select max(obs_window_end) from derived.scan_age_mix_combined", 40, True),
    ("Pressure index", "select max(period_end) from derived.pressure_index", 45, True),
    ("Patch window", "select max(period_end) from derived.patch_window_cohorts", 45, True),
    ("Patch scorecard", "select max(month) from derived.patch_prioritisation", 75, True),
    ("Technology", "select max(censored_at) from derived.technology_cohorts", 4, True),
    ("Source overlap", "select max(censored_at) from derived.source_overlap", 4, True),
    ("Breach list", "select max(seen_date) from public.breach_victims", 4, True),
    ("Breach running total", "select max(r2_built_at)::date from breach_core.r2_victims_shadow", 10, True),
    ("Threat atlas", "select max(week_start) from net_derived.fits_v2", 17, True),
    ("Agentic C2", "select max(day) from aof_derived.network_day", 4, True),
    # Shadowserver's dashboard refuses GitHub's runners most weeks; the atlas shows and dates the last good week.
    ("Threat atlas, countries", "select max(f.week_start) from net_raw.country_counts c join net_raw.fetches f "
                                "using (fetch_id)", 17, False),
]


def chart_state(newest, today, max_days: int, blocking: bool = True) -> str:
    if newest is not None and (today - newest).days <= max_days:
        return "OK"
    return ("NO DATA" if newest is None else "STALE") if blocking else "OLD"


def chart_freshness(conn, charts=None) -> list[dict]:
    """The newest data point behind each chart. A query that fails is a finding, not a crash of the report."""
    out = []
    for chart, sql, max_days, blocking in (CHARTS if charts is None else charts):
        newest, error = None, None
        try:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute("set local statement_timeout = '60s'")
                cur.execute(sql)
                newest = cur.fetchone()[0]
                cur.execute("select current_date")
                today = cur.fetchone()[0]
            state = chart_state(newest, today, max_days, blocking)
        except psycopg.Error as e:
            state, error = "UNREADABLE", type(e).__name__
        out.append({"chart": chart, "state": state, "newest": newest.isoformat() if newest else None,
                    "max_days": max_days, "error": error})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    dsn = os.environ.get("DATABASE_URL")
    if not dsn:
        print("DATABASE_URL is not set", file=sys.stderr)
        return 2

    with psycopg.connect(dsn, connect_timeout=60) as conn:
        rows = collect(conn)
        size = db_size(conn)
        charts = chart_freshness(conn)
    size_st = size_state(size)

    bad = [r for r in rows if r["state"] in ("OVERDUE", "NEVER RAN", "UNREGISTERED")]
    stale = [c for c in charts if c["state"] not in ("OK", "OLD")]
    if args.json:
        print(json.dumps({"ok": not bad and not stale and size_st != "TOO LARGE", "pipelines": rows, "charts": charts,
                          "database": {"bytes": size, "state": size_st}}, indent=2))
    else:
        print(render(rows))
        print()
        if bad:
            for r in bad:
                print(f"{r['state']}: {r['display_name']} — {r['workflow'] or 'no workflow'}")
            print(f"\nRESULT: {len(bad)} pipeline(s) not running as expected")
        else:
            print(f"RESULT: OK — {len(rows)} pipeline(s) within their expected cadence")
        print()
        for c in sorted(charts, key=lambda c: c["state"] == "OK"):
            print(f"  {c['state']:<12} {c['chart']:<24} newest {c['newest'] or c['error'] or 'none'} (limit {c['max_days']}d)")
        behind = [c for c in charts if c["state"] != "OK"]
        print(f"CHARTS: {len(charts) - len(behind)} of {len(charts)} current"
              + (f"; behind: {', '.join(c['chart'] for c in behind)}" if behind else ""))
        print(f"DATABASE: {size / 1e9:.2f} GB — {size_st} (warn {DB_WARN_GB} GB, fail {DB_FAIL_GB} GB)")
    return 1 if bad or stale or size_st == "TOO LARGE" else 0


if __name__ == "__main__":
    raise SystemExit(main())
