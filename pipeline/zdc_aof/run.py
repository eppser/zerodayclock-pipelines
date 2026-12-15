"""Agentic C2 pipeline: internet-exposed consoles of agentic offensive frameworks, daily.

    python -m zdc_aof.run                       # both sources, then the gate
    python -m zdc_aof.run --dry-run             # fetch, parse and check; write nothing
    python -m zdc_aof.run --sources shodan      # one source (the run then reports only its checks)

TWO SOURCES, ONE RUN, THREE COMMITS. Shodan, then offensive.agency, each committing on its own so
one failing never discards the other's day; then, if both passed, the two de-duplicated by
address (source 'combined'). The run is `ok` only if both pass: the watchdog reads the last
successful run, so either source dying turns the pipeline overdue.

COUNTED PER ADDRESS, DECOYS REMOVED (owner decision 2026-12-14, migration 0210). Shodan goes first
because it finds the decoys: an address on which Shodan tags a matched service as a honeypot, or
that carries more matched services than `max_services_per_ip`, is left out of every count,
offensive.agency's included. Addresses are stored in aof_private.hosts and nowhere else.

NOTHING BUT THE REQUEST LOG IS WRITTEN FROM A SOURCE THAT FAILED ITS OWN CHECKS. A short host
list or a framework with an unanswered rule would otherwise be stored as a fall in consoles, and
an answer that suddenly lists no detection rules would retire every rule we hold. So frameworks,
rules and counts are held in memory and written in one transaction after the source's checks
pass. The requests themselves are recorded in aof_raw as they are made, each in its own commit,
so a crash halfway leaves the record of what was asked and answered.

EACH SOURCE KEEPS ITS OWN DAY. offensive.agency's rows are filed under the day its data runs to
(`ref_day`), so a stale source re-writes the same day and never mints a new one. Shodan's are
filed under the UTC date of this run.

WHERE A NETWORK IS REGISTERED comes from the five RIR delegation files, read once per run with
the offensive.agency collection (source 'rir'). It labels networks; it is not a count, so a
registry that fails warns and the networks it covers keep the country they had.

THE LOG AND THE REPORT ARE PUBLIC. They carry per-framework totals and check results. No
address, no network, no network name. Shodan count bodies now name addresses (the ip facet), so
`store_fetch` withholds them like offensive.agency's host pages.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from collections import Counter
from datetime import date, datetime, timezone

import re

import psycopg

from zdc_kev import db as runs_db

from . import db, evals, models
from .client import Http, OffensiveAgency, Shodan, redact, register_secret
from .evals import Facts

PIPELINE = "aof"
log = logging.getLogger("zdc_aof")

#: offensive.agency answers kept verbatim besides status, the framework list and each
#: framework's profile. None of them carries an address (measured 2026-11-25); `store_fetch`
#: checks every body regardless.
OA_KEPT = ("timeline", "stats", "clusters", "c2", "map", "facets")
OA_HOST_PAGE = 5000
OA_MAX_HOST_PAGES = 40           # 200,000 addresses: far above today's ~5,600, and a stop for a looping `next`
OA_INTERVAL = 0.5
#: Time budget per source, counted from that source's own first request (client.Http). All four
#: (420 + 240 + SHODAN + ROUTING) stay under the ingest job's limit (aof-pipeline.yml), so the run
#: always reaches the point where it records how it ended.
SOURCE_BUDGET_SECONDS = 420
#: Shodan resolves every rule to addresses (one ip-facet request per rule, one for its honeypot
#: part, more where a rule holds over 1,000 addresses): measured 2026-12-14, see the ADR.
SHODAN_BUDGET_SECONDS = 600
#: CAIDA's prefix-to-AS file (~3 MB) for the network of each Shodan address.
ROUTING_BUDGET_SECONDS = 180
#: The five registry files together: about 40 MB, normally under a minute.
REGISTRY_BUDGET_SECONDS = 240


def safe_error(exc: BaseException) -> str:
    """An exception as it may appear in a public log, a run row and the report. A database error
    is reduced to its class and SQLSTATE: psycopg appends the failing row, which here can hold a
    network and its name. Everything else loses any credential and any address it quotes."""
    if isinstance(exc, psycopg.Error):
        return f"{type(exc).__name__} (SQLSTATE {getattr(exc, 'sqlstate', None) or 'unknown'})"
    return db.scrub(redact(f"{type(exc).__name__}: {exc}"))[:300]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="zdc-aof")
    ap.add_argument("--sources", default="offensive_agency,shodan")
    ap.add_argument("--trigger", default=os.environ.get("GITHUB_EVENT_NAME", "manual"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    sources = tuple(s.strip() for s in args.sources.split(",") if s.strip())
    if not sources or set(sources) - {db.OA, db.SHODAN}:
        log.error("--sources takes offensive_agency and/or shodan")
        return 2
    try:
        cfg = models.load_config()
    except models.ConfigError as e:
        log.error("%s", e)
        return 2
    shodan = None
    if db.SHODAN in sources:
        try:
            shodan = Shodan(Http(cfg.min_interval_seconds, deadline_seconds=SHODAN_BUDGET_SECONDS),
                            os.environ.get("SHODAN_API_KEY", ""))
        except ValueError as e:
            log.error("%s", e)
            return 2
    oa = OffensiveAgency(Http(OA_INTERVAL, deadline_seconds=SOURCE_BUDGET_SECONDS)) if db.OA in sources else None
    # One attempt per URL: the retry is the mirror (see models.REGISTRY_URLS).
    registries = Http(0.0, timeout=90, retries=1, deadline_seconds=REGISTRY_BUDGET_SECONDS) if oa else None
    routing = Http(0.0, timeout=120, retries=2, deadline_seconds=ROUTING_BUDGET_SECONDS) if shodan else None
    conn = None if args.dry_run else psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=60)
    return run(oa, shodan, cfg, conn, trigger=args.trigger, report_path=args.report,
               secrets=(os.environ.get("SHODAN_API_KEY", ""),), registries=registries, routing=routing)


def run(oa, shodan, cfg: models.Config, conn, *, trigger: str = "manual", report_path: str | None = None,
        today: date | None = None, secrets: tuple[str, ...] = (), registries: Http | None = None,
        routing: Http | None = None) -> int:
    t_start = time.monotonic()
    today = today or datetime.now(timezone.utc).date()
    for secret in secrets:
        register_secret(secret)          # redaction must not depend on which client was built
    sources = tuple(s for s, c in ((db.OA, oa), (db.SHODAN, shodan)) if c is not None)
    facts = Facts(today=today, secrets=tuple(s for s in secrets if s))
    report: dict = {"pipeline": PIPELINE, "started_at": datetime.now(timezone.utc).isoformat(),
                    "today": str(today), "sources": list(sources), "config_sha256": cfg.sha256}
    run_id = None
    try:
        if conn:
            run_id = runs_db.start_run(conn, PIPELINE, "full", trigger, os.environ.get("GITHUB_SHA"))
            conn.commit()
        # Shodan first: it finds the decoys that offensive.agency's counts leave out.
        for name, collect, client in ((db.SHODAN, collect_shodan, shodan), (db.OA, collect_offensive_agency, oa)):
            if client is None:
                continue
            try:
                extra = {"registries": registries} if name == db.OA else {"routing": routing}
                report[name] = collect(client, cfg, conn, run_id, facts, **extra)
                if conn:
                    conn.commit()
            except Exception as exc:  # noqa: BLE001 - one source must not take the other down
                msg = safe_error(exc)
                if conn:
                    conn.rollback()      # frameworks, rules and counts of this source: all or nothing
                log.error("%s failed: %s", name, msg)
                report[name] = {"error": msg}
                if name == db.OA:
                    facts.oa_errors["status"] = msg
                    facts.oa_status_before = facts.oa_status_after = None
                else:
                    facts.sh_info_status, facts.sh_plan = 0, None

        # ---- every source, de-duplicated by address: only when EVERY source stored this run. A
        # union missing one source would read as a fall; a run of a subset (--sources) stores none.
        if set(facts.host_sets) == set(db.ADDRESS_SOURCES):
            report[db.COMBINED] = store_combined(conn, run_id, facts)
        else:
            report[db.COMBINED] = {"not_stored_because": "sources not stored this run: "
                                   + ", ".join(sorted(set(db.ADDRESS_SOURCES) - set(facts.host_sets)))}
            if conn:
                conn.commit()

        if conn:
            newest = max([d for d in (report.get(db.OA, {}).get("stored_day"),
                                      report.get(db.SHODAN, {}).get("stored_day")) if d] or [None],
                         default=None)
            if newest:
                report["network_days_pruned"] = db.prune_network_days(conn, date.fromisoformat(newest))
                report["hosts_pruned"] = db.prune_hosts(conn, date.fromisoformat(newest))
            conn.commit()
            facts.schema_bytes = db.stored_bytes(conn)

        results = evals.evaluate(facts, sources=sources, persisted=conn is not None)
        report["seconds"] = round(time.monotonic() - t_start, 1)
        report["checks"] = [_check(r) for r in results]
        if conn:
            report["stored"] = {**db.summary(conn), "hosts": db.host_totals(conn)}
        facts.report_text = json.dumps(report, default=str)
        for c in evals.REPORT_CHECKS:
            r = c(facts)
            results.append(r)
            report["checks"].append(_check(r))
        blocking = [r for r in results if r.blocking]
        report["ok"] = not blocking

        if conn:
            runs_db.finish_run(
                conn, run_id, ok=report["ok"],
                error=None if report["ok"] else "; ".join(r.name for r in blocking),
                sources_attempted=len(sources),
                sources_ok=sum(1 for s in sources if report.get(s, {}).get("stored_day")),
                entries_seen=facts.computed_rows, entries_inserted=facts.stored_rows,
                notes={"config_sha256": cfg.sha256, "method_version": db.METHOD_VERSION,
                       "days": {s: report.get(s, {}).get("stored_day") for s in sources},
                       "seconds": report["seconds"]})
            conn.commit()
    except Exception as exc:  # noqa: BLE001
        msg = safe_error(exc)
        log.error("run failed: %s", msg)
        try:
            # A run row that stops at started_at is as invisible to the watchdog as no row.
            if conn and run_id:
                conn.rollback()
                runs_db.finish_run(conn, run_id, ok=False, error=msg)
                conn.commit()
        except Exception as again:  # noqa: BLE001 - a dead connection: say so, do not mask the first error
            log.error("could not record the failed run: %s", safe_error(again))
        report.update({"ok": False, "error": msg})
        _write(report_path, report)
        return 1
    finally:
        if conn:
            conn.close()

    for r in results:
        log.info("[%s] %-5s %s: %s", "PASS" if r.passed else "FAIL", r.severity, r.name, r.summary)
    _write(report_path, report)
    return 0 if report["ok"] else 1


def _check(r) -> dict:
    return {"name": r.name, "severity": r.severity, "passed": r.passed, "summary": r.summary, **r.detail}


def _store(conn, *a, **k) -> None:
    """Record one request and commit it. Nothing else is written until a source's checks have
    passed, so this commit carries the request row alone."""
    if conn:
        db.store_fetch(conn, *a, **k)
        conn.commit()


# ---- offensive.agency ----------------------------------------------------------

def collect_offensive_agency(oa: OffensiveAgency, cfg: models.Config, conn, run_id, facts: Facts,
                             registries: Http | None = None) -> dict:
    out: dict = {}

    def fetch(endpoint: str, path: str, day: date, *, keep: bool = True, **params):
        """One request, recorded. Returns (meta, data), or None with the error noted."""
        r = oa.get(path, **params)
        facts.oa_requests += 1
        env = models.envelope(r.body) if r.error is None else None
        err = r.error or (None if env else "the answer is not the documented {meta, data} envelope")
        count = len(env[1]) if env and isinstance(env[1], list) else None
        if err:
            facts.oa_errors[endpoint] = err
        elif keep and conn and db.carries_addresses(r.body):
            facts.oa_withheld_unexpected.append(endpoint)
        _store(conn, run_id, db.OA, endpoint, day, r, record_count=count, error=err, keep_body=keep)
        return env

    # ---- 1. status: the day everything else is filed under
    env = fetch("status", "status", facts.today)
    st = models.parse_status(env[1]) if env else None
    if st is None:
        facts.oa_errors.setdefault("status", "status carries no ref_day")
        return out
    facts.oa_status_before = st
    day = st.ref_day
    out["day"] = str(day)
    log.info("offensive.agency: data to %s", day)
    # A day the source is still collecting is not stored (method v3): a run at 10:32 UTC on
    # 2026-12-14 stored 6,653 for that day and the next morning's run replaced it with 7,196. A
    # published figure must not move under a reader. The scheduled run (03:10 UTC) reads the day
    # before, which is complete; a daytime run leaves offensive.agency (and so the union) alone.
    if day >= facts.today:
        facts.oa_day_in_progress = True
        out["not_stored_because"] = ["day_in_progress"]
        log.info("offensive.agency: %s is still being collected; not stored", day)
        return out

    # ---- 2. frameworks and their detection rules
    env = fetch("agents", "agents", day)
    agents, malformed = models.parse_agents(env[1]) if env else ([], 0)
    if env and not agents:
        facts.oa_errors["agents"] = "the framework list is empty"
    facts.oa_tracked = sorted(a.slug for a in agents if a.tracked)
    facts.oa_listed_active = {a.slug: a.hosts_active for a in agents if a.hosts_active}
    rules_of: dict[str, list] = {}          # only frameworks whose profile answered
    for a in agents:
        env = fetch(f"agent:{a.slug}", f"agents/{a.slug}", day)
        if not env:
            continue
        rules_of[a.slug] = models.parse_fingerprints(env[1])
        facts.oa_rules[a.slug] = len(rules_of[a.slug])
    out.update({"frameworks": len(agents), "tracked": len(facts.oa_tracked), "malformed_frameworks": malformed,
                "rules": sum(facts.oa_rules.values())})

    # ---- 3. the answers kept verbatim; the timeline is also the daily history
    timeline_rows: list = []
    for name in OA_KEPT:
        env = fetch(name, name, day)
        if name == "timeline" and env:
            timeline_rows, facts.oa_timeline_days = models.parse_timeline(env[1])
            if not timeline_rows:
                facts.oa_errors["timeline"] = "the timeline could not be aligned to its days"

    # ---- 4. host records: counted, never kept
    agg = models.HostAggregate()
    offset = 0
    for page in range(OA_MAX_HOST_PAGES):
        env = fetch(f"hosts:{page}", "hosts", day, keep=False, scope="active", limit=OA_HOST_PAGE, offset=offset)
        if not env:
            break
        meta, data = env
        if page == 0 and isinstance(meta.get("total"), int):
            facts.oa_hosts_stated = meta["total"]
        models.aggregate_hosts(agg, data)
        # The next page's URL is built here from the offset the source names, never taken as
        # given: the URL is stored, and a server-supplied one could carry anything. A `next`
        # that is not a later offset of this same list ends the paging; a list cut short that
        # way fails `oa_hosts_complete`.
        m = re.fullmatch(r"/api/v1/hosts\?(?:[a-z_]+=[A-Za-z0-9_]+&)*offset=(\d{1,9})(?:&[a-z_]+=[A-Za-z0-9_]+)*", str(meta.get("next") or ""))
        if not m or int(m.group(1)) <= offset or not data:
            break
        offset = int(m.group(1))
    facts.oa_hosts_counted, facts.oa_hosts_malformed = agg.records, agg.malformed
    facts.oa_counted_active = dict(agg.active)
    facts.oa_agg = agg

    # ---- 5. status again: did the source update under us?
    env = fetch("status:after", "status", day)
    facts.oa_status_after = models.parse_status(env[1]) if env else None

    # ---- 6. where each of today's networks is registered
    registered = lookup_registries(registries, conn, run_id, facts, day, agg.orgs) if registries else {}
    if facts.rir_files is not None:
        out["registry"] = {"files": facts.rir_files, "networks": facts.networks_named,
                           "registered": facts.networks_registered}

    # Both ways (method v3): every level as the source states it, and the confirmed detections
    # the chart draws. The per-network rows hold the confirmed counts.
    active, total, _ = models.oa_counts(agg, facts.decoys)
    confirmed, total_confirmed, by_network = models.oa_counts(agg, facts.decoys, confirmed_only=True)
    facts.oa_decoys = sum(1 for ip in agg.hosts if ip in facts.decoys)
    facts.oa_probable_only = sum(1 for ip, h in agg.hosts.items() if ip not in facts.decoys and not h.confirmed)
    out.update({"requests": facts.oa_requests, "records": agg.records, "addresses": len(agg.hosts),
                "duplicate_records": agg.duplicates, "decoys_removed": facts.oa_decoys,
                "decoys_known": facts.decoys_known,
                "confirmed_addresses": total_confirmed, "probable_only_addresses": facts.oa_probable_only,
                "active": {k: v for k, v in sorted(active.items(), key=lambda kv: -kv[1])},
                "confirmed": {k: v for k, v in sorted(confirmed.items(), key=lambda kv: -kv[1])}})

    # ---- 7. derived rows, only from a source that passed its checks
    failed = [r.name for r in (c(facts) for c in evals.OA_CHECKS) if r.blocking]
    if failed:
        log.warning("offensive.agency: not stored, failed %s", ", ".join(failed))
        out["not_stored_because"] = failed
        return out
    # A tracked framework with no address today is a measured zero, and gets a row saying so:
    # without it the framework would vanish from the day and read as "not listed".
    slugs = {*facts.oa_tracked, *agg.active}
    fw_values = {(slug, "active_7d_addresses"): active.get(slug, 0) for slug in slugs}
    fw_values.update({(slug, "confirmed_7d_addresses"): confirmed.get(slug, 0) for slug in slugs})
    fw_values[("*", "active_7d_addresses")] = total
    fw_values[("*", "confirmed_7d_addresses")] = total_confirmed
    hosts = [(slug, ip, None, h.asn, facts.decoys.get(ip), "confirmed" if slug in h.confirmed else "probable")
             for ip, h in agg.hosts.items() for slug in sorted(h.frameworks)]
    computed = len(fw_values) + len(by_network) + len(hosts)
    facts.computed_rows += computed
    if conn:
        db.upsert_frameworks(conn, agents, day)
        new_rules = retired = 0
        for slug, rules in rules_of.items():
            n, r = db.upsert_rules(conn, slug, rules, day)
            new_rules, retired = new_rules + n, retired + r
        out.update({"rules_new": new_rules, "rules_retired": retired})
        facts.stored_rows += db.replace_day(conn, run_id, db.OA, day, day, framework_values=fw_values,
                                            network_values=dict(by_network))
        facts.stored_rows += db.upsert_hosts(conn, run_id, db.OA, day, hosts)
        db.upsert_network_names(conn, agg.orgs, day, registered)
        out["timeline_rows_changed"] = db.upsert_timeline(conn, run_id, timeline_rows, day)
    else:
        facts.stored_rows += computed
    out["stored_day"] = str(day)
    facts.host_sets[db.OA] = models.oa_host_set(agg)
    log.info("offensive.agency: %s confirmed addresses, %s at every level (%s decoys left out) for %s",
             total_confirmed, total, facts.oa_decoys, day)
    return out


def lookup_registries(http: Http, conn, run_id, facts: Facts, day: date,
                      orgs: dict[int, str]) -> dict[int, tuple[str, str]]:
    """Read the five RIR files and return (rir, country) for each network in `orgs`. Each request
    is recorded under source 'rir'; the files themselves are not kept (see 0206)."""
    facts.rir_files = {}
    found: dict[int, tuple[str, str]] = {}
    for rir, urls in models.REGISTRY_URLS.items():
        reg = None
        for i, url in enumerate(urls):
            r = http.get(url)
            reg = models.parse_registry(rir, r.body) if r.error is None else None
            err = r.error or (None if reg else "not a delegation file of this registry")
            _store(conn, run_id, db.RIR, f"registry:{rir}" + (":mirror" if i else ""), day, r,
                   record_count=len(reg.asns) if reg else None,
                   error=db.scrub(redact(err))[:200] if err else None,
                   keep_body=False, not_kept_as="registry_file")
            if reg is not None:
                break
            facts.rir_errors[rir] = db.scrub(redact(err))[:200]
        if reg is None:
            continue
        facts.rir_errors.pop(rir, None)          # answered by its mirror: not a failure
        facts.rir_files[rir] = len(reg.asns)
        for asn in orgs:
            if asn in reg.asns:
                found[asn] = (rir, reg.asns[asn])
    facts.networks_named, facts.networks_registered = len(orgs), len(found)
    log.info("registries: %s files read, %s of %s networks placed", len(facts.rir_files), len(found), len(orgs))
    return found


# ---- Shodan ------------------------------------------------------------------

def resolve(shodan: Shodan, conn, run_id, facts: Facts, day: date, label: str, query: str,
            depth: int = 0) -> tuple[Counter | None, int | None, str | None]:
    """Services per address for `query`: (address -> services, total, error). One ip-facet request
    when the rule holds at most 1,000 addresses; otherwise the query is split into a partition (by
    port, then country, network, organisation) until every part fits. Every request is recorded;
    its body names addresses, so `store_fetch` withholds it."""
    r = shodan.count(query, models.IP_FACETS)
    c = models.parse_count(r.body, r.error)
    if c.error is not None:
        c.error = db.scrub(redact(c.error))      # Shodan's own error text goes to a public log
    _store(conn, run_id, db.SHODAN, f"count:{label}", day, r, record_count=c.total, error=c.error)
    if c.error is not None:
        return None, None, c.error
    if c.ips_complete:
        return Counter(c.ips), c.total, None
    if c.ip_buckets < models.IP_FACET_CAP:
        return None, c.total, f"{c.total - sum(c.ips.values())} services without a readable address"
    if depth >= len(models.SPLIT_FIELDS):
        return None, c.total, "over 1,000 addresses after every split"
    f = models.SPLIT_FIELDS[depth]
    r2 = shodan.count(query, f"{f}:{models.SPLIT_FACET_SIZE}")
    c2 = models.parse_count(r2.body, r2.error)
    err2 = db.scrub(redact(c2.error)) if c2.error is not None else None
    _store(conn, run_id, db.SHODAN, f"count:{label}/{f}", day, r2, record_count=c2.total, error=err2)
    if err2 is not None:
        return None, c.total, err2
    parts = models.split_queries(query, f, [v for v, _ in c2.values.get(f, [])])
    if not parts:
        return None, c.total, f"cannot split by {f}"
    facts.sh_split_requests += 1
    out: Counter = Counter()
    for i, q in enumerate(parts):
        sub, _, err = resolve(shodan, conn, run_id, facts, day, f"{label}/{f}{i}", q, depth + 1)
        if err is not None:
            return None, c.total, err
        out.update(sub)
    # The parts are counted seconds apart and Shodan's index moves meanwhile: a small difference
    # is the index, a large one a partition that was not one.
    if abs(sum(out.values()) - c.total) > max(5, c.total // 100):
        return None, c.total, f"the parts add up to {sum(out.values())}, not {c.total}"
    return out, c.total, None


def collect_shodan(shodan: Shodan, cfg: models.Config, conn, run_id, facts: Facts,
                   routing: Http | None = None) -> dict:
    day = facts.today
    out: dict = {"day": str(day), "window_days": cfg.window_days}
    r = shodan.info()
    facts.sh_info_status = r.status
    facts.sh_plan = models.parse_plan(r.body)
    _store(conn, run_id, db.SHODAN, "api-info", day, r)
    out["plan"] = facts.sh_plan
    if r.status != 200 or facts.sh_plan is None:
        return out                       # a refused key: do not send more requests to learn it again

    facts.sh_rules = cfg.rule_count
    results: list[models.ShodanFramework] = []
    for fw in cfg.frameworks:
        res = models.ShodanFramework(fw.slug)
        for rule, query in models.build_queries(fw, day, cfg.window_days):
            label = f"{fw.slug}#{rule.ordinal}"
            ips, total, err = resolve(shodan, conn, run_id, facts, day, label, query)
            hp, _, hp_err = (None, None, None) if err else resolve(
                shodan, conn, run_id, facts, day, f"{label}:honeypot", f"{query} {models.HONEYPOT}")
            if err or hp_err:
                facts.sh_rule_errors[label] = err or hp_err
                res.complete = False
                continue
            if rule.anchor:
                facts.sh_anchor_totals[label] = total
            res.services.update(ips)
            res.honeypot |= set(hp)
        results.append(res)
        if not res.complete:
            facts.sh_incomplete.append(fw.slug)
    facts.sh_frameworks = results
    facts.decoys = models.find_decoys(results, cfg.max_services_per_ip)
    facts.decoys_known = True

    # ---- the network of every address Shodan named (RouteViews prefix-to-AS)
    addresses = {ip for f in results if f.complete for ip in f.services}
    asn_of = lookup_routing(routing, conn, run_id, facts, day, addresses) if routing and addresses else {}

    fw_values, networks = models.shodan_counts(results, facts.decoys, asn_of)
    facts.sh_totals = {slug: v for (slug, m), v in fw_values.items() if m == "services_7d"}
    facts.sh_addresses = {slug: v for (slug, m), v in fw_values.items() if m == "addresses_7d"}
    kept = {ip for f in results if f.complete for ip in f.services if ip not in facts.decoys}
    facts.sh_unplaced = sum(1 for ip in kept if not asn_of.get(ip))
    facts.sh_placed_of = len(kept)
    facts.sh_decoy_services = {f.slug: sum(n for ip, n in f.services.items() if ip in facts.decoys)
                               for f in results if f.complete}
    out.update({"requests": shodan.http.requests, "services": dict(sorted(facts.sh_totals.items(), key=lambda kv: -kv[1])),
                "addresses": dict(sorted(facts.sh_addresses.items(), key=lambda kv: -kv[1])),
                "decoy_addresses": len(facts.decoys),
                "decoys_by_reason": dict(Counter(facts.decoys.values())),
                "decoy_services": {k: v for k, v in facts.sh_decoy_services.items() if v},
                "split_requests": facts.sh_split_requests, "left_out": sorted(facts.sh_incomplete)})
    if conn:
        out["previous"] = db.previous_services(conn, day)

    failed = [r.name for r in (c(facts) for c in evals.SHODAN_CHECKS) if r.blocking]
    if failed:
        log.warning("shodan: not stored, failed %s", ", ".join(failed))
        out["not_stored_because"] = failed
        return out
    hosts = [(f.slug, ip, n, asn_of.get(ip, 0), facts.decoys.get(ip), None)
             for f in results if f.complete for ip, n in sorted(f.services.items())]
    computed = len(fw_values) + len(networks) + len(hosts)
    facts.computed_rows += computed
    if conn:
        facts.stored_rows += db.replace_day(conn, run_id, db.SHODAN, day, day, framework_values=fw_values,
                                            network_values=networks)
        facts.stored_rows += db.upsert_hosts(conn, run_id, db.SHODAN, day, hosts)
    else:
        facts.stored_rows += computed
    out["stored_day"] = str(day)
    facts.host_sets[db.SHODAN] = models.shodan_host_set(results)
    log.info("shodan: %s services on %s addresses across %s frameworks for %s; %s decoy addresses left out",
             sum(facts.sh_totals.values()), fw_values.get(("*", "addresses_7d"), 0), len(facts.sh_totals), day,
             len(facts.decoys))
    return out


def lookup_routing(http: Http, conn, run_id, facts: Facts, day: date, addresses: set) -> dict[str, int]:
    """The origin network of each address, from CAIDA's newest RouteViews prefix-to-AS file. The
    file is public and archived by CAIDA by date, so it is recorded and not kept."""
    r = http.get(models.PFX2AS_LOG)
    _store(conn, run_id, db.SHODAN, "pfx2as:log", day, r, error=r.error, keep_body=False, not_kept_as="registry_file")
    url = models.latest_pfx2as(r.body.decode(errors="replace")) if r.error is None and r.body else None
    if url is None:
        facts.routing_error = r.error or "the creation log names no file"
        return {}
    f = http.get(url)
    _store(conn, run_id, db.SHODAN, "pfx2as", day, f, error=f.error, keep_body=False, not_kept_as="registry_file")
    if f.error is not None or not f.body:
        facts.routing_error = f.error or "empty file"
        return {}
    try:
        return models.origin_asns(f.body, addresses)
    except (OSError, EOFError, ValueError) as exc:
        facts.routing_error = f"{type(exc).__name__}: not a readable pfx2as file"
        return {}


def store_combined(conn, run_id, facts: Facts) -> dict:
    """Every source de-duplicated by address, filed under the run's date."""
    values = models.combined_counts(facts.host_sets, facts.decoys)
    facts.computed_rows += len(values)
    if conn:
        facts.stored_rows += db.replace_day(conn, run_id, db.COMBINED, facts.today, facts.today,
                                            framework_values=values, network_values={})
    else:
        facts.stored_rows += len(values)
    log.info("combined: %s distinct addresses across both sources", values.get(("*", "addresses_7d"), 0))
    return {"stored_day": str(facts.today), "addresses": values.get(("*", "addresses_7d"), 0),
            "frameworks": {slug: v for (slug, _), v in sorted(values.items(), key=lambda kv: -kv[1]) if slug != "*"}}


def _write(path, report) -> None:
    if path:
        with open(path, "w") as fh:
            fh.write(json.dumps(report, indent=1, default=str))


if __name__ == "__main__":
    sys.exit(main())
