"""Breach tracking pipeline - one hourly run.

    python -m zdc_breach.run                    # every source that is due
    python -m zdc_breach.run --sources wa_ag,hibp --force
    python -m zdc_breach.run --dry-run          # fetch and parse; roll everything back
    python -m zdc_breach.run --max-docs 40      # LLM extractions this run (default 40)

Each source commits on its own: a failure in one rolls back that source only. Sources have
their own cadence inside the hourly run (a regulator list that changes daily is not fetched
24 times a day). The run report holds COUNTS ONLY - it is a public artifact in the public
pipelines repository, so it never carries a victim's name.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import os
import re
import sys
import time
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal

import psycopg

from zdc_kev import db as runs_db

from . import (confidence, cve_agent_load, cve_extract, db, doc_kind, evals, extract, http, linkage_db, reconcile, resolve, sources_actors, sources_leak, sources_media,
               sources_news, sources_reg, sources_size, sources_wa_site, thumbs)
from .fx import Fx
from .llm import MODEL, BudgetExceeded, client_from_env
from .normalize import norm_country, norm_domain

PIPELINE = "breach"
log = logging.getLogger("zdc_breach")

# source_id -> minimum hours between fetches
CADENCE_H = {"ransomlook": 1, "ransomfeed": 1, "sec_8k": 1, "wa_ag": 6, "de_ag": 6, "hibp": 6,
             "ca_ag": 24, "hhs_ocr": 24, "wikidata": 1, "misp_galaxy": 168, "thumbs": 1}
# "gdelt" runs only when asked for (--sources gdelt): from GitHub's runners it answered 4 of 29
# searches in two 30-minute runs (2026-10-14), so in the hourly run it only burns the deadline.
# "thumbs" (owner decision 2026-10-14): header crops are STORED again but never served - 0115
# found them readable at 400 px, so nothing reads them until a human approves each one.
CADENCE_H.update({f.source_id: 1 for f in sources_news.FEEDS})

RANSOMLOOK_URL = "https://www.ransomlook.io/api/last/2"
RANSOMFEED_URL = "https://api.ransomfeed.it/offset/300"
ACTOR_LINK_WINDOW = timedelta(days=60)

def extractor_id(model: str, lang: str = "en") -> str:
    """One extractor version per model, prompt AND language (0130): a Japanese document is
    extracted under "...:ja", which the English gold set never activated. Fields are activated
    per extractor version, so no Japanese fact can publish until a Japanese gold set passes it."""
    base = f"llm:{model}@{extract.prompt_hash(model)}"
    return base if lang == "en" else f"{base}:{lang}"


# A feed summary shorter than this is not worth a model call. Japanese packs about three times
# the content per character: ITmedia's one-sentence summaries (50-180 characters) state the
# organisation, the count and the cause.
MIN_DOC_CHARS = {"en": 200, "ja": 60}


class Ctx:
    def __init__(self, conn, run_id, args, getter=http.get, llm=None, fx=None):
        self.conn, self.run_id, self.args = conn, run_id, args
        self.get = getter
        self.llm = llm
        self.fx = fx or Fx(getter)
        self.report: dict = {"sources": {}, "llm": {"docs": 0, "calls_ok": 0, "calls_failed": 0,
                                                    "cost_usd": 0.0, "budget_stopped": None},
                             "claims": {"accepted": 0, "rejected": 0, "reject_reasons": {}}}
        self.docs_left = args.max_docs
        self.new_quotes: list[tuple[str, str]] = []   # (quote, doc text) for quote_offsets_valid


# ---------------------------------------------------------------------------------------------
def due(cur, source_id: str, force: bool) -> bool:
    if force:
        return True
    cur.execute("select last_success_at, watermark from breach_core.source_state where source_id = %s", (source_id,))
    r = cur.fetchone()
    if not r or not r[0]:
        return True
    if (r[1] or {}).get("due_again"):
        return True             # a run left work behind (HHS: deferred rows, or the archive failed)
    return datetime.now(timezone.utc) - r[0] >= timedelta(hours=CADENCE_H.get(source_id, 1)) - timedelta(minutes=10)


def _fetch(ctx, cur, source_id, url, **kw) -> http.Fetched:
    f = ctx.get(url, **kw)
    ctx.report["sources"].setdefault(source_id, {})["http"] = f.status
    return f


# ---- leak trackers ---------------------------------------------------------------------------
def run_leak(ctx, cur, source_id: str) -> dict:
    url = RANSOMLOOK_URL if source_id == "ransomlook" else RANSOMFEED_URL
    f = _fetch(ctx, cur, source_id, url, accept="application/json")
    if not f.ok:
        db.record_fetch(cur, ctx.run_id, source_id, f, None)
        raise RuntimeError(f.error or f"HTTP {f.status}")
    rows = f.json()
    posts, bad = (sources_leak.parse_ransomlook if source_id == "ransomlook" else sources_leak.parse_ransomfeed)(rows)
    fid = db.record_fetch(cur, ctx.run_id, source_id, f, len(rows) if isinstance(rows, list) else 0)
    counts, _ = db.store_records(cur, source_id, [(p.source_record_id, p.record) for p in posts], fid)
    folded = db.upsert_leak_posts(cur, posts)
    linked = link_leak_claims(cur)
    return {"records": len(rows) if isinstance(rows, list) else 0, "parsed": len(posts), "malformed": bad,
            **counts, **folded, "actor_links": linked}


def link_leak_claims(cur) -> int:
    """A leak claim attaches to a confirmed or filed incident only through an exact domain match
    within 60 days. A name match is never enough to tell readers who attacked an organisation."""
    cur.execute(
        """select l.claim_key, l.actor_group, l.first_seen_at, i.incident_id
             from breach_core.leak_claims l
             join breach_core.organizations o on o.domain = l.victim_domain
             join breach_core.incidents i on i.org_id = o.org_id
            where l.incident_id is null and l.victim_domain is not null
              -- an incident only private sources know is invisible; a claim attached to it would vanish (0137)
              and i.incident_id not in (select incident_id from breach_core.private_only_incidents)
              and abs(coalesce(i.event_date, i.first_public_date) - l.first_seen_at::date) <= %s""",
        (ACTOR_LINK_WINDOW.days,))
    n = 0
    for key, group, seen, inc in cur.fetchall():
        cur.execute("update breach_core.leak_claims set incident_id = %s where claim_key = %s", (inc, key))
        resolve.set_flag(cur, inc, "threat_actor_claim")
        resolve.add_claim(cur, incident_id=inc, field="actor", value_text=group, as_of=seen.date(),
                          basis="threat_actor_claim", source_id=_tracker(cur, key),
                          source_record_id=key)
        n += 1
    return n


def _tracker(cur, key):
    cur.execute("select trackers[1] from breach_core.leak_claims where claim_key = %s", (key,))
    return cur.fetchone()[0]


# ---- regulators and indexes ------------------------------------------------------------------
US_REGULATORS = {"wa_ag", "de_ag", "ca_ag", "hhs_ocr", "sec_8k"}


def apply_disclosure(ctx, cur, d: sources_reg.Disclosure) -> str:
    country = "US" if d.source_id in US_REGULATORS else None
    org, how = resolve.find_or_create_org(cur, name=d.organization, domain=d.domain, cik=d.sec_cik,
                                          country=country, sector=d.sector)
    inc, _ = resolve.resolve_incident(cur, org_id=org, org_how=how, source_id=d.source_id,
                                      record_id=d.source_record_id, event_date=d.event_date,
                                      public_date=d.as_of)
    resolve.set_flag(cur, inc, d.basis)
    for f in d.facts:
        resolve.add_claim(cur, incident_id=inc, field=f.field, value_num=f.value_num,
                          value_text=f.value_text, unit=f.unit, qualifier=f.qualifier, as_of=d.as_of,
                          basis=d.basis, source_id=d.source_id, source_record_id=d.source_record_id)
    return inc


def run_structured(ctx, cur, source_id: str) -> dict:
    if source_id == "wa_ag":
        f = _fetch(ctx, cur, source_id, sources_reg.WA_URL, accept="application/json")
        parse = lambda: sources_reg.parse_wa(f.json())
    elif source_id == "de_ag":
        f = _fetch(ctx, cur, source_id, sources_reg.DE_URL, accept="application/json")
        parse = lambda: sources_reg.parse_de(f.json())
    elif source_id == "ca_ag":
        f = _fetch(ctx, cur, source_id, sources_reg.CA_URL, accept="text/csv")
        parse = lambda: sources_reg.parse_ca(f.text())
    elif source_id == "hibp":
        f = _fetch(ctx, cur, source_id, sources_reg.HIBP_URL, accept="application/json")
        parse = lambda: sources_reg.parse_hibp(f.json())
    elif source_id == "hhs_ocr":
        return run_hhs(ctx, cur)
    else:
        raise ValueError(source_id)
    if not f.ok:
        db.record_fetch(cur, ctx.run_id, source_id, f, None)
        raise RuntimeError(f.error or f"HTTP {f.status}")
    items, bad = parse()
    fid = db.record_fetch(cur, ctx.run_id, source_id, f, len(items) + bad)
    counts, changed = db.store_records(cur, source_id, [(d.source_record_id, d.record) for d in items], fid,
                                       limit=ctx.args.max_apply)
    applied = 0
    r = resolve.Resolver(cur)
    for d in items:
        if d.source_record_id in changed:
            apply_disclosure_batched(r, d)
            applied += 1
    r.flush()
    res = {"parsed": len(items), "malformed": bad, **counts, "applied": applied}
    if source_id == "wa_ag" and not getattr(ctx.args, "no_wa_site", False):
        # The AG's web list (R4): its own savepoint, so a failure there never costs the dataset rows.
        try:
            with cur.connection.transaction():
                res["site"] = run_wa_site(ctx, cur)
        except Exception as e:  # noqa: BLE001 - reported; the wa_site eval fails on it
            log.warning("wa_ag site list failed: %s", type(e).__name__)
            res["site"] = {"ok": False, "error": error_label(e)}
    return res


_WA_DT_SQL = """with new as (
        insert into breach_core.claims (incident_id, field, value_text, unit, qualifier, as_of, basis,
                                        source_id, source_record_id, accepted, value_items)
        values (%(inc)s, 'data_types', %(v)s, 'none', 'not_applicable', %(as_of)s, 'regulator_filing',
                'wa_ag', %(sid)s, true, %(items)s)
        on conflict do nothing returning claim_id)
    update breach_core.claims c set superseded_by = (select claim_id from new)
     where exists (select 1 from new) and c.incident_id = %(inc)s and c.field = 'data_types'
       and c.source_id = 'wa_ag' and c.source_record_id = %(sid)s and c.superseded_by is null"""


def run_wa_site(ctx, cur) -> dict:
    """Washington AG's web list -> raw records -> a data_types claim on the incident its dataset row
    created (sources_wa_site has the join rule and why). Newest first; stops at the first page that
    brings nothing new or changed, so the first run reads every page and later runs one or two.
    One request a second at most. A 403 or 429 stops the harvest and is reported, never retried."""
    sleep = getattr(ctx, "sleep", time.sleep)
    max_pages = getattr(ctx.args, "wa_site_pages", None) or sources_wa_site.MAX_PAGES
    out = {"ok": True, "pages": 0, "notices": 0, "malformed": 0, "new": 0, "changed": 0, "unchanged": 0}
    seen: set = set()
    changed: set = set()
    page = 0
    while page < max_pages:
        if page:
            sleep(sources_wa_site.PAGE_DELAY_S)
        f = ctx.get(sources_wa_site.page_url(page), accept="text/html")
        if not f.ok:
            db.record_fetch(cur, ctx.run_id, "wa_ag", f, None)
            out.update(ok=False, http=f.status, stopped_at_page=page,
                       error="blocked" if f.status in (403, 429) else (f.error or f"HTTP {f.status}"))
            break
        notices, bad, last = sources_wa_site.parse_page(f.text())
        notices = [n for n in sources_wa_site.dedupe_ids(notices) if n.site_id not in seen]
        seen.update(n.site_id for n in notices)
        fid = db.record_fetch(cur, ctx.run_id, "wa_ag", f, len(notices) + bad)
        counts, ch = db.store_records(cur, "wa_ag", [(n.site_id, n.record) for n in notices], fid)
        changed |= ch
        out["pages"] += 1
        out["notices"] += len(notices)
        out["malformed"] += bad
        for k in ("new", "changed", "unchanged"):
            out[k] += counts.get(k, 0)
        if not ch or last is None or page >= last:
            break
        page += 1
    out.update(apply_wa_site(cur, changed))
    return out


def apply_wa_site(cur, changed: set) -> dict:
    """Join every stored site notice to the dataset rows (the join needs all of them to see an
    ambiguity) and write a claim for each joined notice that changed or has no claim yet."""
    cur.execute("""select distinct on (source_record_id) source_record_id, record
                     from breach_raw.source_records
                    where source_id = 'wa_ag' and source_record_id like 'site:%'
                    order by source_record_id, version desc""")
    notices = [n for n in (sources_wa_site.from_record(s, r) for s, r in cur.fetchall()) if n]
    cur.execute("""select distinct on (source_record_id) source_record_id, record->>'name', record->>'datesubmitted'
                     from breach_raw.source_records
                    where source_id = 'wa_ag' and source_record_id not like 'site:%'
                    order by source_record_id, version desc""")
    dataset = [(rid, name, sources_reg._d(sub)) for rid, name, sub in cur.fetchall()]
    joins = sources_wa_site.join(notices, dataset)
    cur.execute("""select source_record_id from breach_core.claims
                    where source_id = 'wa_ag' and field = 'data_types' and source_record_id like 'site:%'""")
    has_claim = {r[0] for r in cur.fetchall()}
    want = {did for did, how in joins.values() if did}
    cur.execute("""select source_record_id, incident_id from breach_core.incident_sources
                    where source_id = 'wa_ag' and source_record_id = any(%s)""", (sorted(want),))
    inc_of = dict(cur.fetchall())
    outcome: dict = {}
    rows = []
    for n in notices:
        did, how = joins[n.site_id]
        outcome[how] = outcome.get(how, 0) + 1
        inc = inc_of.get(did) if did else None
        if not inc or not n.data_types or (n.site_id in has_claim and n.site_id not in changed):
            continue
        rows.append({"inc": inc, "v": n.data_types[:500], "as_of": n.date_reported, "sid": n.site_id,
                     "items": resolve.value_items("data_types", n.data_types[:500])})
    if rows:
        with cur.connection.pipeline():
            cur.executemany(_WA_DT_SQL, rows)
    return {"join": outcome, "claims_written": len(rows)}


def apply_disclosure_batched(r: "resolve.Resolver", d: sources_reg.Disclosure):
    country = "US" if d.source_id in US_REGULATORS else None
    org, how = r.org(name=d.organization, domain=d.domain, cik=d.sec_cik, country=country, sector=d.sector,
                     aliases=d.aliases)
    inc, _ = r.incident(org_id=org, org_how=how, source_id=d.source_id, record_id=d.source_record_id,
                        event_date=d.event_date, public_date=d.as_of)
    r.flag(inc, d.basis)
    for f in d.facts:
        r.claim(incident_id=inc, field=f.field, value_num=f.value_num, value_text=f.value_text, unit=f.unit,
                qualifier=f.qualifier, as_of=d.as_of, basis=d.basis, source_id=d.source_id,
                source_record_id=d.source_record_id)


def run_hhs(ctx, cur) -> dict:
    """Both HHS lists: 'Under Investigation' (open cases, ~700, about two years) and 'Archive'
    (closed cases back to 2009, ~7,500). Until 2026-12 only the first was read, so every case OCR
    closed fell out of our view and the regulator series under-counted every year but the
    current one (ADR 0006, 'HHS archive').

    One store and one apply for the merged list: a case that moved from open to archive keeps its
    record id, so it updates its own incident (Resolver.linked) and never makes a second one.
    The open list is stored even when the archive fails; the failure is reported and the
    hhs_archive_collected eval turns the run red."""
    prev = db.watermark(cur, "hhs_ocr")
    f_open, f_arch = fetch_hhs(ctx)
    if not f_open.ok:
        db.record_fetch(cur, ctx.run_id, "hhs_ocr", f_open, None)
        raise RuntimeError(f_open.error or f"HTTP {f_open.status}")
    open_items, bad = sources_reg.parse_hhs(f_open.text())
    fid_open = db.record_fetch(cur, ctx.run_id, "hhs_ocr", f_open, len(open_items) + bad)
    fid_arch = None
    archive: dict = {"ok": False}
    arch_items: list = []
    if f_arch is None or not f_arch.ok:
        if f_arch is not None and f_arch.url:
            db.record_fetch(cur, ctx.run_id, "hhs_ocr", f_arch, None)
        archive["error"] = (f_arch.error if f_arch is not None else None) or "archive not fetched"
    else:
        arch_items, arch_bad = sources_reg.parse_hhs(f_arch.text())
        fid_arch = db.record_fetch(cur, ctx.run_id, "hhs_ocr", f_arch, len(arch_items) + arch_bad)
        problem = sources_reg.hhs_archive_sane(arch_items)
        if problem:
            archive["error"] = problem
            arch_items = []
            cur.execute("update breach_raw.fetches set error = %s where fetch_id = %s", (problem[:200], fid_arch))
        else:
            archive = {"ok": True, "parsed": len(arch_items), "malformed": arch_bad}
            bad += arch_bad
    items = sources_reg.hhs_merge(open_items, arch_items)
    # each record points at the export that carried it (the archive's, when it is in both)
    fetch_of = {d.source_record_id: fid_open for d in open_items}
    fetch_of.update({d.source_record_id: fid_arch for d in arch_items})
    counts, changed = db.store_records(cur, "hhs_ocr", [(d.source_record_id, d.record) for d in items],
                                       fetch_of, limit=ctx.args.max_apply)
    applied = 0
    r = resolve.Resolver(cur)
    for d in items:
        if d.source_record_id in changed:
            apply_disclosure_batched(r, d)
            applied += 1
    r.flush()
    # The watermark carries two things across runs: run again next hour while rows are deferred or the
    # archive failed (CADENCE_H would otherwise wait a day), and when a sane archive was last read, which
    # hhs_archive_collected grades (WARN for a miss, ERROR past HHS_ARCHIVE_STALE_H).
    now = datetime.now(timezone.utc).isoformat()
    archive_ok_at = now if archive["ok"] else prev.get("archive_ok_at")
    archive["last_ok_at"] = archive_ok_at
    return {"parsed": len(items), "malformed": bad, **counts, "applied": applied,
            "open": {"parsed": len(open_items)}, "archive": archive,
            "_watermark": {"archive_ok_at": archive_ok_at,
                           "due_again": bool(counts.get("deferred")) or not archive["ok"]}}


def fetch_hhs(ctx) -> tuple[http.Fetched, http.Fetched | None]:
    """HHS publishes no CSV URL; the export sits behind a JSF postback. Returns (open cases,
    archive). Open: front page -> 'View HIPAA Breach Reports' -> CSV button. Archive: on the same
    report page, the AJAX tab switch a browser sends on clicking 'Archive', then the same CSV
    button with the archive tab active. One session cookie throughout; every id is found on the
    page rather than hard-coded. The archive is None when the open list already failed."""
    import http.cookiejar as cookiejar
    import urllib.request
    jar = cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    g = lambda url: ctx.get(url, opener=opener, accept="text/html")
    front = g(sources_reg.HHS_FRONT)
    if not front.ok:
        return front
    vs = sources_reg.viewstate(front.text())
    btn = sources_reg.jsf_button(front.text(), r"View HIPAA Breach Reports")
    if not vs or not btn:
        return http.Fetched(front.url, 0, b"", "HHS front page changed: no ViewState or report link",
                            front.requested_at, front.finished_at, {}), None
    post = lambda url, data: _post(opener, url, data)
    page = post(sources_reg.HHS_FRONT, {"ocrForm": "ocrForm", btn: btn, "javax.faces.ViewState": vs})
    if not page.ok:
        return page, None
    vs2 = sources_reg.viewstate(page.text())
    csv_btn = sources_reg.jsf_button(page.text(), r"[^>]*csv")
    if not vs2 or not csv_btn:
        return http.Fetched(page.url, 0, b"", "HHS report page changed: no CSV link", page.requested_at,
                            page.finished_at, {}), None
    f_open = post(sources_reg.HHS_REPORT, {"ocrForm": "ocrForm", csv_btn: csv_btn, "javax.faces.ViewState": vs2})
    if not f_open.ok:
        return f_open, None
    return f_open, _fetch_hhs_archive(post, page, vs2, csv_btn)


def _fetch_hhs_archive(post, page: http.Fetched, vs: str, csv_btn: str) -> http.Fetched:
    tabview = sources_reg.hhs_tabview(page.text())
    if not tabview:
        return http.Fetched(page.url, 0, b"", "HHS report page changed: no Archive tab", page.requested_at,
                            page.finished_at, {})
    switched = post(sources_reg.HHS_REPORT, sources_reg.hhs_archive_tab_form(tabview, vs))
    if not switched.ok:
        return switched
    xml = switched.text()
    vs_arch = sources_reg.ajax_viewstate(xml) or vs
    # the partial response re-renders the export buttons; their ids are normally unchanged
    arch_btn = sources_reg.jsf_button(xml, r"[^>]*csv") or csv_btn
    return post(sources_reg.HHS_REPORT, {"ocrForm": "ocrForm", arch_btn: arch_btn, f"{tabview}_activeIndex": "1",
                                         "javax.faces.ViewState": vs_arch})


def _post(opener, url, data) -> http.Fetched:
    import urllib.error
    import urllib.parse
    import urllib.request
    started = datetime.now(timezone.utc)
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), method="POST",
                                 headers={"User-Agent": http.UA,
                                          "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with opener.open(req, timeout=90) as r:
            return http.Fetched(r.geturl(), r.status, r.read(20_000_000), None, started,
                                datetime.now(timezone.utc), dict(r.headers))
    except urllib.error.HTTPError as e:
        return http.Fetched(url, e.code, b"", f"HTTP {e.code}", started, datetime.now(timezone.utc), {})
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return http.Fetched(url, 0, b"", f"{type(e).__name__}"[:200], started, datetime.now(timezone.utc), {})


# ---- SEC 8-K Item 1.05 -----------------------------------------------------------------------
def run_sec(ctx, cur) -> dict:
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=ctx.args.sec_days)
    items, bad, n_fetch = [], 0, 0
    for form in ("8-K", "8-K/A"):
        # efts returns 100 hits a page; a backfill (--sec-days 700) needs every page.
        for offset in range(0, 2000, 100):
            f = _fetch(ctx, cur, "sec_8k", sources_reg.efts_url(start, today, offset=offset, form=form),
                       accept="application/json")
            n_fetch += 1
            if not f.ok:
                db.record_fetch(cur, ctx.run_id, "sec_8k", f, None)
                raise RuntimeError(f.error or f"HTTP {f.status}")
            payload = f.json()
            got, b = sources_reg.parse_efts(payload)
            db.record_fetch(cur, ctx.run_id, "sec_8k", f, len(got))
            items += got
            bad += b
            if len((payload.get("hits") or {}).get("hits") or []) < 100:
                break
    counts, changed = db.store_records(cur, "sec_8k", [(d.source_record_id, d.record) for d in items], None)
    extracted = 0
    for d in items:
        if d.source_record_id not in changed:
            continue
        apply_disclosure(ctx, cur, d)
        if d.url:
            page = ctx.get(d.url, accept="text/html")
            if page.ok:
                text = sources_news.strip_html(page.text())
                store_doc(cur, "sec_8k", d.url, f"{d.organization} 8-K", None, text, d.source_record_id)
                extracted += 1
    return {"parsed": len(items), "malformed": bad, **counts, "documents": extracted}


# ---- organisation size (Wikidata) ------------------------------------------------------------
SIZE_BATCH = 25
SIZE_PER_RUN = 300
SIZE_RETRY_DAYS = 90


def run_size(ctx, cur) -> dict:
    """Employees for domains we hold (organisations and leak victims) that were never looked up,
    or whose last lookup is older than 90 days, newest victims first."""
    cur.execute("""with d as (
                       select victim_domain as domain, max(first_seen_at) as seen from breach_core.leak_claims
                        where victim_domain is not null group by 1
                       union all
                       select domain, max(created_at) from breach_core.organizations where domain is not null group by 1)
                   select d.domain from d
                     left join breach_core.org_sizes z using (domain)
                    where z.domain is null or z.looked_up_at < now() - make_interval(days => %s)
                    group by d.domain order by max(d.seen) desc limit %s""", (SIZE_RETRY_DAYS, SIZE_PER_RUN))
    todo = [r[0] for r in cur.fetchall()]
    found = missing = errors = 0
    rows = []
    for i in range(0, len(todo), SIZE_BATCH):
        batch = todo[i:i + SIZE_BATCH]
        f = http.post_form(sources_size.ENDPOINT, {"query": sources_size.query(batch), "format": "json"},
                           accept="application/sparql-results+json")
        ctx.report["sources"].setdefault("wikidata", {})["http"] = f.status
        db.record_fetch(cur, ctx.run_id, "wikidata", f, len(batch) if f.ok else None)
        if not f.ok:
            errors += len(batch)
            rows += [(d, "error", None, None, None) for d in batch]
            continue
        hit = sources_size.parse(sources_size.body_json(f.body), batch)
        for d in batch:
            if d in hit:
                emp, as_of, qid = hit[d]
                rows.append((d, "ok", emp, as_of, qid))
                found += 1
            else:
                rows.append((d, "not_found", None, None, None))
                missing += 1
    if rows:
        with cur.connection.pipeline():
            cur.executemany("""insert into breach_core.org_sizes (domain, outcome, employees, employees_as_of, wikidata_qid, looked_up_at)
                               values (%s,%s,%s,%s,%s, now())
                               on conflict (domain) do update set outcome = excluded.outcome, employees = excluded.employees,
                                   employees_as_of = excluded.employees_as_of, wikidata_qid = excluded.wikidata_qid,
                                   looked_up_at = now()""", rows)
    if todo and errors == len(todo):
        raise RuntimeError("every Wikidata batch failed")
    return {"looked_up": len(todo), "found": found, "not_found": missing, "errors": errors}


# ---- leak-post header thumbnails -------------------------------------------------------------
THUMBS_PER_RUN = 150
THUMB_DAYS = 3650


def run_thumbs(ctx, cur) -> dict:
    """Header crops, stored privately (0115 withdrew serving them; the owner kept storing them,
    2026-10-14). Also records RansomLook's own screenshot URL on every claim that has one."""
    cur.execute("""update breach_core.leak_claims c set screenshot_url = 'https://www.ransomlook.io/' || replace(r.screen, ' ', '%20')
                     from (select distinct on (c2.claim_key) c2.claim_key, r2.record->>'screen' as screen
                             from breach_core.leak_claims c2
                             cross join lateral jsonb_array_elements(c2.tracker_refs) ref
                             join lateral (select record from breach_raw.source_records x
                                            where x.source_id = 'ransomlook' and x.source_record_id = ref->>'id'
                                            order by version desc limit 1) r2 on true
                            where c2.screenshot_url is null and ref->>'source_id' = 'ransomlook'
                              and coalesce(r2.record->>'screen', '') ~ '^screenshots/[^.][^[:space:]]*$'
                            order by c2.claim_key) r
                    where c.claim_key = r.claim_key""")
    linked = cur.rowcount
    cur.execute("""select c.claim_key, r.record->>'screen'
                     from breach_core.leak_claims c
                     cross join lateral jsonb_array_elements(c.tracker_refs) ref
                     join lateral (select record from breach_raw.source_records x
                                    where x.source_id = 'ransomlook' and x.source_record_id = ref->>'id'
                                    order by version desc limit 1) r on true
                     left join breach_core.leak_thumbs t using (claim_key)
                     left join breach_core.thumb_attempts a using (claim_key)
                    where ref->>'source_id' = 'ransomlook' and t.claim_key is null
                      and coalesce(a.attempts, 0) < 3
                      and c.first_seen_at > now() - make_interval(days => %s)
                      and coalesce(r.record->>'screen', '') <> ''
                      and not breach_core.is_generic_name(c.victim_name)
                    order by c.first_seen_at desc limit %s""", (THUMB_DAYS, THUMBS_PER_RUN))
    made = failed = 0
    for key, path in cur.fetchall():
        url = thumbs.screenshot_url(path)
        if not url:
            continue
        f = ctx.get(url, accept="image/*", timeout=60, max_bytes=8_000_000)
        try:
            if not f.ok:
                raise RuntimeError(f.error or f"HTTP {f.status}")
            webp, w, h = thumbs.header_thumb(f.body)
            cur.execute("""insert into breach_core.leak_thumbs (claim_key, source_url, webp, width, height)
                           values (%s,%s,%s,%s,%s) on conflict (claim_key) do nothing""", (key, url, webp, w, h))
            made += 1
        except Exception as e:  # noqa: BLE001 - a bad image is recorded and retried, never fatal
            failed += 1
            cur.execute("""insert into breach_core.thumb_attempts (claim_key, last_error) values (%s,%s)
                           on conflict (claim_key) do update set attempts = breach_core.thumb_attempts.attempts + 1,
                               last_error = excluded.last_error, last_at = now()""", (key, f"{type(e).__name__}"[:200]))
    return {"made": made, "failed": failed, "screenshot_urls": linked}


# ---- actor registry (MISP galaxies + RansomLook groups) ---------------------------------------
def run_actors(ctx, cur) -> dict:
    got = {}
    for sid, url in (("misp_galaxy", sources_actors.MISP_ACTORS), ("misp_galaxy", sources_actors.MISP_RANSOMWARE),
                     ("ransomlook_groups", sources_actors.RANSOMLOOK_GROUPS)):
        f = _fetch(ctx, cur, sid, url, accept="application/json", timeout=120, max_bytes=40_000_000)
        db.record_fetch(cur, ctx.run_id, sid, f, None)
        if not f.ok:
            raise RuntimeError(f"{url.rsplit('/', 1)[-1]}: {f.error or f'HTTP {f.status}'}")
        got[url] = sources_actors.body_json(f.body)
    actors, aliases = sources_actors.build(got[sources_actors.MISP_ACTORS], got[sources_actors.MISP_RANSOMWARE],
                                           got[sources_actors.RANSOMLOOK_GROUPS])
    if len(actors) < 500:
        raise RuntimeError(f"only {len(actors)} actors parsed; refusing to replace the registry")
    # A rebuild replaces: an actor the galaxies dropped must not linger.
    cur.execute("delete from breach_core.actor_aliases")
    cur.execute("delete from breach_core.actors")
    with cur.connection.pipeline():
        cur.executemany("""insert into breach_core.actors (actor_id, display_name, kind, motive, sponsor_country,
                               listed_ransomware, aliases, sources, refs) values (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                        [(a.actor_id, a.display_name[:200], a.kind, a.motive, a.sponsor_country, a.listed_ransomware,
                          sorted(a.aliases)[:200], sorted(a.sources), a.refs) for a in actors])
        cur.executemany("insert into breach_core.actor_aliases (alias_norm, actor_id, alias, source) values (%s,%s,%s,%s)",
                        [(n, aid, alias[:200], src) for n, (aid, alias, src) in aliases.items()])
    db.mark_source(cur, "ransomlook_groups", True)
    return {"actors": len(actors), "aliases": len(aliases),
            "state_sponsored": sum(a.kind == "state_sponsored" for a in actors)}


# ---- what leak posts state about the victim --------------------------------------------------
def parse_leak_facts(cur, limit=20000) -> dict:
    """Data size and revenue the group states, parsed once per claim from the stored posts."""
    cur.execute("""select c.claim_key, string_agg(coalesce(r.record->>'description', '') || ' ' ||
                                               coalesce(r.record->>'victim_notes', ''), ' || ')
                     from breach_core.leak_claims c
                     cross join lateral jsonb_array_elements(c.tracker_refs) ref
                     join lateral (select record from breach_raw.source_records x
                                    where x.source_id = ref->>'source_id' and x.source_record_id = ref->>'id'
                                    order by version desc limit 1) r on true
                    where c.stated_parsed_at is null
                    group by c.claim_key limit %s""", (limit,))
    rows = []
    for key, text in cur.fetchall():
        rows.append((sources_leak.data_size_stated(text), sources_leak.revenue_stated(text), key))
    if rows:
        with cur.connection.pipeline():
            cur.executemany("""update breach_core.leak_claims set data_bytes_stated = %s, revenue_usd_stated = %s,
                                   stated_parsed_at = now() where claim_key = %s""", rows)
    return {"parsed": len(rows), "size": sum(1 for r in rows if r[0]), "revenue": sum(1 for r in rows if r[1])}


# ---- news coverage per victim (GDELT) --------------------------------------------------------
MEDIA_PER_RUN = 300           # searches; in practice the run's deadline decides
MEDIA_RESEARCH_DAYS = 30


def run_media(ctx, cur) -> dict:
    """Victims never searched first - regulator-filed and press-reported before leak claims,
    newest first; a recent victim (<180 days) is searched again after 30 days, as coverage grows."""
    import time
    cur.execute("""select v.victim_id, v.name, v.seen_date
                     from breach_core.victims_list v
                     left join breach_core.media_search_state s using (victim_id)
                    where v.name is not null
                      and (s.victim_id is null
                           or (s.status = 'ok' and s.searched_at < now() - make_interval(days => %s)
                               and v.seen_date > current_date - 180))
                    order by (s.victim_id is null) desc, (v.kind = 'incident') desc, v.seen_date desc nulls last
                    limit %s""", (MEDIA_RESEARCH_DAYS, MEDIA_PER_RUN * 3))
    todo = cur.fetchall()
    today = datetime.now(timezone.utc).date()
    searched = found = skipped = unanswered = 0
    state = []
    for vid, name, seen in todo:
        if searched >= MEDIA_PER_RUN or datetime.now(timezone.utc) > ctx.deadline - timedelta(minutes=2):
            break
        url = sources_media.query_url(name, seen or today, today) if sources_media.searchable(name) else None
        if url is None:
            state.append((vid, "not_searchable", 0))
            skipped += 1
            continue
        if searched:
            time.sleep(sources_media.PACE_S)
        searched += 1
        for attempt in range(sources_media.RETRIES_429 + 1):
            f = _fetch(ctx, cur, "gdelt", url, accept="application/json", timeout=60)
            if f.status != 429:
                break
            db.record_fetch(cur, ctx.run_id, "gdelt", f, None)
            ctx.report["sources"].setdefault("gdelt", {})["throttled"] = \
                ctx.report["sources"].get("gdelt", {}).get("throttled", 0) + 1
            time.sleep(sources_media.RETRY_SLEEP_S)
        if f.status == 429:
            unanswered += 1
            if unanswered >= sources_media.GIVE_UP_AFTER:
                ctx.report["sources"].setdefault("gdelt", {})["rate_limited"] = True
                break      # GDELT is refusing this runner; the rest wait for the next run
            continue       # this victim is not marked searched; it is retried next run
        unanswered = 0
        if not f.ok:
            db.record_fetch(cur, ctx.run_id, "gdelt", f, None)
            state.append((vid, "error", 0))
            continue
        try:
            payload = f.json()
        except ValueError:
            payload = {}    # GDELT answers a bad query with a plain-text message
        hits = sources_media.parse(payload, name)
        db.record_fetch(cur, ctx.run_id, "gdelt", f, len(hits))
        for h in hits:
            cur.execute("""insert into breach_core.victim_media (victim_id, url, title, outlet, published_at, language,
                               found_via, match_basis) values (%s,%s,%s,%s,%s,%s,'gdelt','title_names_victim_and_breach')
                           on conflict (victim_id, url) do nothing""",
                        (vid, h["url"], h["title"], h["outlet"], h["published_at"], h["language"]))
        found += len(hits)
        state.append((vid, "ok", len(hits)))
    if state:
        cur.executemany("""insert into breach_core.media_search_state (victim_id, status, n_found) values (%s,%s,%s)
                           on conflict (victim_id) do update set status = excluded.status, n_found = excluded.n_found,
                               searched_at = now()""", state)
    answered = [x for x in state if x[1] in ("ok", "error")]
    if ctx.report["sources"].get("gdelt", {}).get("rate_limited") and not any(x[1] == "ok" for x in answered):
        raise RuntimeError("GDELT rate-limited this runner before any search completed")
    if answered and all(x[1] == "error" for x in answered):
        raise RuntimeError("every GDELT search failed")
    return {"searched": searched, "links": found, "not_searchable": skipped}


def link_media_from_feeds(cur) -> dict:
    """Every stored news-feed item whose TITLE names a victim (a distinctive name, as a whole
    phrase) and a breach term becomes a media link for that victim (0124). Links only."""
    cur.execute("select victim_id, name, seen_date from breach_core.victims_list where name is not null")
    idx = sources_media.index_names(cur.fetchall())
    cur.execute("""select distinct on (r.record->>'url') r.source_id, r.record->>'url', r.record->>'title', r.record->>'published_at'
                     from breach_raw.source_records r join breach_core.sources s using (source_id)
                    where s.kind = 'news' and r.source_id <> 'gdelt' and coalesce(r.record->>'url', '') ~ '^https?://'
                    order by r.record->>'url', r.version desc""")
    rows = []
    for sid, url, title, published in cur.fetchall():
        if not title or not sources_media.TITLE_EVENT.search(title):
            continue
        try:
            pub = datetime.fromisoformat(published).date() if published else None
        except ValueError:
            pub = None
        for vid, seen in set(sources_media.find_in_title(title, idx)):
            if sources_media.in_window(pub, seen):
                rows.append((vid, url[:2000], title[:500], url.split("/")[2][:200], published, "rss:" + sid))
    # A rebuild replaces: a link that no longer passes the current rule is removed.
    cur.execute("delete from breach_core.victim_media where found_via like 'rss:%'")
    if rows:
        with cur.connection.pipeline():
            cur.executemany("""insert into breach_core.victim_media (victim_id, url, title, outlet, published_at, found_via, match_basis)
                               values (%s,%s,%s,%s,%s,%s,'title_names_victim_and_breach')
                               on conflict (victim_id, url) do nothing""", rows)
    return {"names_indexed": len(idx), "links": len(rows)}


# ---- news ------------------------------------------------------------------------------------
def store_doc(cur, source_id, url, title, published_at, text, record_id=None) -> str:
    sha = sources_news.doc_sha(text)
    cur.execute("""insert into breach_raw.documents (doc_sha256, source_id, url, title, published_at, text, source_record_id)
                   values (%s,%s,%s,%s,%s,%s,%s) on conflict (doc_sha256) do nothing""",
                (sha, source_id, url, (title or "")[:500], published_at, text, record_id))
    return sha


def run_feed(ctx, cur, feed: sources_news.Feed) -> dict:
    f = _fetch(ctx, cur, feed.source_id, feed.url, accept="application/rss+xml, application/atom+xml, */*")
    if not f.ok:
        db.record_fetch(cur, ctx.run_id, feed.source_id, f, None)
        raise RuntimeError(f.error or f"HTTP {f.status}")
    items = sources_news.parse_feed(feed.source_id, f.body)
    fid = db.record_fetch(cur, ctx.run_id, feed.source_id, f, len(items))
    rel = [i for i in items if i.relevant]
    counts, changed = db.store_records(cur, feed.source_id, [(i.guid, {"url": i.url, "title": i.title,
                                       "published_at": i.published_at.isoformat() if i.published_at else None,
                                       "summary": i.summary[:4000]}) for i in rel], fid)
    extracted = 0
    for it in rel:
        if it.guid not in changed:
            continue
        text = it.summary
        if feed.fetch_page and not feed.full_text_in_feed:
            page = ctx.get(it.url, accept="text/html")
            if page.ok:
                body = sources_news.article_text(page.text())
                if len(body) > len(text):
                    text = body
        if not feed.extract or len(text) < MIN_DOC_CHARS[extract.language(text, feed.source_id)]:
            continue      # a titles-only feed (ScanNetSecurity) is read for headline links only
        store_doc(cur, feed.source_id, it.url, it.title, it.published_at, text, it.guid)
        extracted += 1
    return {"items": len(items), "relevant": len(rel), **counts, "documents": extracted}


READER_DOWN_AFTER = 3     # service failures in a row before a run stops calling the model


def run_extraction(ctx, conn) -> dict:
    """The backlog, newest first, up to --max-docs: every stored document NO extractor has read,
    whatever its age, plus documents of the last --reread-days not yet read under the current prompt
    (extract.BACKLOG_WHERE). A document the model failed on twice (refusal, cut-off, not JSON) is left
    alone (and counted), so a pathological article cannot drain the budget. A failure of the SERVICE
    never writes a document off: after READER_DOWN_AFTER such failures in a row the run stops reading
    and the documents wait; documents with fewer failed calls are taken first, so one that keeps
    failing cannot sit at the head of the queue and block the rest (advisor review, ADR 0013).

    NO AGE LIMIT ON AN UNREAD DOCUMENT (ADR 0013). Until 2026-12 the backlog was the last 21 days
    only, so an article that waited longer than that for a reader was never read at all: 1,934 of
    the 2,751 unread on 2026-12-27 had already aged out. --reread-days bounds only RE-reading
    under a new prompt, which is a choice; reading a document for the first time is not.

    ONE TRANSACTION PER DOCUMENT (run() commits before calling this, so each is a real one). The spend of every call must be on record the moment it is
    made: if the job dies at document 30, the 29 calls before it still count toward the cap."""
    reread_days = getattr(ctx.args, "reread_days", extract.REREAD_DAYS)   # in the report: the eval counts with it
    if ctx.llm is None:
        return {"skipped": getattr(ctx.args, "llm_off_reason", None) or "no LLM key", "reread_days": reread_days}
    ext_id, ext_ja = extractor_id(MODEL), extractor_id(MODEL, "ja")
    ph = extract.prompt_hash(MODEL)
    with conn.transaction(), conn.cursor() as cur:
        for eid, note in ((ext_id, "Awaiting gold-set result before activation"),
                          (ext_ja, "Japanese documents; awaiting a Japanese gold-set result before activation")):
            cur.execute("""insert into breach_core.extractor_versions (extractor_id, kind, model_id, prompt_hash, schema_hash, active, note)
                           values (%s, 'llm', %s, %s, %s, false, %s)
                           on conflict (extractor_id) do nothing""", (eid, MODEL, ph, extract.SCHEMA_VERSION, note))
        cur.execute("""select d.doc_sha256, d.source_id, d.url, d.title, d.published_at, d.text, d.source_record_id
                         from breach_raw.documents d
                        where """ + extract.BACKLOG_WHERE + """
                        -- a first reading before any re-read, whatever went wrong with it before: behind a
                        -- whole archive of re-reads an unread article with one failed call would wait two days
                        -- and fail the run (2026-12-27: 783 re-reads stood in front of two unread articles)
                        order by (case when """ + extract.NEVER_READ + """ then 0 else 1 end),
                                 (select count(*) from breach_core.llm_calls c
                                   where c.doc_sha256 = d.doc_sha256 and c.prompt_hash = %(ph)s and not c.ok),
                                 d.captured_at desc limit %(n)s""", {"ph": ph, "rd": reread_days, "n": ctx.args.max_docs})
        todo = cur.fetchall()
    done = 0
    for sha, source_id, url, title, published, text, rid in todo:
        try:
            with conn.transaction(), conn.cursor() as cur:
                forced = None
                if source_id == "sec_8k":
                    cur.execute("""select incident_id from breach_core.incident_sources
                                    where source_id = 'sec_8k' and source_record_id = %s""", (rid,))
                    r = cur.fetchone()
                    forced = r[0] if r else None
                    if forced is None:
                        continue
                done += extract_doc(ctx, cur, sha, text, url, title, published=published, source_id=source_id,
                                    forced_incident=forced, forced_basis="regulator_filing" if forced else None)
                if ctx.args.dry_run:
                    raise _DryRun()
        except _DryRun:
            pass
        if ctx.report["llm"]["budget_stopped"]:
            break
        if ctx.report["llm"].get("service_failures_in_a_row", 0) >= READER_DOWN_AFTER:
            ctx.report["llm"]["reader_down"] = True
            break
        if datetime.now(timezone.utc) > getattr(ctx, "deadline", datetime.max.replace(tzinfo=timezone.utc)):
            ctx.report["llm"]["deadline_stopped"] = True
            break
    with conn.cursor() as cur:
        cur.execute("select count(*) from breach_raw.documents d where " + extract.BACKLOG_WHERE,
                    {"ph": ph, "rd": reread_days})
        left = cur.fetchone()[0]
    return {"extracted": done, "backlog_left": left, "reread_days": reread_days}


# The ONLY filer of CVE-pass output (RULING verify-B1): attach-only, never an organisation or an incident.
# It lives in cve_agent_load so the local Claude-subagent loader and this hourly pass share one implementation.
file_cve_output = cve_agent_load.file_cve_output


def run_cve_extraction(ctx, conn) -> dict:
    """The CVE pass (ADVISOR 2026-10-20 s7; RULING verify-B2). Runs right after run_extraction, before linkage
    and reconcile, one transaction per document, under the same budget guard. A document is selected only if it
    was captured in the last 21 days, carries a CVE ID, already has a main-extraction incident (an accepted claim
    from a non-CVE extractor version, or an incident_sources row for it), has no extraction by this CVE version,
    and fewer than 2 failed calls. A document whose main extraction has not happened yet is picked up next hour.
    The CVE version starts with no active field: DeepSeek gets cve_id only after the sealed H-pipeline check and
    the owner's approval; until OpenRouter is funded and on, this reports 'skipped' and local agent loads
    (cve_agent_load) are the path."""
    if ctx.llm is None:
        return {"skipped": "no LLM key"}
    ext_id = f"llm:{MODEL}@{cve_extract.prompt_hash(MODEL)}"
    ph = cve_extract.prompt_hash(MODEL)
    with conn.transaction(), conn.cursor() as cur:
        cur.execute("""insert into breach_core.extractor_versions (extractor_id, kind, model_id, prompt_hash, schema_hash, active, note)
                       values (%s, 'llm', %s, %s, %s, false, 'CVE pass; prompt file sha256 ' || %s || '; awaiting H-pipeline')
                       on conflict (extractor_id) do nothing""",
                    (ext_id, MODEL, ph, cve_extract.SCHEMA_VERSION, cve_extract.file_hash()))
        cur.execute("""select d.doc_sha256, d.source_id, d.url, d.title, d.published_at, d.text
                         from breach_raw.documents d
                        where d.captured_at > now() - interval '21 days'
                          and d.text ~ 'CVE-[0-9]{4}-[0-9]{4,}'
                          and (exists (select 1 from breach_core.claims c
                                         join breach_core.extractions e on e.extraction_id = c.extraction_id
                                         join breach_core.extractor_versions x on x.extractor_id = e.extractor_id
                                        where c.doc_sha256 = d.doc_sha256 and c.accepted and c.incident_id is not null
                                          and coalesce(x.schema_hash, '') <> %s)
                               or exists (select 1 from breach_core.incident_sources s where s.doc_sha256 = d.doc_sha256))
                          and not exists (select 1 from breach_core.extractions e
                                           where e.doc_sha256 = d.doc_sha256 and e.extractor_id = %s)
                          and (select count(*) from breach_core.llm_calls c
                                where c.doc_sha256 = d.doc_sha256 and c.prompt_hash = %s and not c.ok) < 2
                        order by d.captured_at desc limit %s""",
                    (cve_extract.SCHEMA_VERSION, ext_id, ph, ctx.args.max_docs))
        todo = cur.fetchall()
    calls = attached = 0
    unattached: dict[str, int] = {}
    for sha, source_id, url, title, published, text in todo:
        if not cve_extract.has_cve(text) or ctx.report["llm"]["budget_stopped"]:
            continue
        try:
            with conn.transaction(), conn.cursor() as cur:
                try:
                    res = ctx.llm.json(cve_extract.prompt_text(), cve_extract.user_message(title, url, text))
                except BudgetExceeded as e:
                    ctx.report["llm"]["budget_stopped"] = str(e)
                    break
                calls += 1
                call_id = db.record_llm_call(cur, ctx.run_id, res, ph, sha)
                ctx.report["llm"]["cost_usd"] = round(ctx.report["llm"]["cost_usd"] + res.cost_usd, 6)
                if res.ok:
                    r = file_cve_output(ctx, cur, sha, text, res.data, ext_id, call_id=call_id,
                                        published=published, source_id=source_id)
                    attached += r["attached"]
                    for k, v in r["unattached"].items():
                        unattached[k] = unattached.get(k, 0) + v
                if ctx.args.dry_run:
                    raise _DryRun()
        except _DryRun:
            pass
        if datetime.now(timezone.utc) > getattr(ctx, "deadline", datetime.max.replace(tzinfo=timezone.utc)):
            break
    # "did not run" is reported as such, never as "found nothing" (amendment s6, eval cve_extractor_budget_ok)
    return {"in_scope": len(todo), "calls": calls, "attached": attached, "unattached": unattached,
            "did_not_run": bool(todo) and calls == 0}


def extract_doc(ctx, cur, sha, text, url, title, *, forced_incident=None, forced_basis=None,
                published=None, source_id=None) -> int:
    """Run the model on one document (cached per extractor version) and file its claims."""
    if ctx.llm is None or ctx.docs_left <= 0 or ctx.report["llm"]["budget_stopped"]:
        return 0
    ext_id = extractor_id(MODEL, extract.language(text, source_id))
    cur.execute("select 1 from breach_core.extractions where doc_sha256 = %s and extractor_id = %s", (sha, ext_id))
    if cur.fetchone():
        return 0
    try:
        res = ctx.llm.json(extract.SYSTEM, extract.USER_TEMPLATE.format(title=title or "", url=url, text=text[:14000]))
    except BudgetExceeded as e:
        ctx.report["llm"]["budget_stopped"] = str(e)
        return 0
    ctx.docs_left -= 1
    call_id = db.record_llm_call(cur, ctx.run_id, res, extract.prompt_hash(MODEL), sha)
    ctx.report["llm"]["docs"] += 1
    ctx.report["llm"]["calls_ok" if res.ok else "calls_failed"] += 1
    ctx.report["llm"]["cost_usd"] = round(ctx.report["llm"]["cost_usd"] + res.cost_usd, 6)
    service = not res.ok and not re.match(extract.CONTENT_FAILURE, res.error or "")
    ctx.report["llm"]["service_failures_in_a_row"] = ctx.report["llm"].get("service_failures_in_a_row", 0) + 1 if service else 0
    if not res.ok:
        return 0   # no extraction row: the backlog retries it (extract.BACKLOG_WHERE says how often)
    # FILING IS ITS OWN SAVEPOINT (advisor review, ADR 0013). The call above is paid for and must stay on
    # record whatever happens next; an exception here used to roll it back, end the run before its checks,
    # and - the queue being ordered - meet the same document again an hour later. The document is marked
    # as read-and-failed so it is not paid for again, and ONLY the exception's type is logged: a Postgres
    # constraint error quotes the failing row, which is an organisation's name, and this log is public.
    try:
        with cur.connection.transaction():
            return file_output(ctx, cur, sha, text, res.data, ext_id, call_id=call_id, published=published,
                               source_id=source_id, forced_incident=forced_incident, forced_basis=forced_basis,
                               title=title)
    except Exception as e:  # noqa: BLE001 - recorded on the document and counted; see above
        log.warning("filing failed: %s", type(e).__name__)
        ctx.report["llm"]["filing_failed"] = ctx.report["llm"].get("filing_failed", 0) + 1
        cur.execute("""insert into breach_core.extractions (doc_sha256, extractor_id, output, ok, error, call_id)
                       values (%s,%s,%s,false,%s,%s) on conflict (doc_sha256, extractor_id) do nothing""",
                    (sha, ext_id, json.dumps(res.data) if res.data is not None else None,
                     f"filing failed: {type(e).__name__}", call_id))
        return 0


def file_output(ctx, cur, sha, text, output, ext_id, *, call_id=None, published=None, source_id=None,
                forced_incident=None, forced_basis=None, title=None) -> int:
    """Store one extractor output and file its claims through the gate - shared by the OpenRouter
    path above and by zdc_breach.agent_load (Claude subagents), so both pass the same validator.

    A FOLLOW-UP (doc_kind: lawsuit, settlement, fine, sentencing, arrest, ruling, anniversary, re-notice) is
    attach-only (dates audit fix 1): its claims join an existing incident of the same organisation; it never
    creates an incident or an organisation and never sets a first-public date. One that matches nothing is
    recorded in breach_core.press_review (private) and files no claim."""
    cur.execute("""insert into breach_core.extractions (doc_sha256, extractor_id, output, ok, error, call_id)
                   values (%s,%s,%s,true,null,%s) returning extraction_id""",
                (sha, ext_id, json.dumps(output) if output is not None else None, call_id))
    extraction_id = cur.fetchone()[0]
    if published is None:
        # an article with no publication date is dated by when it was collected, never by when it was
        # read: a re-read of the archive would otherwise date a two-year-old article today
        cur.execute("select captured_at from breach_raw.documents where doc_sha256 = %s", (sha,))
        r = cur.fetchone()
        published = r[0] if r else None
    as_of = (published or datetime.now(timezone.utc)).date()
    if title is None:
        cur.execute("select title from breach_raw.documents where doc_sha256 = %s", (sha,))
        r = cur.fetchone()
        title = r[0] if r else None
    kind = doc_kind.classify(title, output)
    rep = ctx.report.setdefault("follow_ups", {"attached": 0, "held_for_review": 0})
    for ei in extract.validate(output, text, title):
        basis = forced_basis or ei.basis
        ev = next((date.fromisoformat(c.value) for c in ei.candidates
                   if c.accepted and c.field == "event_date" and len(str(c.value)) == 10), None)
        # a coarse year later than the article is not the breach it reports on
        coarse = sorted({(int(str(c.value)[:4]), int(str(c.value)[5:7]) if c.field == "event_month" else None)
                         for c in ei.candidates if c.accepted and c.field in extract.COARSE_FIELDS
                         and int(str(c.value)[:4]) <= as_of.year}, key=lambda t: (t[0], t[1] or 0))
        if forced_incident:
            inc = forced_incident
        elif kind.follow_up:
            org, how = resolve.find_or_create_org(cur, name=ei.organization, domain=norm_domain(ei.domain),
                                                  country=norm_country(ei.country), sector=ei.sector,
                                                  name_en=ei.organization_en,
                                                  name_en_in_text=ei.organization_en_in_text, create=False)
            inc, why = resolve.attach_follow_up(cur, org_id=org, name=ei.organization, source_id=source_id or "news",
                                                doc=sha + ":" + resolve_key(ei.organization), event_date=ev,
                                                coarse=coarse, public_date=as_of)
            if inc is None:
                hold_for_review(cur, sha=sha, extraction_id=extraction_id, organization=ei.organization, org_id=org,
                                kind=kind, reason=why, coarse=coarse, title=title, published=as_of)
                rep["held_for_review"] += 1
                continue
            rep["attached"] += 1
            resolve.set_flag(cur, inc, "threat_actor_claim" if basis == "threat_actor_claim" else "news")
        else:
            org, how = resolve.find_or_create_org(cur, name=ei.organization, domain=norm_domain(ei.domain),
                                                  country=norm_country(ei.country), sector=ei.sector,
                                                  name_en=ei.organization_en,
                                                  name_en_in_text=ei.organization_en_in_text)
            inc, _ = resolve.resolve_incident(cur, org_id=org, org_how=how, source_id=source_id or "news",
                                              doc=sha + ":" + resolve_key(ei.organization), event_date=ev,
                                              public_date=as_of, coarse=coarse)
            # From an article, the only flags set directly are "reported" and "claimed". A model's
            # reading that a regulator or the victim said something does not unlock a name.
            resolve.set_flag(cur, inc, "threat_actor_claim" if basis == "threat_actor_claim" else "news")
            # No victim confirmation from an article, ever, even with an active extractor:
            # activating one field must not unlock names (advisor review 2). Confirmation
            # comes only from a first-party document - a regulator filing or the victim's own
            # notice - which arrive through the structured sources.
        for c in ei.candidates:
            # The candidate's own basis wins when its sentence reports an attacker's claim.
            cb = c.basis if (c.basis == "threat_actor_claim" and not forced_basis) else basis
            file_candidate(ctx, cur, inc, c, cb, source_id or "sec_8k", sha, extraction_id, as_of, text, title=title)
    return 1


def hold_for_review(cur, *, sha, extraction_id, organization, org_id, kind, reason, coarse, title, published,
                    incident_id=None) -> None:
    """A follow-up nothing could take (or, from the repair tool, an incident held back): recorded privately for
    a person to attach, dismiss or release. breach_core.press_review has no public grant (0171)."""
    from .normalize import norm_name
    cur.execute("""insert into breach_core.press_review (doc_sha256, extraction_id, organization, org_norm, org_id,
                                                         incident_id, doc_kind, kind_reason, reason, coarse_dates,
                                                         title, published_at)
                   values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) on conflict do nothing""",
                (sha, extraction_id, organization[:300], norm_name(organization)[:300], org_id, incident_id, kind.kind,
                 kind.reason, reason, [f"{y:04d}" + (f"-{m:02d}" if m else "") for y, m in coarse],
                 (title or "")[:500] or None, published))


def resolve_key(org: str) -> str:
    from .normalize import norm_name
    return norm_name(org)[:80]


def file_candidate(ctx, cur, inc, c: extract.Candidate, basis, source_id, sha, extraction_id, as_of, text, title=None):
    rep = ctx.report["claims"]
    rep["accepted" if c.accepted else "rejected"] += 1
    if not c.accepted:
        rep["reject_reasons"][c.reject_reason] = rep["reject_reasons"].get(c.reject_reason, 0) + 1
    if basis == "threat_actor_claim" and c.field in ("people_affected", "records_affected", "accounts_affected"):
        return  # the claims table refuses it; the rejection is already counted
    value_num = value_text = None
    unit = extract.UNIT_FOR.get(c.field, "none")
    money = {}
    if c.field in extract.UNIT_FOR or c.field == "victim":
        try:
            value_num = Decimal(str(c.value))
        except Exception:
            value_text = str(c.value)[:500]
        if unit == "money" and value_num is not None and c.currency:
            cur_code = str(c.currency).upper()
            money = {"money_kind": c.money_kind if c.money_kind in ("demand_initial", "demand_final", "offer", "paid") else "demand_initial",
                     "currency": cur_code if re.fullmatch(r"[A-Z]{3}|BTC|XMR|ETH|USDT", cur_code) else None}
            if money["currency"] and c.accepted:
                r = ctx.fx.usd_rate(money["currency"], as_of)
                if r:
                    rate, fx_date, fx_src = r
                    money.update(amount_usd=(value_num * rate).quantize(Decimal("1")), fx_rate=rate,
                                 fx_date=fx_date, fx_source=fx_src)
            if not money["currency"]:
                return
    elif isinstance(c.value, bool):
        value_text = "true" if c.value else "false"
    else:
        value_text = str(c.value)[:2000] if c.value is not None else None
    if value_num is None and value_text is None:
        return
    if unit == "money" and not money:
        return
    resolve.add_claim(cur, incident_id=inc, field=c.field, value_num=value_num, value_text=value_text,
                      unit=unit, qualifier=c.qualifier if c.qualifier in reconcile.QUAL_RANK else "exact",
                      as_of=as_of, basis=basis, source_id=source_id, doc_sha256=sha, quote=c.quote[:2000] or None,
                      quote_start=c.quote_start, quote_end=c.quote_end, subject_match=c.subject_match,
                      extraction_id=extraction_id, accepted=c.accepted, reject_reason=c.reject_reason, **money)
    if c.accepted and c.field == "cve_id":
        # The CVE names the claim behind it (0138): the link layer reads its quote, document and review
        # verdict through claim_id, and a link without a claim is never built (0137, T4).
        cur.execute("""insert into breach_core.incident_cves (incident_id, cve_id, role, claim_id, basis)
                       select %s, %s, %s, c.claim_id, %s from breach_core.claims c
                        where c.incident_id = %s and c.field = 'cve_id' and c.source_id = %s
                          and c.doc_sha256 = %s and c.value_text = %s and c.accepted
                       on conflict do nothing""",
                    (inc, str(c.value).upper(), c.cve_role or "mentioned", basis, inc, source_id, sha, value_text))
    if c.accepted and c.quote:
        # a naming sentence may be the article's own title (extract._judge_victim): re-check it against both
        ctx.new_quotes.append((c.quote, (title or "") + "\n" + text if c.field == "victim" else text))


# ---------------------------------------------------------------------------------------------
def run(conn, args, getter=http.get, llm=None, fx=None) -> dict:
    with conn.cursor() as cur:
        run_id = None if args.dry_run else runs_db.start_run(conn, PIPELINE, "incremental", args.trigger,
                                                            os.environ.get("GITHUB_SHA"))
    if not args.dry_run:
        conn.commit()
    ctx = Ctx(conn, run_id, args, getter, llm, fx)
    deadline = datetime.now(timezone.utc) + timedelta(minutes=args.deadline_minutes)
    ctx.deadline = deadline
    wanted = [s for s in args.sources.split(",") if s] if args.sources else list(CADENCE_H)
    # GDELT runs last: it uses whatever time the run has left, so it must not starve the others.
    sources = sorted((s for s in wanted if s != "extract"), key=lambda s: s == "gdelt")
    feeds = {f.source_id: f for f in sources_news.FEEDS}
    for source_id in sources:
        # A run that has used its time stops starting new work, finishes cleanly and records
        # itself: the next hourly run picks up what is still due. A job killed by the runner's
        # timeout records nothing, which the watchdog would read as a dead pipeline.
        if datetime.now(timezone.utc) > deadline:
            ctx.report["sources"][source_id] = {"skipped": "run deadline"}
            continue
        with conn.cursor() as cur:
            if not due(cur, source_id, args.force):
                ctx.report["sources"][source_id] = {"skipped": "not due"}
                continue
        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    if source_id in ("ransomlook", "ransomfeed"):
                        res = run_leak(ctx, cur, source_id)
                    elif source_id == "sec_8k":
                        res = run_sec(ctx, cur)
                    elif source_id == "wikidata":
                        res = run_size(ctx, cur)
                    elif source_id == "thumbs":
                        res = run_thumbs(ctx, cur)
                    elif source_id == "misp_galaxy":
                        res = run_actors(ctx, cur)
                    elif source_id == "gdelt":
                        res = run_media(ctx, cur)
                    elif source_id in feeds:
                        res = run_feed(ctx, cur, feeds[source_id])
                    else:
                        res = run_structured(ctx, cur, source_id)
                    db.mark_source(cur, source_id, True, watermark=res.pop("_watermark", None))
                    if args.dry_run:
                        raise _DryRun()
            ctx.report["sources"].setdefault(source_id, {}).update(ok=True, **res)
        except _DryRun:
            ctx.report["sources"].setdefault(source_id, {}).update(ok=True, dry_run=True, **res)
        except Exception as e:  # noqa: BLE001 - one source must not stop the others
            log.warning("source %s failed: %s", source_id, type(e).__name__)
            ctx.report["sources"].setdefault(source_id, {}).update(ok=False, error=error_label(e))
            if not args.dry_run:
                with conn.transaction(), conn.cursor() as cur:
                    db.mark_source(cur, source_id, False, error_label(e))
    if not args.sources or "extract" in wanted:
        # Close the transaction the sources left open (due() reads outside one), or every
        # conn.transaction() below is only a savepoint and a crash or a job timeout at article 200 loses
        # the 199 readings before it AND the record of what they cost (advisor review, ADR 0013).
        if not args.dry_run:
            conn.commit()
        ctx.report["extraction"] = run_extraction(ctx, conn)
        if not args.dry_run:
            conn.commit()
        ctx.report["cve_extraction"] = run_cve_extraction(ctx, conn)
        if not args.dry_run:
            conn.commit()
    # Record linkage (0134, ADR 0008): only when a method is active; its own transaction, so a
    # failure here leaves the previous clusters in place and never stops the list rebuild. The
    # writes are batched under statement_timeout / lock_timeout (linkage_db).
    if not args.dry_run:
        try:
            with conn.transaction(), conn.cursor() as cur:
                ctx.report["linkage"] = linkage_db.refresh(cur)
        except Exception as e:  # noqa: BLE001 - reported, and the eval below sees stale clusters
            log.warning("linkage failed: %s", type(e).__name__)
            ctx.report["linkage"] = {"ok": False, "error": error_label(e)}
    try:
        with conn.transaction(), conn.cursor() as cur:
            # Leak claims attach by domain to incidents created by any source this run,
            # including the ones that ran after the trackers.
            ctx.report["actor_links"] = link_leak_claims(cur)
            ctx.report["incident_facts"] = reconcile.build(cur)
            ctx.report["confidence_rows"] = confidence.build(cur)
            ctx.report["leak_facts"] = parse_leak_facts(cur)
            ctx.report["feed_media"] = link_media_from_feeds(cur)
            # The public list and its facet counts (0117, 0118): computed once per run, not per
            # request - the live view took 17 s with the API's column list.
            # The shared database's default statement timeout is minutes, not hours; the rebuild
            # reads every victim, so it gets an explicit budget (0120 made it ~3 s locally).
            cur.execute("set local statement_timeout = '10min'")
            cur.execute("select breach_core.rebuild_victims_list()")
            ctx.report["victims_listed"] = cur.fetchone()[0]
            # The linked list (0135, option (a)): a private copy with the active linkage applied, read only by
            # the staging app's server routes. Built only while a method is active; the public list never changes.
            cur.execute("select exists (select 1 from breach_core.link_methods where active and cardinality(active_classes) > 0)")
            if cur.fetchone()[0]:
                cur.execute("select breach_core.rebuild_victims_list_linked()")
                ctx.report["victims_listed_linked"] = cur.fetchone()[0]
            results = evals.run_all(cur, ctx)
            if args.dry_run:
                raise _DryRun()
    except _DryRun:
        pass
    ctx.report["evals"] = [dataclasses.asdict(r) for r in results]
    ok = not any(r.severity == evals.ERROR and not r.passed for r in results)
    ctx.report["ok"] = ok
    if not args.dry_run:
        runs_db.finish_run(conn, run_id, ok=ok,
                           sources_attempted=sum(1 for v in ctx.report["sources"].values() if "ok" in v),
                           sources_ok=sum(1 for v in ctx.report["sources"].values() if v.get("ok")),
                           notes={"llm": ctx.report["llm"], "claims": ctx.report["claims"]})
        conn.commit()
    return ctx.report


class _DryRun(Exception):
    pass


def backfill_leaks(conn, args, getter=http.get) -> dict:
    """Explicitly invoked, never part of the hourly stream (CLAUDE.md: backfills are separate
    workflows): RansomLook's monthly archive, /api/posts/{year}/{MM}, for the last N complete
    months plus the current one. Folding is the same as hourly, so re-running is harmless."""
    today = datetime.now(timezone.utc).date()
    out = {}
    y, m = today.year, today.month
    months = []
    for _ in range(args.backfill_leak_months + 1):
        months.append((y, m))
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    for y, m in reversed(months):
        url = f"https://www.ransomlook.io/api/posts/{y}/{m:02d}"
        f = getter(url, accept="application/json", timeout=120)
        with conn.transaction(), conn.cursor() as cur:
            if not f.ok:
                db.record_fetch(cur, None, "ransomlook", f, None)
                out[f"{y}-{m:02d}"] = {"ok": False, "error": f.error}
                continue
            rows = f.json()
            posts, bad = sources_leak.parse_ransomlook(rows)
            fid = db.record_fetch(cur, None, "ransomlook", f, len(rows) if isinstance(rows, list) else 0)
            counts, _ = db.store_records(cur, "ransomlook", [(p.source_record_id, p.record) for p in posts], fid)
            folded = db.upsert_leak_posts(cur, posts)
            out[f"{y}-{m:02d}"] = {"ok": True, "parsed": len(posts), "malformed": bad, **counts, **folded}
    return out


# Outlets whose WordPress feed pages back through its archive (?paged=N), checked 2026-10-19.
ARCHIVE_FEEDS = ("news_hipaajournal", "news_databreaches", "news_securityaffairs", "news_hackread",
                 "news_comparitech", "news_securityweek", "news_cyberscoop", "news_industrialcyber",
                 # Japanese publishers on WordPress: ?paged=N reaches back months (checked 2026-10-19)
                 "news_jp_securitynext", "news_jp_cybersecurityjp")


def backfill_news(conn, args, getter=http.get) -> dict:
    """Explicitly invoked, never hourly (CLAUDE.md: backfills are separate): an outlet's feed
    archive, page by page (?paged=N, 10 items a page), back to --backfill-news-since. Items are
    stored exactly as the hourly feed run stores them - relevant ones only, feed text only, pages
    never fetched - so the headline-to-victim links and the extractor treat them alike. Stops at
    the first page that fails, is empty, or is entirely older than the cut-off."""
    import time
    since = datetime.fromisoformat(args.backfill_news_since).replace(tzinfo=timezone.utc)
    feeds = {f.source_id: f for f in sources_news.FEEDS}
    wanted = [s for s in (args.sources.split(",") if args.sources else ARCHIVE_FEEDS) if s in ARCHIVE_FEEDS]
    deadline = datetime.now(timezone.utc) + timedelta(minutes=args.deadline_minutes)
    out = {}
    for sid in wanted:
        feed = feeds[sid]
        pages = stored = docs = 0
        stop = "page limit"
        for n in range(args.backfill_news_start_page, args.backfill_news_start_page + args.backfill_news_pages):
            if datetime.now(timezone.utc) > deadline:
                stop = "run deadline"
                break
            url = feed.url + ("&" if "?" in feed.url else "?") + f"paged={n}"
            f = getter(url, accept="application/rss+xml, application/atom+xml, */*", timeout=60)
            with conn.transaction(), conn.cursor() as cur:
                if not f.ok:
                    db.record_fetch(cur, None, sid, f, None)
                    stop = f"HTTP {f.status} at page {n}"
                    break
                try:
                    items = sources_news.parse_feed(sid, f.body)
                except Exception:  # noqa: BLE001 - an unparseable page ends this outlet's backfill
                    db.record_fetch(cur, None, sid, f, None)
                    stop = f"unparseable page {n}"
                    break
                fid = db.record_fetch(cur, None, sid, f, len(items))
                if not items:
                    stop = f"empty page {n}"
                    break
                rel = [i for i in items if i.relevant and (i.published_at is None or i.published_at >= since)]
                counts, changed = db.store_records(cur, sid, [(i.guid, {"url": i.url, "title": i.title,
                                                   "published_at": i.published_at.isoformat() if i.published_at else None,
                                                   "summary": i.summary[:4000]}) for i in rel], fid)
                # every relevant item meeting its language's minimum gets its document, changed or
                # not: store_doc is idempotent, and a re-run repairs items an earlier run stored
                # without one (the fixed 200-character floor dropped every Japanese summary)
                for it in rel:
                    if feed.extract and len(it.summary) >= MIN_DOC_CHARS[extract.language(it.summary, sid)]:
                        store_doc(cur, sid, it.url, it.title, it.published_at, it.summary, it.guid)
                        docs += cur.rowcount
                stored += len(changed)
            pages += 1
            if all(i.published_at is not None and i.published_at < since for i in items):
                stop = f"reached {args.backfill_news_since} at page {n}"
                break
            time.sleep(1.5)
        out[sid] = {"pages": pages, "stored": stored, "documents": docs, "stopped": stop,
                    "next_page": args.backfill_news_start_page + pages}
    return out


def error_label(e: Exception) -> str:
    """What a public report and log may say about a failure: its class, and Postgres's five-character code. A database
    error's own text quotes the row it refused - an organisation name, a leak post (security review 2026-12-27)."""
    state = getattr(e, "sqlstate", None)
    return f"{type(e).__name__} ({state})" if state else type(e).__name__


def main(argv=None) -> int:
    """The run, with any uncaught failure reduced to `error_label`: the traceback would go to a public log."""
    try:
        return _main(argv)
    except Exception as e:  # noqa: BLE001 - exit 1 as an uncaught exception would, without its text
        import traceback
        at = traceback.extract_tb(e.__traceback__)[-1]
        log.error("run failed: %s at %s:%s", error_label(e), os.path.basename(at.filename), at.lineno)
        return 1


def _main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="zdc-breach")
    ap.add_argument("--sources", default="")
    ap.add_argument("--force", action="store_true", help="ignore per-source cadence")
    ap.add_argument("--max-docs", type=int, default=40)
    ap.add_argument("--reread-days", type=int, default=extract.REREAD_DAYS,
                    help="re-read documents captured this many days back if not yet read under the current prompt")
    ap.add_argument("--deadline-minutes", type=float, default=15,
                    help="stop starting new sources or documents after this long; the next run continues")
    ap.add_argument("--sec-days", type=int, default=3)
    ap.add_argument("--max-apply", type=int, default=2000,
                    help="new or changed rows applied per regulator source per run; the rest wait")
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--wa-site-pages", type=int, default=0,
                    help="cap on atg.wa.gov list pages per run (default sources_wa_site.MAX_PAGES)")
    ap.add_argument("--no-wa-site", action="store_true", help="skip the atg.wa.gov list (dataset only)")
    ap.add_argument("--trigger", default=os.environ.get("GITHUB_EVENT_NAME", "manual"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report")
    ap.add_argument("--backfill-leak-months", type=int, default=0,
                    help="backfill RansomLook's monthly archive for N months, then exit")
    ap.add_argument("--backfill-news-pages", type=int, default=0,
                    help="backfill N archive pages per outlet (WordPress ?paged=N), then exit")
    ap.add_argument("--backfill-news-start-page", type=int, default=2)
    ap.add_argument("--backfill-news-since", default="2024-01-01")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    conn = psycopg.connect(os.environ["DATABASE_URL"], autocommit=False)
    if args.backfill_news_pages:
        res = backfill_news(conn, args)
        text = json.dumps({"backfill_news": res}, indent=2, default=str)
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(text)
        print(text)
        return 0
    if args.backfill_leak_months:
        res = backfill_leaks(conn, args)
        text = json.dumps({"backfill": res}, indent=2)
        if args.report:
            with open(args.report, "w") as fh:
                fh.write(text)
        print(text)
        return 0 if all(v.get("ok") for v in res.values()) else 1
    # The reader is chosen by BREACH_LLM (llm.client_from_env): "anthropic" since ADR 0013, or
    # "openrouter". With neither, or without the key, the run collects and reads nothing, says so
    # in report.extraction, and evals.extraction_backlog fails it once articles sit unread.
    llm, args.llm_off_reason = None, "--no-llm"
    if not args.no_llm:
        with conn.cursor() as cur:
            m, d = db.llm_spend(cur)
        conn.rollback()
        llm, args.llm_off_reason = client_from_env(m, d)
    report = run(conn, args, llm=llm)
    text = json.dumps(report, indent=2, default=str)
    if args.report:
        with open(args.report, "w") as fh:
            fh.write(text)
    for r in report["evals"]:
        print(f"{'PASS' if r['passed'] else 'FAIL'} [{r['severity']}] {r['name']}: {r['summary']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
