"""Which organisation, which incident: matching every source row to one canonical breach.

THE RULES (advisor review 2026-10-14, docs/decisions/0006):

Organisation identity, strongest first: SEC CIK; exact domain (never reduced to the parent's
registrable domain); normalised legal name. A name match alone identifies an organisation only
together with the same country, and two hospitals called "St. Mary's" in different states are
still the same norm_name - which is why a name never merges INCIDENTS on its own.

Incident identity for one organisation:
- MERGE when a hard key matched the organisation (CIK or domain) and the two event dates are
  within 30 days, or neither states an event date and the first public dates are within 90;
- MERGE when the names match and both rows state the SAME event date (two regulators
  describing one breach - the common multi-state filing);
- LINK (possible_duplicate_of) when the names match and the dates are within 30/90 days but
  not equal: both incidents stay, and the page counts the pair once. Never for a card issuer
  (CARD_ISSUERS): American Express and Discover file one notice per merchant breach, usually
  without naming the merchant, so two of their notices a month apart are different breaches
  (owner decision 2026-10-20; 0 of 4 such links were right on the labelled pairs);
- otherwise a new incident.
A manual override (breach_core.match_overrides) beats every rule.

ACROSS LANGUAGES (0130). An extractor may give an organisation's English or romanised name
(organization_en) beside the name as written in a Japanese article. It is stored as an alias
(organizations.aliases) and, ONLY when the article itself writes that name, as a match key
(alias_norms). A key is used for ONE thing: finding the same organisation by name when the
article's own name does not match - "アスクル" with alias
"ASKUL" is found by a later English "Askul", and the reverse. It is a NAME match, with the same
country rule and the same consequence (incidents merge only on the same stated event date,
otherwise possible_duplicate_of); it never makes a hard key and is never evidence.

PRIVATE SOURCES (0136-0137, ADR 0009). A source with publication = 'private' (the curated export) is
resolved PASSIVELY: it may create organisations and incidents of its own and attach to existing ones by
the rules above, but it never writes to an organisation or incident another source created (no domain,
sector or date of its own lands on a public row). In the other direction, an incident known only from
private sources is invisible to the public list, so a public source never marks a row as a possible
duplicate of one (that would hide the public row behind an invisible one); when a public source merges
into such an incident by a hard key, the incident takes the public source's dates, and an ORGANISATION
the private source created (organizations.created_by_source) takes the public source's name, domain,
country and sector the first time a public source matches it - the public source wins, so no export
value reaches a public row through the organisation either (review 2026-10-20, must-fix 2).
"""

from __future__ import annotations

from datetime import date, timedelta

from .normalize import has_cjk, norm_domain, norm_name

EVENT_WINDOW = timedelta(days=30)
CARD_ISSUERS = ("american express", "discover financial")   # = linkage.CARD_ISSUERS
PUBLIC_WINDOW = timedelta(days=90)
# A follow-up stating the breach date, matched to an incident that has only a filing date: the filing came
# after the breach, within this lag (HIPAA allows 60 days from DISCOVERY, and discovery trails the breach).
FILING_LAG = timedelta(days=270)


# An alias shorter than this is not used to find an organisation: "NTT" or "AGC" alone names
# too many things to carry a model's romanisation across languages.
MIN_ALIAS_LEN = 4
# A name an HHS filer writes beside 'd/b/a' finds an existing organisation only when it is distinctive:
# at least two words and this many letters, the name of exactly ONE organisation in the table (any
# country), that organisation in the same country and in health or of unknown sector. "Family Dental
# Care" names many practices across states; a unique, multi-word, health-sector name is the filer's.
# Lookup only: the alias is never written to the organisation (alias_norms feeds the victims list's
# country-blind leak-claim join, where a trading name would attach another company's attacker).
MIN_DBA_LEN = 10
# HHS and a state attorney general are told about the same breach on their own clocks. Measured over
# 1,148 HHS filings whose name matches a CA/WA/DE filer (2026-12-17): 720 within 30 days of it, 848
# within 90, 921 within 180, 969 within 365. Past 90 days PUBLIC_WINDOW counted the same breach twice.
# So an HHS filing is a POSSIBLE DUPLICATE (counted once, never merged) of a same-organisation STATE AG
# incident up to 180 days away - the nearest one. Never of another HHS filing (two OCR cases are two
# cases) and never of a press or index row (that would take a filing out of the regulator series).
# Not 365: a hospital filing twice a year is often two breaches.
HHS_DUP_WINDOW = timedelta(days=180)
STATE_AG_SOURCES = frozenset({"ca_ag", "wa_ag", "de_ag"})


def _alias(name_en: str | None, nn: str, name: str, in_text: bool) -> tuple[str, str, bool] | None:
    """(alias, its norm, is_key) when name_en is worth storing: given for a name written in Han or
    kana (this is for crossing languages, not for a model's view that "Change Healthcare" is
    "UnitedHealth"), long enough, and distinct from the name itself. is_key - whether it may be
    used to MATCH - only when the document itself writes the name (review 2026-10-19: a model's
    "Toyota" for トヨタ紡織 would otherwise join every Toyota report to the subsidiary)."""
    if not name_en or not has_cjk(name):
        return None
    an = norm_name(name_en)
    if len(an.replace(" ", "")) < MIN_ALIAS_LEN or an == nn:
        return None
    return name_en.strip()[:300], an, bool(in_text)


def _add_alias(cur, org_id, alias):
    """Store the alias on a Han/kana-named organisation; add its norm to alias_norms (the match
    keys) only when it is a key. An organisation named in Latin script never takes one."""
    if not alias:
        return
    cur.execute("""update breach_core.organizations
                      set aliases = case when %s = any(aliases) then aliases else array_append(aliases, %s) end,
                          alias_norms = case when not %s or alias_norms @> array[%s] then alias_norms
                                             else array_append(alias_norms, %s) end
                    where org_id = %s and breach_core.norm_name_cjk(display_name) is not null""",
                (alias[0], alias[0], alias[2], alias[1], alias[1], org_id))


_TAKE_OVER_SQL = """update breach_core.organizations
                        set display_name = %s, norm_name = %s, domain = %s, country = %s, sector = %s,
                            sec_cik = coalesce(%s, sec_cik), created_by_source = null
                      where org_id = %s
                        and created_by_source in (select source_id from breach_core.private_sources)"""


def _take_over(cur, org_id, name, domain, country, sector, cik):
    """A public source matched an organisation a private source created: its own values replace the
    private ones (a no-op for any other organisation)."""
    cur.execute(_TAKE_OVER_SQL, (name.strip()[:300], norm_name(name), domain, country, sector, cik, org_id))


def find_or_create_org(cur, *, name: str, domain: str | None = None, cik: str | None = None,
                       country: str | None = None, sector: str | None = None,
                       name_en: str | None = None, name_en_in_text: bool = False,
                       create: bool = True) -> tuple[str | None, str]:
    """(org_id, how) where how is 'sec_cik' | 'domain' | 'name' | 'name_en' | 'new'. With create=False (a
    follow-up, which may only attach) an organisation that is not found is (None, 'not_found')."""
    nn = norm_name(name)
    domain = norm_domain(domain)
    alias = _alias(name_en, nn, name, name_en_in_text)
    if cik:
        cur.execute("select org_id from breach_core.organizations where sec_cik = %s", (cik,))
        r = cur.fetchone()
        if r:
            _take_over(cur, r[0], name, domain, country, sector, cik)
            _add_alias(cur, r[0], alias)
            return r[0], "sec_cik"
    if domain:
        cur.execute("select org_id from breach_core.organizations where domain = %s order by created_at limit 1", (domain,))
        r = cur.fetchone()
        if r:
            if cik:
                cur.execute("update breach_core.organizations set sec_cik = coalesce(sec_cik, %s) where org_id = %s", (cik, r[0]))
            _take_over(cur, r[0], name, domain, country, sector, cik)
            _add_alias(cur, r[0], alias)
            return r[0], "domain"
    # By name: the organisation's own normalised name first, then a match key another language
    # gave it, then this row's alias - only if it is a key - against names and keys stored (0130).
    # `alias_norms @> array[...]` rather than `= any(...)`, so the GIN index serves it.
    steps = [(nn, "name", "norm_name = %s", 1), (nn, "name", "alias_norms @> array[%s]", 1)]
    if alias and alias[2]:
        steps.append((alias[1], "name_en", "(norm_name = %s or alias_norms @> array[%s])", 2))
    for key, how, where, n in steps:
        if not key or ("alias_norms" in where and len(key.replace(" ", "")) < MIN_ALIAS_LEN):
            continue
        cur.execute(f"""select org_id from breach_core.organizations
                         where {where} and coalesce(country, '') = coalesce(%s, '')
                           and (%s::text is null or sec_cik is null or sec_cik = %s)
                         order by created_at limit 1""", (key,) * n + (country, cik, cik))
        r = cur.fetchone()
        if r:
            cur.execute("""update breach_core.organizations set
                               domain = coalesce(domain, %s), sec_cik = coalesce(sec_cik, %s),
                               sector = coalesce(sector, %s)
                            where org_id = %s""", (domain, cik, sector, r[0]))
            _take_over(cur, r[0], name, domain, country, sector, cik)
            _add_alias(cur, r[0], alias)
            return r[0], how
    if not create:
        return None, "not_found"
    cur.execute("""insert into breach_core.organizations (display_name, norm_name, domain, country, sector, sec_cik,
                                                          aliases, alias_norms)
                   values (%s,%s,%s,%s,%s,%s,%s,%s) returning org_id""",
                (name.strip()[:300], nn, domain, country, sector, cik,
                 [alias[0]] if alias else [], [alias[1]] if alias and alias[2] else []))
    return cur.fetchone()[0], "new"


def _override(cur, source_id: str, record_id: str, doc: str):
    cur.execute("""select incident_id from breach_core.match_overrides
                    where source_id = %s and source_record_id = %s and doc_sha256 = %s""",
                (source_id, record_id or "", doc or ""))
    r = cur.fetchone()
    return (True, r[0]) if r else (False, None)


def already_linked(cur, source_id: str, record_id: str = "", doc: str = ""):
    cur.execute("""select incident_id from breach_core.incident_sources
                    where source_id = %s and source_record_id = %s and doc_sha256 = %s""",
                (source_id, record_id or "", doc or ""))
    r = cur.fetchone()
    return r[0] if r else None


def coarse_window(year: int, month: int | None) -> tuple[date, date]:
    """The dates a coarse breach date stands for (dates audit fix 2). A year matches its own year and reaches
    one month across each New Year ("the 2019 breach" can be one stated as 2018-12-30 or 2020-01-02); a month
    matches itself and its neighbours, which crosses the Dec/Jan boundary the same way."""
    if month is None:
        return date(year - 1, 12, 1), date(year + 1, 1, 31)
    lo = date(year, month, 1) - timedelta(days=1)
    hi = date(year + (month == 12), month % 12 + 1, 1)
    hi_end = date(hi.year + (hi.month == 12), hi.month % 12 + 1, 1) - timedelta(days=1)
    return date(lo.year, lo.month, 1), hi_end


def in_coarse(d: date | None, coarse) -> bool:
    return bool(d and coarse) and any(lo <= d <= hi for lo, hi in (coarse_window(y, m) for y, m in coarse))


def matches_coarse(ev: date | None, pub: date, coarse) -> bool:
    """Does an existing incident fall in a coarse breach date? By its event date when it has one; an incident
    known only by its filing date (HHS, California) matches when it was filed in the window or within
    FILING_LAG after it - a breach in June 2024 filed in October 2024 is the same breach."""
    if not coarse:
        return False
    if ev:
        return in_coarse(ev, coarse)
    return any(lo <= pub <= hi + FILING_LAG for lo, hi in (coarse_window(y, m) for y, m in coarse))


def resolve_incident(cur, *, org_id: str, org_how: str, source_id: str, record_id: str = "",
                     doc: str = "", event_date: date | None, public_date: date,
                     coarse: list[tuple[int, int | None]] | None = None) -> tuple[str, str]:
    """(incident_id, match_method) for this source row, creating the incident if needed, and
    recording the link. Idempotent: a row already linked returns its incident unchanged.

    coarse (dates audit fix 2): the breach years / year-months the document grounds ("the 2019 breach").
    When the row states no full event date, an incident of the same organisation whose own date (its event
    date, else its first public date) falls in a coarse window is matched FIRST - same organisation and same
    year, by the rules above (a hard key merges, a name links) - before the 90-day window around the
    article's date, which is what made a 2025 ruling on the 2019 Capital One breach a new 2025 incident."""
    linked = already_linked(cur, source_id, record_id, doc)
    if linked:
        return linked, "source_key"
    has, forced = _override(cur, source_id, record_id, doc)
    method, incident, dup_of = None, None, None
    if has and forced:
        incident, method = forced, "manual"
    elif not has:
        cur.execute("""select incident_id, event_date, first_public_date,
                              incident_id in (select incident_id from breach_core.private_only_incidents)
                         from breach_core.incidents
                        where org_id = %s order by first_public_date""", (org_id,))
        rows = cur.fetchall()
        use_coarse = bool(coarse) and not event_date
        if use_coarse:     # coarse matches first, each group in first-public order (a stable sort)
            rows.sort(key=lambda r: not matches_coarse(r[1], r[2], coarse))
        for inc_id, ev, pub, private_only in rows:
            if event_date and ev:
                close, same = abs(ev - event_date) <= EVENT_WINDOW, ev == event_date
            elif use_coarse and matches_coarse(ev, pub, coarse):
                close, same = True, False
            else:
                close, same = abs(pub - public_date) <= PUBLIC_WINDOW, False
            if not close:
                continue
            if org_how in ("sec_cik", "domain"):
                incident, method = inc_id, org_how
                break
            if same:
                incident, method = inc_id, "event_window"
                break
            if not private_only:      # never hide a public row behind an invisible one (0137)
                dup_of = dup_of or inc_id
        if dup_of:
            cur.execute("select norm_name from breach_core.organizations where org_id = %s", (org_id,))
            row = cur.fetchone()
            if row and (row[0] or "").startswith(CARD_ISSUERS):
                dup_of = None
    if incident is None:
        cur.execute("""insert into breach_core.incidents (org_id, event_date, first_public_date, possible_duplicate_of)
                       values (%s,%s,%s,%s) returning incident_id""",
                    (org_id, event_date, public_date, dup_of))
        incident, method = cur.fetchone()[0], method or "new"
    else:
        # an incident only private sources knew takes this (public) source's dates: no private date surfaces
        cur.execute("""update breach_core.incidents set
                           event_date = case when incident_id in (select incident_id from breach_core.private_only_incidents)
                                             then %s else coalesce(event_date, %s) end,
                           first_public_date = case when incident_id in (select incident_id from breach_core.private_only_incidents)
                                                    then %s else least(first_public_date, %s) end,
                           updated_at = now()
                        where incident_id = %s""", (event_date, event_date, public_date, public_date, incident))
    cur.execute("""insert into breach_core.incident_sources (incident_id, source_id, source_record_id, doc_sha256, match_method)
                   values (%s,%s,%s,%s,%s) on conflict do nothing""",
                (incident, source_id, record_id or "", doc or "", method))
    return incident, method


def attach_follow_up(cur, *, org_id: str | None, name: str, source_id: str, doc: str, event_date: date | None,
                     coarse: list[tuple[int, int | None]] | None, public_date: date) -> tuple[str | None, str]:
    """A follow-up document (doc_kind: lawsuit, settlement, fine, sentencing, anniversary, re-notice ...) is
    ATTACH-ONLY: (incident_id, how) of an EXISTING incident of this organisation, or (None, reason). It never
    creates an incident and never moves an incident's dates - a ruling in 2025 is not news of a 2025 breach.

    Which incident, in order: the stated full event date (within 30 days); else a coarse breach year/month;
    else, with no date at all, an incident first public within 90 days of the article (an update to a recent
    breach), else the organisation's only incident. A stated date that matches nothing is not overridden by
    "the only incident" - the dates disagree, so a person decides (press_review). Private-only incidents are
    never targets (attaching a public source would publish them), nor are suppressed ones.

    WHOSE incidents: the organisation found (org_id, by the usual identity rules) AND every organisation with the
    same normalised name. An article rarely states the country a regulator row carries (live: a press "DaVita"
    with no country beside the filed "DaVita Inc.", US), and the country rule exists to stop two incidents being
    MERGED by name; a follow-up creates nothing, and a name shared by two breaches with no date to choose between
    them is "ambiguous" and goes to a person. Structured (regulator / index / leak) incidents are preferred,
    then roots, then the earliest."""
    linked = already_linked(cur, source_id, "", doc)
    if linked:
        return linked, "source_key"
    has, forced = _override(cur, source_id, "", doc)
    if has:
        if not forced:
            return None, "override_says_new"
        target, how = forced, "manual"
    else:
        nn = norm_name(name)
        cur.execute("""select i.incident_id, i.event_date, i.first_public_date, i.possible_duplicate_of is null
                         from breach_core.incidents i join breach_core.organizations o on o.org_id = i.org_id
                        where (i.org_id = %s or (o.norm_name = %s and %s <> ''))
                          and not i.suppressed and i.first_public_date <= %s
                          and i.incident_id not in (select incident_id from breach_core.private_only_incidents)
                        order by not (i.regulator_filed or i.victim_confirmed or exists (
                                     select 1 from breach_core.incident_sources s join breach_core.sources src using (source_id)
                                      where s.incident_id = i.incident_id
                                        and src.kind in ('regulator', 'breach_index', 'leak_tracker'))),
                                 i.possible_duplicate_of is not null, i.first_public_date, i.incident_id""",
                    (org_id, nn, nn, public_date))
        rows = cur.fetchall()
        target, how = None, "no_matching_incident"
        if event_date:
            # an incident with its own event date: within 30 days; one known only by its filing date (HHS
            # lists no breach date): filed within FILING_LAG after the stated breach
            hit = [r for r in rows if r[1] and abs(r[1] - event_date) <= EVENT_WINDOW] or \
                  [r for r in rows if not r[1] and timedelta(0) <= r[2] - event_date <= FILING_LAG]
            target, how = (hit[0][0], "event_window") if hit else (None, "no_matching_incident")
        elif coarse:
            hit = [r for r in rows if matches_coarse(r[1], r[2], coarse)]
            target, how = (hit[0][0], "event_year") if hit else (None, "no_matching_incident")
        else:
            near = [r for r in rows if abs(r[2] - public_date) <= PUBLIC_WINDOW]
            roots = [r for r in rows if r[3]]
            if near:
                target, how = near[0][0], "public_window"
            elif len(roots) == 1:
                target, how = roots[0][0], "only_incident"
            elif roots:
                how = "ambiguous"
        if target is None:
            return None, how
    cur.execute("""insert into breach_core.incident_sources (incident_id, source_id, source_record_id, doc_sha256, match_method)
                   values (%s,%s,'',%s,'follow_up') on conflict do nothing""", (target, source_id, doc or ""))
    return target, how


FLAG_FOR_BASIS = {"regulator_filing": "regulator_filed", "victim_statement": "victim_confirmed",
                  "news_citing_victim": "media_reported", "news": "media_reported",
                  "threat_actor_claim": "actor_claimed"}


def set_flag(cur, incident_id: str, basis: str) -> None:
    flag = FLAG_FOR_BASIS.get(basis)
    if flag:
        cur.execute(f"update breach_core.incidents set {flag} = true, updated_at = now() where incident_id = %s and not {flag}",
                    (incident_id,))


def value_items(field: str, value_text) -> list[str] | None:
    """The items a data_types value lists, as reconcile.split_data_types reads them (0170): stored on the claim
    when it is filed, so the list's SQL reads the one split definition without waiting for a run."""
    if field != "data_types":
        return None
    from .reconcile import split_data_types
    return split_data_types(value_text)


def add_claim(cur, *, incident_id: str, field: str, value_num=None, value_text=None, unit="none",
              qualifier="not_applicable", as_of: date, basis: str, source_id: str,
              source_record_id: str | None = None, doc_sha256: str | None = None, quote=None,
              quote_start=None, quote_end=None, subject_match=None, extraction_id=None,
              accepted=True, reject_reason=None, money_kind=None, currency=None, amount_usd=None,
              fx_rate=None, fx_date=None, fx_source=None) -> None:
    cur.execute(
        """insert into breach_core.claims (incident_id, field, value_num, value_text, unit, qualifier,
               money_kind, currency, amount_usd, fx_rate, fx_date, fx_source, as_of, basis, source_id,
               source_record_id, doc_sha256, quote, quote_start, quote_end, subject_match,
               extraction_id, accepted, reject_reason, value_items)
           values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
           on conflict do nothing""",
        (incident_id, field, value_num, value_text, unit, qualifier, money_kind, currency,
         amount_usd, fx_rate, fx_date, fx_source, as_of, basis, source_id, source_record_id,
         doc_sha256, quote, quote_start, quote_end, subject_match, extraction_id, accepted,
         reject_reason, value_items(field, value_text)))


# ---- batched form ------------------------------------------------------------------------------
import uuid  # noqa: E402

_CLAIM_SQL = """insert into breach_core.claims (incident_id, field, value_num, value_text, unit, qualifier,
               money_kind, currency, amount_usd, fx_rate, fx_date, fx_source, as_of, basis, source_id,
               source_record_id, doc_sha256, quote, quote_start, quote_end, subject_match,
               extraction_id, accepted, reject_reason, value_items)
           values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
           on conflict do nothing"""


class Resolver:
    """The rules above, unchanged, for a batch of structured rows.

    MEASURED 2026-10-14: the per-row functions cost about a dozen round trips per regulator row,
    and a GitHub runner sits ~100 ms from the database, so Washington's 1,000 rows took 15+
    minutes and California's 5,300 would outlive the job. This reads the organisations, incidents,
    links and overrides once, decides in memory, generates ids client-side and sends every write
    in one pipelined batch. Same inputs, same decisions (tests run both paths).

    passive=True is for a private source (see PRIVATE SOURCES above): it creates its own rows and links to
    existing ones, but never updates a row it did not create. id_namespace makes the ids it creates a
    function of the source record (uuid5), so re-normalising the same raw layer into an empty core gives
    the same ids, and the same links (curated_export renormalise)."""

    def __init__(self, cur, *, passive: bool = False, id_namespace: uuid.UUID | None = None):
        self.cur = cur
        self.passive, self.ns = passive, id_namespace
        self.writes: list[tuple[str, tuple]] = []
        cur.execute("""select org_id, norm_name, domain, country, sec_cik, alias_norms,
                              created_by_source in (select source_id from breach_core.private_sources), sector
                         from breach_core.organizations
                        order by created_at, org_id""")
        self.by_cik, self.by_domain, self.by_name, self.by_alias = {}, {}, {}, {}
        self.org_cik, self.org_nn, self.org_sector, self.name_count = {}, {}, {}, {}
        self.private_orgs: set = set()     # organisations a private source created; a public match takes them over
        for oid, nn, dom, ctry, cik, aliases, private, sector in cur.fetchall():
            if private:
                self.private_orgs.add(oid)
            self._index_org(oid, nn, dom, ctry, cik, sector)
            for an in aliases or ():
                self.by_alias.setdefault((an, ctry or ""), oid)
        cur.execute("""select org_id, incident_id, event_date, first_public_date from breach_core.incidents
                        order by first_public_date, incident_id""")
        self.incidents: dict = {}
        for oid, iid, ev, pub in cur.fetchall():
            self.incidents.setdefault(oid, []).append([iid, ev, pub])
        cur.execute("select source_id, source_record_id, doc_sha256, incident_id from breach_core.incident_sources")
        self.linked = {(s, r, d): i for s, r, d, i in cur.fetchall()}
        self.inc_sources: dict = {}
        for (s, _r, _d), i in self.linked.items():
            self.inc_sources.setdefault(i, set()).add(s)
        cur.execute("select source_id, source_record_id, doc_sha256, incident_id from breach_core.match_overrides")
        self.overrides = {(s, r, d): i for s, r, d, i in cur.fetchall()}
        cur.execute("select incident_id from breach_core.private_only_incidents")
        self.private_only = {r[0] for r in cur.fetchall()}
        self.flags: set = set()

    def _index_org(self, oid, nn, dom, ctry, cik, sector=None):
        if cik:
            self.by_cik.setdefault(cik, oid)
        if dom:
            self.by_domain.setdefault(dom, oid)
        self.by_name.setdefault((nn, ctry or ""), oid)
        self.org_cik[oid] = cik
        self.org_nn[oid] = nn or ""
        self.org_sector[oid] = sector
        if nn:
            self.name_count[nn] = self.name_count.get(nn, 0) + 1

    def _new_id(self, kind: str, seed: str | None):
        return uuid.uuid5(self.ns, f"{kind}:{seed}") if self.ns and seed else uuid.uuid4()

    def org(self, *, name, domain=None, cik=None, country=None, sector=None, seed=None, source_id=None,
            aliases=()):
        """source_id is passed by a private source only: it is recorded as the creator of a new row.

        aliases: other names the same filing writes for the organisation ("A LLC d/b/a B"). When the
        full name, CIK and domain find nothing, an alias that is an existing organisation's name (or
        match key) in the same country finds it ("alias") - when distinctive (MIN_DBA_LEN). Never written anywhere, never a hard key:
        "alias" links incidents only as possible duplicates."""
        if aliases and not self._found(name, domain, cik, country):
            hit = self._alias_hit(name, aliases, country)
            if hit is not None:
                return hit, "alias"
        oid, how = self._org(name=name, domain=domain, cik=cik, country=country, sector=sector, seed=seed,
                             source_id=source_id)
        if not self.passive and oid in self.private_orgs:
            self.writes.append((_TAKE_OVER_SQL, (name.strip()[:300], norm_name(name), norm_domain(domain), country,
                                                 sector, cik, oid)))
            self.private_orgs.discard(oid)
        return oid, how

    def _found(self, name, domain, cik, country) -> bool:
        """Would _org find an existing organisation (by CIK, domain, name or match key)?"""
        nn, dom = norm_name(name), norm_domain(domain)
        if (cik and cik in self.by_cik) or (dom and dom in self.by_domain):
            return True
        if not nn:
            return False
        key = (nn, country or "")
        return key in self.by_name or (len(nn.replace(" ", "")) >= MIN_ALIAS_LEN and key in self.by_alias)

    def _alias_hit(self, name, aliases, country):
        full = norm_name(name)
        for k in dict.fromkeys(norm_name(a) for a in aliases):
            if k == full or len(k.split()) < 2 or len(k.replace(" ", "")) < MIN_DBA_LEN:
                continue
            if self.name_count.get(k, 0) != 1:
                continue
            hit = self.by_name.get((k, country or ""))
            # an organisation only a private source created is taken over by a full-name match only
            if hit is None or hit in self.private_orgs:
                continue
            sec = (self.org_sector.get(hit) or "").lower()
            if sec and not sec.startswith("health"):
                continue
            return hit
        return None

    def _org(self, *, name, domain, cik, country, sector, seed, source_id):
        nn, domain = norm_name(name), norm_domain(domain)
        if cik and cik in self.by_cik:
            return self.by_cik[cik], "sec_cik"
        if domain and domain in self.by_domain:
            oid = self.by_domain[domain]
            if cik and not self.passive:
                self.writes.append(("update breach_core.organizations set sec_cik = coalesce(sec_cik, %s) where org_id = %s", (cik, oid)))
                self.by_cik.setdefault(cik, oid)
                self.org_cik[oid] = self.org_cik.get(oid) or cik
            return oid, "domain"
        if nn:
            oid = self.by_name.get((nn, country or ""))
            if oid is None and len(nn.replace(" ", "")) >= MIN_ALIAS_LEN:
                oid = self.by_alias.get((nn, country or ""))     # an alias another language gave (0130)
            if oid and (cik is None or self.org_cik.get(oid) in (None, cik)):
                if self.passive:
                    return oid, "name"
                self.writes.append(("""update breach_core.organizations set domain = coalesce(domain, %s),
                                          sec_cik = coalesce(sec_cik, %s), sector = coalesce(sector, %s)
                                       where org_id = %s""", (domain, cik, sector, oid)))
                if domain:
                    self.by_domain.setdefault(domain, oid)
                if cik:
                    self.by_cik.setdefault(cik, oid)
                    self.org_cik[oid] = self.org_cik.get(oid) or cik
                return oid, "name"
        oid = self._new_id("org", seed)
        self.writes.append(("""insert into breach_core.organizations (org_id, display_name, norm_name, domain, country, sector, sec_cik,
                                                                     created_by_source)
                               values (%s,%s,%s,%s,%s,%s,%s,%s)""", (oid, name.strip()[:300], nn, domain, country, sector, cik,
                                                                    source_id if self.passive else None)))
        if self.passive:
            self.private_orgs.add(oid)
        self._index_org(oid, nn, domain, country, cik, sector)
        return oid, "new"

    def incident(self, *, org_id, org_how, source_id, record_id="", doc="", event_date, public_date):
        key = (source_id, record_id or "", doc or "")
        if key in self.linked:
            return self.linked[key], "source_key"
        method = incident = dup_of = None
        hhs_near = None                     # (gap, incident) of the nearest state-AG incident in HHS_DUP_WINDOW
        if key in self.overrides and self.overrides[key]:
            incident, method = self.overrides[key], "manual"
        elif key not in self.overrides:
            for inc in self.incidents.get(org_id, []):
                inc_id, ev, pub = inc
                if event_date and ev:
                    close, same = abs(ev - event_date) <= EVENT_WINDOW, ev == event_date
                else:
                    close, same = abs(pub - public_date) <= PUBLIC_WINDOW, False
                if not close and source_id == "hhs_ocr" and org_how not in ("sec_cik", "domain"):
                    gap = abs(pub - public_date)
                    srcs = self.inc_sources.get(inc_id, set())
                    if gap <= HHS_DUP_WINDOW and srcs & STATE_AG_SOURCES and "hhs_ocr" not in srcs \
                            and inc_id not in self.private_only and (hhs_near is None or gap < hhs_near[0]):
                        hhs_near = (gap, inc_id)    # a possible duplicate only, never a merge (HHS_DUP_WINDOW)
                    continue
                if not close:
                    continue
                if org_how in ("sec_cik", "domain"):
                    incident, method = inc_id, org_how
                    break
                if same:
                    incident, method = inc_id, "event_window"
                    break
                if source_id == "hhs_ocr":
                    # Owner 2026-12-20 (0215): inside PUBLIC_WINDOW too, an HHS filing is a possible duplicate only of
                    # the nearest state-AG incident - never of a press, index or other HHS row, which took 401 filings
                    # out of the regulator series. A press row about the filing is the duplicate instead (0215).
                    gap = abs(pub - public_date)
                    srcs = self.inc_sources.get(inc_id, set())
                    if srcs & STATE_AG_SOURCES and "hhs_ocr" not in srcs \
                            and inc_id not in self.private_only and (hhs_near is None or gap < hhs_near[0]):
                        hhs_near = (gap, inc_id)
                    continue
                if self.passive or inc_id not in self.private_only:   # never hide a public row behind an invisible one
                    dup_of = dup_of or inc_id
        if dup_of is None and incident is None and hhs_near is not None:
            dup_of = hhs_near[1]
        if dup_of and self.org_nn.get(org_id, "").startswith(CARD_ISSUERS):
            dup_of = None
        if incident is None:
            incident, method = self._new_id("incident", f"{source_id}:{record_id or ''}:{doc or ''}"), method or "new"
            self.writes.append(("""insert into breach_core.incidents (incident_id, org_id, event_date, first_public_date, possible_duplicate_of)
                                   values (%s,%s,%s,%s,%s)""", (incident, org_id, event_date, public_date, dup_of)))
            self.incidents.setdefault(org_id, []).append([incident, event_date, public_date])
            if self.passive:
                self.private_only.add(incident)
        elif self.passive:
            pass                       # a private source never moves another source's row
        elif incident in self.private_only:
            # an incident only private sources knew takes this public source's dates
            self.writes.append(("""update breach_core.incidents set event_date = %s, first_public_date = %s, updated_at = now()
                                   where incident_id = %s""", (event_date, public_date, incident)))
            self.private_only.discard(incident)
            for inc in self.incidents.get(org_id, []):
                if inc[0] == incident:
                    inc[1], inc[2] = event_date, public_date
        else:
            self.writes.append(("""update breach_core.incidents set event_date = coalesce(event_date, %s),
                                      first_public_date = least(first_public_date, %s), updated_at = now()
                                   where incident_id = %s""", (event_date, public_date, incident)))
            for inc in self.incidents.get(org_id, []):
                if inc[0] == incident:
                    inc[1] = inc[1] or event_date
                    inc[2] = min(inc[2], public_date)
        self.writes.append(("""insert into breach_core.incident_sources (incident_id, source_id, source_record_id, doc_sha256, match_method)
                               values (%s,%s,%s,%s,%s) on conflict do nothing""",
                            (incident, source_id, record_id or "", doc or "", method)))
        self.linked[key] = incident
        self.inc_sources.setdefault(incident, set()).add(source_id)
        return incident, method

    def flag(self, incident_id, basis):
        flag = FLAG_FOR_BASIS.get(basis)
        if flag and (incident_id, flag) not in self.flags:
            self.flags.add((incident_id, flag))
            self.writes.append((f"update breach_core.incidents set {flag} = true, updated_at = now() where incident_id = %s and not {flag}",
                                (incident_id,)))

    def claim(self, *, incident_id, field, value_num=None, value_text=None, unit="none",
              qualifier="not_applicable", as_of, basis, source_id, source_record_id=None):
        self.writes.append((_CLAIM_SQL, (incident_id, field, value_num, value_text, unit, qualifier, None, None,
                                         None, None, None, None, as_of, basis, source_id, source_record_id,
                                         None, None, None, None, None, None, True, None,
                                         value_items(field, value_text))))

    def flush(self):
        if not self.writes:
            return 0
        n = len(self.writes)
        with self.cur.connection.pipeline():
            for sql, params in self.writes:
                self.cur.execute(sql, params)
        self.writes = []
        return n
