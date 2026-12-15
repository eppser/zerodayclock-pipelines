"""Pure logic for the agentic-C2 pipeline: the Shodan rule config, and the parsers that turn
the two sources' responses into counts. No I/O beyond reading the config file, no database.

ADDRESSES (owner decision 2026-12-14, migration 0210). Both sources now name the address behind
every console: offensive.agency lists one per record, and Shodan's `ip` facet names the address of
every service a rule matches. Counting is per address: an address counts once for a framework and
may count for several. A decoy (Shodan's honeypot tag on any matched service, or more matched
services than `max_services_per_ip`) is left out of every count. Addresses leave this module only
towards the private table (db.upsert_hosts); nothing here formats one for a log or the report.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import json
import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

CONFIG_PATH = Path(__file__).with_name("shodan_queries.toml")
SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
#: Shodan refuses a larger asn facet on the oss plan ("Facet size too big").
ASN_FACET_CAP = 1000
#: Per-network breakdown only. Shodan's network and country facets are separate marginals and
#: cannot be crossed, and nothing here needs the country one.
FACETS = f"asn:{ASN_FACET_CAP}"
#: The ip facet names the address behind every matched service (Membership plan and above; the
#: oss plan answers 403). Capped at 1,000 values per request (measured 2026-12-14: "Facet size too
#: big for current subscription (limit: 1000)"), so a rule with more addresses is split.
IP_FACET_CAP = 1000
IP_FACETS = f"ip:{IP_FACET_CAP}"
#: How a rule too large for one ip facet is split, in order. Each split is a partition: one query
#: per listed value plus one for everything else, so the parts add up to the whole.
SPLIT_FIELDS = ("port", "country", "asn", "org")
SPLIT_FACET_SIZE = 50
HONEYPOT = "tag:honeypot"


class ConfigError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Rule:
    ordinal: int            # 1-based position inside its framework
    match: str
    exclude: str | None     # the term later rules subtract; None = cannot be negated
    anchor: bool = False


@dataclass(frozen=True, slots=True)
class Framework:
    slug: str
    name: str
    rules: tuple[Rule, ...]


@dataclass(frozen=True, slots=True)
class Config:
    window_days: int
    min_interval_seconds: float
    frameworks: tuple[Framework, ...]
    sha256: str
    max_services_per_ip: int = 20

    @property
    def rule_count(self) -> int:
        return sum(len(f.rules) for f in self.frameworks)


def load_config(path: Path = CONFIG_PATH) -> Config:
    raw = path.read_bytes()
    return parse_config(raw)


def parse_config(raw: bytes) -> Config:
    try:
        doc = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"shodan_queries.toml does not parse: {exc}") from exc
    window = doc.get("window_days")
    interval = doc.get("min_interval_seconds")
    if not isinstance(window, int) or not 1 <= window <= 30:
        raise ConfigError("window_days must be an integer between 1 and 30")
    if not isinstance(interval, (int, float)) or interval < 1.0:
        raise ConfigError("min_interval_seconds must be at least 1.0 (Shodan allows 1 request/second)")
    ceiling = doc.get("max_services_per_ip", 20)
    if not isinstance(ceiling, int) or isinstance(ceiling, bool) or ceiling < 2:
        raise ConfigError("max_services_per_ip must be an integer of at least 2")
    frameworks, seen, anchors = [], set(), 0
    for fw in doc.get("framework", []):
        slug, name = fw.get("slug"), fw.get("name")
        if not isinstance(slug, str) or not SLUG.match(slug):
            raise ConfigError(f"framework slug {slug!r} must match {SLUG.pattern}")
        if slug in seen:
            raise ConfigError(f"framework {slug!r} is defined twice")
        seen.add(slug)
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"framework {slug!r} has no name")
        entries = fw.get("rules") or []
        if not entries:
            raise ConfigError(f"framework {slug!r} has no rules")
        rules, matches = [], set()
        for i, r in enumerate(entries, 1):
            match = r.get("match")
            if not isinstance(match, str) or not match.strip():
                raise ConfigError(f"{slug} rule {i}: match is empty")
            if match in matches:
                raise ConfigError(f"{slug} rule {i}: {match!r} is listed twice")
            matches.add(match)
            # A date filter belongs to the pipeline (it is the window); a key never belongs here.
            if re.search(r"\b(after|before|key)\s*[:=]", match):
                raise ConfigError(f"{slug} rule {i}: a rule must not carry after:, before: or key=")
            exclude = r.get("exclude", match)
            if exclude is False:
                exclude = None
                if i != len(entries):
                    raise ConfigError(f"{slug} rule {i}: exclude = false is only allowed on the last "
                                      "rule, because later rules could not subtract it")
            elif not isinstance(exclude, str) or not exclude.strip():
                raise ConfigError(f"{slug} rule {i}: exclude must be a search term or false")
            elif exclude.lstrip().startswith(("-", '"')) or " " in _outside_quotes(exclude):
                # `-a b` would negate only `a`; a bare quoted phrase cannot be negated by Shodan.
                raise ConfigError(f"{slug} rule {i}: exclude must be one filter:value term")
            anchor = bool(r.get("anchor", False))
            anchors += anchor
            rules.append(Rule(i, match, exclude, anchor))
        frameworks.append(Framework(slug, name.strip(), tuple(rules)))
    if not frameworks:
        raise ConfigError("the config defines no framework")
    if anchors < 1:
        raise ConfigError("mark at least one rule anchor = true")
    return Config(window, float(interval), tuple(frameworks), hashlib.sha256(raw).hexdigest(), ceiling)


def _outside_quotes(term: str) -> str:
    return re.sub(r'"[^"]*"', "", term)


def window_start(day: date, window_days: int) -> date:
    """First day of the window ending on `day`, inclusive at both ends."""
    return day - timedelta(days=window_days - 1)


def build_queries(fw: Framework, day: date, window_days: int) -> list[tuple[Rule, str]]:
    """The exact query string for each rule: its match, minus every earlier rule, inside the
    window. Shodan's `after:` is inclusive of the date given (measured 2026-11-25: after:18/11
    plus before:18/11 added up to the unfiltered total with the 18th on the `after` side)."""
    since = window_start(day, window_days).strftime("%d/%m/%Y")
    out, excluded = [], []
    for rule in fw.rules:
        parts = [rule.match, *(f"-{e}" for e in excluded), f"after:{since}"]
        out.append((rule, " ".join(parts)))
        if rule.exclude is not None:
            excluded.append(rule.exclude)
    return out


# ---- Shodan responses ---------------------------------------------------------

@dataclass(slots=True)
class Count:
    total: int | None = None
    asn: dict[int, int] = field(default_factory=dict)
    asn_truncated: bool = False
    error: str | None = None
    #: address -> services matched on it (ip facet). Canonical text form, never logged.
    ips: dict[str, int] = field(default_factory=dict)
    ip_buckets: int = 0                       # values the facet returned, readable or not
    #: Any other facet asked for: name -> [(value, count)], in Shodan's order. Used to split.
    values: dict[str, list[tuple[object, int]]] = field(default_factory=dict)

    @property
    def ips_complete(self) -> bool:
        """Every service of the total is accounted to an address."""
        return self.total is not None and sum(self.ips.values()) >= self.total


def parse_count(body: bytes | None, error: str | None) -> Count:
    if error is not None or body is None:
        return Count(error=error or "no body")
    try:
        doc = json.loads(body)
    except ValueError:
        return Count(error="response is not JSON")
    if not isinstance(doc, dict):
        return Count(error="response is not an object")
    if doc.get("error"):
        return Count(error=f"Shodan: {str(doc['error'])[:160]}")
    total = doc.get("total")
    if not isinstance(total, int) or isinstance(total, bool) or total < 0:
        return Count(error="response carries no total")
    c = Count(total=total)
    facets = doc.get("facets") or {}
    for f in facets.get("asn") or []:
        m = re.fullmatch(r"(?i)as(\d{1,10})", str(f.get("value", "")))
        n = f.get("count")
        if m and isinstance(n, int) and n > 0:
            c.asn[int(m.group(1))] = c.asn.get(int(m.group(1)), 0) + n
    c.asn_truncated = len(facets.get("asn") or []) >= ASN_FACET_CAP
    ips = facets.get("ip") or []
    c.ip_buckets = len(ips)
    for f in ips:
        ip, n = canonical_ip(f.get("value") if isinstance(f, dict) else None), f.get("count") if isinstance(f, dict) else None
        if ip and isinstance(n, int) and not isinstance(n, bool) and n > 0:
            c.ips[ip] = c.ips.get(ip, 0) + n
    for name, vals in facets.items():
        if name in ("asn", "ip") or not isinstance(vals, list):
            continue
        c.values[name] = [(v.get("value"), v.get("count")) for v in vals
                          if isinstance(v, dict) and isinstance(v.get("count"), int)]
    return c


def canonical_ip(v) -> str | None:
    """The address in its one canonical text form, or None if `v` is not a single address."""
    try:
        return str(ipaddress.ip_address(str(v).strip())) if v is not None else None
    except ValueError:
        return None


def split_term(field_name: str, value) -> str | None:
    """`field:value` as a Shodan filter, or None if the value cannot be written as one (it would
    need a quote inside quotes). Numbers are bare; text is quoted."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return f"{field_name}:{value}"
    text = str(value).strip()
    if not text or '"' in text or "\\" in text:
        return None
    return f'{field_name}:"{text}"'


def split_queries(query: str, field_name: str, values: list) -> list[str] | None:
    """A partition of `query`: one query per value, then one for everything else. None when a
    value cannot be written as a filter (the partition would not be exact)."""
    terms = [split_term(field_name, v) for v in values]
    if not terms or any(t is None for t in terms):
        return None
    return [f"{query} {t}" for t in terms] + [f"{query} " + " ".join(f"-{t}" for t in terms)]


# ---- addresses: decoys and the three counts -----------------------------------------

@dataclass(slots=True)
class ShodanFramework:
    """One framework's rules, resolved to addresses. `services` sums every rule (the rules are
    mutually exclusive, so a service is never in two). `honeypot` = addresses on which a matched
    service carries Shodan's honeypot tag."""
    slug: str
    services: Counter = field(default_factory=Counter)       # address -> services matched
    honeypot: set = field(default_factory=set)
    complete: bool = True                                    # every rule answered and resolved


def find_decoys(frameworks: list[ShodanFramework], max_services_per_ip: int) -> dict[str, str]:
    """address -> why it is a decoy. A honeypot tag on any matched service makes the whole address
    one: the decoy measured on 2026-12-14 had the tag on 1,460 of its 1,646 services, so dropping
    tagged services alone would have kept 186 of them. An address carrying more matched services
    than the ceiling across all frameworks is one too: the most a real console was seen on is 4."""
    out: dict[str, str] = {}
    total: Counter = Counter()
    for f in frameworks:
        total.update(f.services)
        for ip in f.honeypot:
            out[ip] = "shodan_honeypot_tag"
    for ip, n in total.items():
        if n > max_services_per_ip:
            out.setdefault(ip, "too_many_services")
    return out


def shodan_counts(frameworks: list[ShodanFramework], decoys: dict[str, str],
                  asn_of: dict[str, int]) -> tuple[dict[tuple[str, str], int], dict[tuple[str, int, str], int]]:
    """Framework totals and per-network services for the frameworks Shodan answered in full.
    services_7d and addresses_7d per framework; '*' = distinct addresses over every framework.
    Per network the value stays SERVICES (the unit the page labels), decoys removed."""
    fw_values: dict[tuple[str, str], int] = {}
    networks: Counter = Counter()
    every: set = set()
    for f in frameworks:
        if not f.complete:
            continue
        kept = {ip: n for ip, n in f.services.items() if ip not in decoys}
        fw_values[(f.slug, "services_7d")] = sum(kept.values())
        fw_values[(f.slug, "addresses_7d")] = len(kept)
        every |= kept.keys()
        for ip, n in kept.items():
            networks[(f.slug, asn_of.get(ip, 0), "")] += n
    if any(f.complete for f in frameworks):
        fw_values[("*", "addresses_7d")] = len(every)
    return fw_values, dict(networks)


#: What every source hands to the combined count: address -> the frameworks it runs there.
HostSet = dict[str, set]


def oa_host_set(agg: "HostAggregate") -> HostSet:
    """offensive.agency's CONFIRMED frameworks per address (method v3): the union counts what the
    chart counts. An address with no confirmed framework is not in the set."""
    return {ip: set(h.confirmed) for ip, h in agg.hosts.items() if h.confirmed}


def shodan_host_set(frameworks: list[ShodanFramework]) -> HostSet:
    """Only frameworks Shodan answered in full: a framework left out for the day contributes the
    other sources' addresses alone rather than a part of its own."""
    out: HostSet = {}
    for f in frameworks:
        if f.complete:
            for ip in f.services:
                out.setdefault(ip, set()).add(f.slug)
    return out


def combined_counts(host_sets: dict[str, HostSet], decoys: dict[str, str]) -> dict[tuple[str, str], int]:
    """EVERY source de-duplicated by address: per framework, and '*' for every framework with each
    address once. Any number of sources: a new one only has to produce a HostSet. An address any
    source found to be a decoy is left out whichever source listed it."""
    per: dict[str, set] = {}
    for hosts in host_sets.values():
        for ip, slugs in hosts.items():
            if ip in decoys:
                continue
            for slug in slugs:
                per.setdefault(slug, set()).add(ip)
    out = {(slug, "addresses_7d"): len(ips) for slug, ips in per.items()}
    out[("*", "addresses_7d")] = len(set().union(*per.values())) if per else 0
    return out


# ---- RouteViews prefix-to-AS: the network of a Shodan address ------------------------

PFX2AS_LOG = "https://publicdata.caida.org/datasets/routing/routeviews-prefix2as/pfx2as-creation.log"
PFX2AS_BASE = "https://publicdata.caida.org/datasets/routing/routeviews-prefix2as/"


def latest_pfx2as(log_text: str) -> str | None:
    """The newest file CAIDA's creation log names (its last non-comment line), as a URL."""
    lines = [ln for ln in log_text.splitlines() if ln.strip() and not ln.startswith("#")]
    if not lines:
        return None
    path = lines[-1].split()[-1]
    return PFX2AS_BASE + path if re.fullmatch(r"[0-9]{4}/[0-9]{2}/[A-Za-z0-9._-]+\.pfx2as\.gz", path) else None


def origin_asns(gz_bytes: bytes, ips) -> dict[str, int]:
    """address -> origin AS of the most specific announced prefix covering it (IPv4 only; the
    first origin of a multi-origin prefix, as CAIDA orders them). Only the prefixes covering the
    given addresses are kept, so the whole table never sits in memory."""
    want: dict[tuple[int, int], list[str]] = {}
    for ip in ips:
        try:
            a = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        n = int(a)
        for ln in range(8, 33):
            want.setdefault((n >> (32 - ln), ln), []).append(ip)
    best: dict[str, tuple[int, int]] = {}
    with gzip.open(io.BytesIO(gz_bytes), "rt", errors="replace") as fh:
        for line in fh:
            parts = line.split("\t")
            if len(parts) != 3 or not parts[1].isdigit():
                continue
            ln = int(parts[1])
            if not 8 <= ln <= 32:
                continue
            try:
                n = int(ipaddress.IPv4Address(parts[0]))
            except ValueError:
                continue
            hit = want.get((n >> (32 - ln), ln))
            if not hit:
                continue
            origin = next((int(x) for x in re.split(r"[_,]", parts[2].strip()) if x.isdigit()), 0)
            if not 0 < origin <= 4294967295:
                continue
            for ip in hit:
                if ln > best.get(ip, (-1, 0))[0]:
                    best[ip] = (ln, origin)
    return {ip: asn for ip, (_, asn) in best.items()}


def parse_plan(body: bytes | None) -> str | None:
    try:
        doc = json.loads(body or b"")
    except ValueError:
        return None
    return doc.get("plan") if isinstance(doc, dict) and isinstance(doc.get("plan"), str) else None


# ---- offensive.agency responses --------------------------------------------------

def envelope(body: bytes | None) -> tuple[dict, object] | None:
    """Every answer is {"meta": {...}, "data": ...}. None when it is not."""
    try:
        doc = json.loads(body or b"")
    except ValueError:
        return None
    if not isinstance(doc, dict) or "data" not in doc or not isinstance(doc.get("meta"), dict):
        return None
    return doc["meta"], doc["data"]


def _day(v) -> date | None:
    try:
        return date.fromisoformat(str(v)[:10])
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class Status:
    ref_day: date
    first_day: date | None
    last_collection: str | None
    hosts_active: int | None
    hosts_total: int | None
    active_window_days: int | None


def parse_status(data) -> Status | None:
    if not isinstance(data, dict):
        return None
    ref = _day(data.get("ref_day"))
    if ref is None:
        return None
    num = lambda k: data.get(k) if isinstance(data.get(k), int) else None   # noqa: E731
    return Status(ref, _day(data.get("first_day")), data.get("last_collection"),
                  num("hosts_active"), num("hosts_total"), num("active_window_days"))


@dataclass(frozen=True, slots=True)
class Agent:
    slug: str
    name: str
    tracked: bool
    hosts_active: int | None
    record: dict


def parse_agents(data) -> tuple[list[Agent], int]:
    out, malformed = [], 0
    for a in data if isinstance(data, list) else []:
        slug = a.get("slug") if isinstance(a, dict) else None
        if not isinstance(slug, str) or not SLUG.match(slug):
            malformed += 1
            continue
        ha = a.get("hosts_active")
        out.append(Agent(slug, str(a.get("name") or slug), bool(a.get("tracked")),
                         ha if isinstance(ha, int) else None, a))
    return out, malformed


@dataclass(frozen=True, slots=True)
class Fingerprint:
    family: str
    name: str | None
    query: str


def parse_fingerprints(detail) -> list[Fingerprint]:
    """The detection rules offensive.agency publishes for one framework, in their order."""
    det = detail.get("detection") if isinstance(detail, dict) else None
    out, seen = [], set()
    for f in (det or {}).get("fingerprints") or []:
        q = f.get("query") if isinstance(f, dict) else None
        if not isinstance(q, str) or not q.strip() or q in seen:
            continue
        seen.add(q)
        name = f.get("name")
        out.append(Fingerprint(str(f.get("family") or "unknown"), name if isinstance(name, str) else None, q))
    return out


@dataclass(slots=True)
class OAHost:
    frameworks: set = field(default_factory=set)
    asn: int = 0
    cc: str = ""
    #: the frameworks offensive.agency CONFIRMED on this address (method v3 counts these only);
    #: the rest of `frameworks` are probable: one weak signal, or a label inferred from another
    #: framework on the host.
    confirmed: set = field(default_factory=set)


@dataclass(slots=True)
class HostAggregate:
    """offensive.agency's host records, folded per ADDRESS: a second record for an address merges
    into the first, so an address is never counted twice for one framework."""
    records: int = 0
    malformed: int = 0
    duplicates: int = 0                                      # records for an address already seen
    hosts: dict[str, OAHost] = field(default_factory=dict)  # address -> frameworks and network
    #: (framework, asn or 0 when unknown, country or '') -> addresses. Framework '*' is every
    #: framework together with each address counted ONCE: summing the per-framework rows would
    #: count an address running two frameworks twice.
    by_network: Counter = field(default_factory=Counter)
    active: Counter = field(default_factory=Counter)        # framework -> addresses
    confirmed: Counter = field(default_factory=Counter)     # framework -> addresses, level confirmed
    orgs: dict[int, str] = field(default_factory=dict)      # asn -> the source's org name


def aggregate_hosts(agg: HostAggregate, data) -> HostAggregate:
    """Fold one page of /hosts into `agg`. An address running two frameworks counts once in each,
    which is how the source counts it too; an address listed twice is one address. `active` and
    `by_network` here are the source's own counts (before decoys), which `check_oa_counts_agree`
    compares with the framework list; `oa_counts` gives the stored ones."""
    for h in data if isinstance(data, list) else []:
        agents = h.get("agents") if isinstance(h, dict) else None
        ip = canonical_ip(h.get("ip")) if isinstance(h, dict) and isinstance(h.get("ip"), str) else None
        if not isinstance(agents, list) or ip is None:
            agg.malformed += 1
            continue
        agg.records += 1
        net = h.get("network") if isinstance(h.get("network"), dict) else {}
        m = re.fullmatch(r"(?i)(?:as)?(\d{1,10})", str(net.get("asn") or ""))
        asn = int(m.group(1)) if m and 0 < int(m.group(1)) <= 4294967295 else 0
        cc = str(net.get("country") or "").upper()
        cc = cc if re.fullmatch(r"[A-Z]{2}", cc) else ""
        if asn and isinstance(net.get("org"), str) and net["org"].strip():
            agg.orgs.setdefault(asn, net["org"].strip()[:200])
        known = agg.hosts.get(ip)
        if known is None:
            known = agg.hosts[ip] = OAHost(set(), asn, cc)
            agg.by_network[("*", asn, cc)] += 1
        else:
            agg.duplicates += 1
        for a in agents:
            slug = a.get("slug") if isinstance(a, dict) else None
            if not isinstance(slug, str) or not SLUG.match(slug):
                continue
            if a.get("level") == "confirmed":
                known.confirmed.add(slug)       # confirmed by any record of the address is confirmed
            if slug in known.frameworks:
                continue
            known.frameworks.add(slug)
            agg.by_network[(slug, known.asn, known.cc)] += 1
            agg.active[slug] += 1
            if a.get("level") == "confirmed":
                agg.confirmed[slug] += 1
    return agg


def oa_counts(agg: HostAggregate, decoys: dict[str, str], *,
              confirmed_only: bool = False) -> tuple[Counter, int, Counter]:
    """(addresses per framework, distinct addresses, per (framework, asn, cc)) without decoys.
    `confirmed_only` counts only the frameworks the source confirmed on each address, and an
    address with none is not counted at all: what the chart draws from method v3."""
    active, by_network, total = Counter(), Counter(), 0
    for ip, h in agg.hosts.items():
        slugs = h.confirmed if confirmed_only else h.frameworks
        if ip in decoys or not slugs:
            continue
        total += 1
        by_network[("*", h.asn, h.cc)] += 1
        for slug in slugs:
            active[slug] += 1
            by_network[(slug, h.asn, h.cc)] += 1
    return active, total, by_network


def parse_timeline(data) -> tuple[list[tuple[date, str, int]], list[date]]:
    """(day, framework, addresses seen that day) for every day the source holds, plus the days."""
    if not isinstance(data, dict):
        return [], []
    days = [_day(d) for d in data.get("days") or []]
    if not days or any(d is None for d in days):
        return [], []
    out = []
    for slug, series in (data.get("agents") or {}).items():
        if not isinstance(slug, str) or not SLUG.match(slug) or not isinstance(series, list):
            continue
        if len(series) != len(days):
            return [], []                       # a ragged series cannot be aligned to days
        for d, v in zip(days, series):
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                out.append((d, slug, v))
    return out, days


# ---- where a network is registered (RIR delegation files) ------------------------

#: The five registries' daily extended delegation files (NRO format), asn rows only: each
#: registry's own server first, then a copy another registry mirrors. AFRINIC's server drops the
#: TLS handshake from GitHub's runners (measured 2026-11-28, three attempts over 101 s) while RIPE
#: and APNIC serve its current file. `parse_registry` refuses a file whose header names another
#: registry, so a mirror cannot put networks in the wrong registry's countries.
REGISTRY_URLS = {
    "afrinic": ("https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
                "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest"),
    "apnic": ("https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
              "https://ftp.ripe.net/pub/stats/apnic/delegated-apnic-extended-latest"),
    "arin": ("https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
             "https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-latest"),
    "lacnic": ("https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
               "https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-latest"),
    "ripencc": ("https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest",
                "https://ftp.apnic.net/stats/ripe-ncc/delegated-ripencc-extended-latest"),
}
_CC = re.compile(r"^[A-Z]{2}$")


@dataclass
class Registry:
    rir: str
    serial: str | None                               # the file's own date stamp, YYYYMMDD
    asns: dict[int, str]                             # AS number -> registrant country


def parse_registry(rir: str, body: bytes | None) -> Registry | None:
    """One RIR's extended delegation file -> the country of every AS number it has delegated.

    Format (NRO): a version line `2|rir|serial|...`, summary lines `rir|*|asn|*|count|summary`,
    then records `rir|CC|asn|start|count|date|status[|opaque]`. Only allocated and assigned asn
    records count: `available` and `reserved` blocks carry ZZ or nothing and say nobody holds the
    number. A range record (count > 1) covers every number in it, capped so a malformed count
    cannot allocate gigabytes. A file whose header does not name this RIR is refused (None):
    one registry's file filed under another's name would put networks in the wrong countries."""
    if not body:
        return None
    text = body.decode("utf-8", errors="replace")
    serial, header_ok, asns = None, False, {}
    for line in text.splitlines():
        if not line or line[0] == "#":
            continue
        p = line.strip().split("|")
        if not header_ok:
            if len(p) >= 3 and p[0].replace(".", "").isdigit():      # version line: 2|apnic|20261128|...
                header_ok = p[1] == rir
                serial = p[2] if re.fullmatch(r"\d{8}", p[2]) else None
                if not header_ok:
                    return None
            continue
        if len(p) < 7 or p[0] != rir or p[2] != "asn" or not p[3].isdigit() or not p[4].isdigit():
            continue
        if p[6] not in ("allocated", "assigned") or not _CC.match(p[1]) or p[1] == "ZZ":
            continue
        start, count = int(p[3]), min(int(p[4]), 100_000)
        for a in range(start, start + count):
            asns[a] = p[1]
    return Registry(rir, serial, asns) if header_ok else None
