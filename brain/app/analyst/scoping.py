"""The scope of an analyst run: all domains, or one verified domain of the scope table.

The domain is chosen from a list (choices) and checked against the scope table on the server when the run starts
(resolve); the value stored with the run is the checked one. The run keeps the Scope built then: a domain removed
from scope or no longer verified while the run is going does not widen it, and neither does a nested domain removed
from the table (the list of scope domains the rule reads is the one taken at the start).

A host belongs to the run's domain by scope.domain_of: its name is the domain or ends with a dot and the domain, and
a host under more than one scope domain belongs to the longest. Every tool, the counted facts, the accepted notes and
the validator read through Scope.has, so a scoped run reads nothing of another domain. A chat question always reads
all domains."""
import re

from .. import published, queries, scope as scopem

# a run of host-name labels in free text (case folded first): every place a host or domain name can start and end
_NAME_RE = re.compile(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+")

NOT_GIVEN = "not given under a domain scope"
TEXT_LEFT_OUT = "left out: the text names another of your domains"
E_DOMAIN = "Choose all domains or one verified domain from the list."
ALL_LABEL = "all domains"
AUTO_BRIEF_MAX_DOMAINS = 20       # automatic briefs per snapshot with MOMUS_ANALYST_AUTO_BRIEF_PER_DOMAIN=1 (runner.auto_brief_domain)
SQL_FUNCTION = queries.SCOPE_FUNCTION


class Scope:
    def __init__(self, domain, domains=()):
        self.domain = domain
        self.domains = tuple(sorted({d for d in domains if isinstance(d, str)} | ({domain} if domain else set())))
        # Only the domain and the scope domains under it can be the longest match of a host under the domain, so the
        # rule reads just those (the same answer, fewer comparisons per row); answers are remembered per host name.
        self._mine = tuple(d for d in self.domains if domain and (d == domain or d.endswith("." + domain)))
        self._seen = {}

    @property
    def nested(self):
        """Whether a scope domain lies under the run's domain (its hosts then belong to that one, not to the run's)."""
        return len(self._mine) > 1

    def names_other(self, text):
        """Whether free text (a note, a typed mark reason) names another scope domain or a host under one: a name in the
        text, case folded, on a label boundary, whose longest scope domain is not the run's. Text that describes another
        domain without naming it is not caught."""
        if self.domain is None or not isinstance(text, str):
            return False
        for m in _NAME_RE.finditer(text[:20000].casefold()):
            name = m.group(0).strip("-_")
            best = None
            for d in self.domains:
                if (name == d or name.endswith("." + d)) and (best is None or len(d) > len(best)):
                    best = d
            if best is not None and best != self.domain:
                return True
        return False

    @property
    def all(self):
        return self.domain is None

    def has(self, host):
        if self.domain is None:
            return True
        if not isinstance(host, str):
            return False
        got = self._seen.get(host)
        if got is None:
            got = scopem.domain_of(host, self._mine) == self.domain
            if len(self._seen) < 500000:
                self._seen[host] = got
        return got

    def label(self):
        return ALL_LABEL if self.domain is None else self.domain

    def in_sql(self, raw):
        """The SQL function's body. queries.py passes the column as a BLOB (CAST(col AS BLOB)), so SQLite never decodes
        it: anything that is not a valid UTF-8 host name of the domain (NULL, a number, undecodable bytes) is outside,
        and nothing here raises."""
        try:
            return 1 if isinstance(raw, bytes) and len(raw) <= 253 and self.has(raw.decode("utf-8")) else 0
        except Exception:  # nosec B110 -- any value that cannot be read is outside the scope; a raise would end the query
            return 0

    def register(self, conn):
        """Make the rule callable from SQL on one snapshot connection (queries.py adds it to a scoped query's WHERE)."""
        if self.domain is not None:
            conn.create_function(SQL_FUNCTION, 1, self.in_sql, deterministic=True)
        return conn


ALL = Scope(None)


def label(domain):
    return ALL_LABEL if domain is None else domain


def choices(db, settings):
    """The domains a brief can be limited to, sorted: the scope table's domains the scanner reports verified
    (scope_status.json), and in lab mode the lab's own domain."""
    ss = published.scope_status(settings.published_dir)
    states = (ss or {}).get("domains") or {}
    out = []
    for name, kind in db.execute("SELECT name, kind FROM domains ORDER BY name"):
        if (kind == "domain" and (states.get(name) or {}).get("state") == "verified") or (kind == "lab" and settings.lab):
            out.append(name)
    return sorted(out)


def resolve(db, settings, value):
    """The Scope for a requested value: all domains for None or "", else exactly one of choices(). ValueError with the
    fixed sentence for anything else."""
    if value is None or value == "":
        return ALL
    if not isinstance(value, str) or value not in choices(db, settings):
        raise ValueError(E_DOMAIN)
    return Scope(value, [r[0] for r in db.execute("SELECT name FROM domains")])


def keep_notes(scope, app_db, snap, rows):
    """The accepted notes a scoped run may read: a note on a finding of the domain, or a note with no finding that was
    accepted from a run limited to the same domain. rows: dicts with finding_key and agent_run_id."""
    if scope.all:
        return rows
    hosts = queries.finding_hosts(snap, {r["finding_key"] for r in rows if r.get("finding_key")})
    runs = {r["agent_run_id"] for r in rows if not r.get("finding_key") and isinstance(r.get("agent_run_id"), int)}
    run_domain = {}
    for rid in sorted(runs)[:1000]:
        x = app_db.execute("SELECT scope_domain FROM agent_runs WHERE id=?", (rid,)).fetchone()
        run_domain[rid] = x[0] if x else None
    kept = [r for r in rows if (scope.has(hosts.get(r["finding_key"])) if r.get("finding_key")
                                else run_domain.get(r.get("agent_run_id")) == scope.domain)]
    return [{**r, "body": TEXT_LEFT_OUT, "left_out": True} if scope.names_other(r.get("body")) else r for r in kept]
