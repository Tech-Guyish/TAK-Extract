"""Regression tests for dbcheck.py - the post-upgrade schema check.

No live Postgres needed. The two halves that carry the real risk are both
pure: collect_statements() assembles the statements an export sends, and
diff_fingerprint() classifies what changed between two schema snapshots.
Everything below tests one of those, plus the one duplicate that cannot be
removed - the granted-table list, which shell cannot import from Python.

The rule this file exists to enforce: a statement is ALWAYS executed with
the parameter tuple its builder returned, including an empty one, never
None. psycopg2 only runs its own %-interpolation when vars is not None,
and several statements carry a deliberately doubled '%%'. Pass None and
that doubling reaches Postgres literally - which is the outage recorded
above QUALITY_CHECKS in exports.py, in a new disguise.

Run with: python tests/test_dbcheck.py
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import sys

# This file lives in tests/; dbcheck.py and exports.py are in the checkout above.
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

import dbcheck
import exports

failures = []


def check(label, cond):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {label}")
    if not cond:
        failures.append(label)


STATEMENTS = dbcheck.collect_statements(probe_bitpos=3,
                                        columns=["id", "uid", "servertime", "detail"])

# ---------------------------------------------------------------------------
# How the statements are executed
# ---------------------------------------------------------------------------

check("collect_statements: covers every file query, both channel passes, "
      "and the statements that live outside build_queries",
      len(STATEMENTS) > 40)

check("every statement carries a params tuple - never None, which would let "
      "psycopg2 skip interpolation and send a doubled %% to Postgres",
      all(p is not None for _l, _s, p in STATEMENTS))

check("every statement is verified with LIMIT 0 appended",
      all(dbcheck.exports.with_limit(s, 0).rstrip().endswith("LIMIT 0;")
          for _l, s, _p in STATEMENTS))

# LIMIT is appended, not wrapped: two of these end in a positional ORDER BY
# over a UNION ALL, and wrapping is a second place the text sent could
# differ from the text the exporter sends.
check("with_limit appends rather than wrapping in a sub-select",
      not dbcheck.exports.with_limit("SELECT 1;", 0).lstrip().startswith("SELECT * FROM ("))

# The scan that caught the original outage, now over every statement this
# module will actually execute rather than over one list in the source.
BARE_PERCENT = re.compile(r"(?<!%)%(?![%s(])")
bare = [label for label, sql, _p in STATEMENTS if BARE_PERCENT.search(sql)]
check("no statement carries a bare '%' that psycopg2 would read as a placeholder",
      not bare)
for label in bare:
    print(f"       {label}")

survived = []
for label, sql, params in STATEMENTS:
    try:
        if params:
            dbcheck.exports.with_limit(sql, 0) % tuple("x" for _ in params)
    except Exception as e:
        survived.append(f"{label}: {type(e).__name__}: {e}")
check("every statement survives %-interpolation with its own parameters",
      not survived)
for line in survived[:5]:
    print(f"       {line}")

check("the raw-rows statement is verified with the real column list, not the "
      "r.* fallback",
      any('r."detail"::text' in s for l, s, _p in STATEMENTS if l.startswith("cot_router-raw")))

# ---------------------------------------------------------------------------
# The fingerprint and what a diff makes of it
# ---------------------------------------------------------------------------

BASE = {
    "taken_utc": "2026-09-28 00:00:00Z",
    "server_version": "15.8", "server_version_num": "150008",
    "timezone": "UTC", "datestyle": "ISO, MDY",
    "db_user": "takextract", "db_name": "cot",
    "extensions": {"postgis": "3.4.2"},
    "tables": {"cot_router": ["id bigint", "uid text", "event_pt geometry"],
               "groups": ["bitpos integer", "name text"]},
    "cot_router_columns": ["id bigint", "uid text", "event_pt geometry"],
    "geometry_columns": {"cot_router.event_pt": "POINT srid=4326"},
    "channel_mask_bits": [32768],
    "output_headers": {"cot.csv": ["id", "uid"]},
}


def variant(**changes):
    fp = json.loads(json.dumps(BASE))
    for key, value in changes.items():
        fp[key] = value
    return fp


def details(fp_a, fp_b):
    return dbcheck.diff_fingerprint(fp_a, fp_b)


check("an unchanged schema produces no changes at all", not details(BASE, variant()))

check("the fingerprint hash ignores when it was taken, so two runs of an "
      "unchanged schema agree",
      dbcheck.fingerprint_sha256(BASE)
      == dbcheck.fingerprint_sha256(variant(taken_utc="2027-01-01 12:00:00Z")))

check("the fingerprint hash changes when the schema does",
      dbcheck.fingerprint_sha256(BASE)
      != dbcheck.fingerprint_sha256(variant(cot_router_columns=["id bigint"])))

# An export takes the cheap fingerprint and never runs the statement pass,
# so it has no output_headers. If those were hashed, a package could never
# record a fingerprint equal to the baseline's even on an unchanged schema
# - which would make the number printed in an evidence package worthless.
no_headers = variant()
del no_headers["output_headers"]
check("a fingerprint taken during an export hashes the same as the baseline's, "
      "so the value a package records is comparable to it",
      dbcheck.fingerprint_sha256(BASE) == dbcheck.fingerprint_sha256(no_headers))

added = details(BASE, variant(
    tables={"cot_router": ["id bigint", "uid text", "event_pt geometry", "foo text"],
            "groups": ["bitpos integer", "name text"]}))
check("a new column is a warning, not a failure - nothing breaks",
      added and all(c["status"] == dbcheck.WARN for c in added))
check("a new column says where it landed and what it does to the raw file",
      any("column 4 of 4" in c["detail"] and "raw.csv now has 4 columns" in c["detail"]
          for c in added))

removed = details(BASE, variant(
    tables={"cot_router": ["id bigint", "event_pt geometry"],
            "groups": ["bitpos integer", "name text"]}))
check("a removed column is a failure",
      any(c["status"] == dbcheck.FAIL and "cot_router.uid was removed" in c["detail"]
          for c in removed))

retyped = details(BASE, variant(
    tables={"cot_router": ["id bigint", "uid character varying(255)", "event_pt geometry"],
            "groups": ["bitpos integer", "name text"]}))
check("a retyped column is a failure and names both types",
      any(c["status"] == dbcheck.FAIL and "was text" in c["detail"]
          and "character varying(255)" in c["detail"] for c in retyped))

reordered = details(BASE, variant(
    tables={"cot_router": ["uid text", "id bigint", "event_pt geometry"],
            "groups": ["bitpos integer", "name text"]}))
check("a reordered table is a failure - it changes what the raw file contains",
      any(c["status"] == dbcheck.FAIL and "column order changed" in c["detail"]
          for c in reordered))

dropped_table = details(BASE, variant(tables={"cot_router": BASE["tables"]["cot_router"]}))
check("a dropped table is a failure",
      any(c["status"] == dbcheck.FAIL and "table groups is gone" in c["detail"]
          for c in dropped_table))

srid = details(BASE, variant(geometry_columns={"cot_router.event_pt": "POINT srid=3857"}))
check("an SRID change is a failure - the box filter would return nothing",
      any(c["status"] == dbcheck.FAIL and "srid=3857" in c["detail"] for c in srid))

gone = details(BASE, variant(extensions={}))
check("PostGIS disappearing is a failure",
      any(c["status"] == dbcheck.FAIL and "postgis" in c["detail"] for c in gone))

major = details(BASE, variant(server_version="18.0", server_version_num="180000"))
check("a major PostgreSQL version change is called out by name, with what it "
      "usually takes with it",
      any("major version changed" in c["detail"] and "pg_hba.conf" in c["detail"]
          for c in major))

# A statement's output columns are classified the same way as the table's
# own: gaining one is benign (an upgrade does that), losing or reordering
# one is not. Getting this wrong made a harmless added column report as
# "something is wrong" - caught by breaking a real database, not by
# reading the code.
gained_col = details(BASE, variant(output_headers={"cot.csv": ["id", "uid", "extra"]}))
check("a statement producing an EXTRA column is a warning, not a failure",
      gained_col and all(c["status"] == dbcheck.WARN for c in gained_col)
      and "now also produces: extra" in gained_col[0]["detail"])

lost_col = details(BASE, variant(output_headers={"cot.csv": ["id"]}))
check("a statement that stopped producing a column is a failure, and names it",
      any(c["status"] == dbcheck.FAIL and "no longer produces: uid" in c["detail"]
          for c in lost_col))

swapped = details(BASE, variant(output_headers={"cot.csv": ["uid", "id"]}))
check("a statement whose column order changed is a failure",
      any(c["status"] == dbcheck.FAIL and "order of its columns changed" in c["detail"]
          for c in swapped))

check("with no baseline there is nothing to diff against, and no changes are invented",
      dbcheck.diff_fingerprint(None, BASE) == [])

# app.recent_source_identities() returns DICTS, not strings. Treating them
# as strings raised "unhashable type: 'dict'" and took the whole check down
# - but only on an install that had recorded an export, because a fresh
# audit log returns an empty list. Every test box missed it; the production
# one failed on the first run.
# Both fixtures carry the KIND prefix, because that is what an export
# actually writes into the log - exports.source_identity() returns
# "cluster <n>" or "catalog <db>/<oid>/<oid>", never a bare id. An earlier
# version of this fixture mixed the two spellings, which is how a
# comparison against the unprefixed value shipped unnoticed.
rows = [{"identity": "cluster 7690", "when": "2026-10-03", "case_id": "X"},
        {"identity": "catalog cot/16384/16407", "when": "2026-09-01", "case_id": None}]
check("the identity set accepts what app.recent_source_identities() actually "
      "returns - a list of dicts",
      dbcheck._known_identities(rows) == {"cluster 7690", "catalog cot/16384/16407"})
check("and still accepts plain strings, which is what it was written for",
      dbcheck._known_identities(["a", "b"]) == {"a", "b"})
check("an empty or absent list yields nothing to compare against",
      dbcheck._known_identities([]) == set()
      and dbcheck._known_identities(None) == set())
check("entries with no identity are dropped rather than compared as None",
      dbcheck._known_identities([{"when": "x"}, None, ""]) == set())

# The comparison itself, driven through the SAME formatter an export logs
# with. Checking _known_identities alone could never have caught the real
# defect: the set was right, and what it was compared against was wrong.
# An unchanged database must report a match, or this item WARNs forever on
# a correct install and writes a non-OK verdict into the chained log.
logged = dbcheck._known_identities([{"identity": "cluster 7690", "when": "x"}])
check("an unchanged database matches what the log recorded",
      exports.source_identity({"db_cluster_id": "7690"}) in logged)
check("a different cluster does not match",
      exports.source_identity({"db_cluster_id": "7691"}) not in logged)
# The kind is part of the compared value on purpose: a catalog fingerprint
# and a cluster identifier are not worth the same, so an identical number
# under a different kind must NOT read as the same database.
check("a catalog fingerprint never matches a cluster identifier of the same number",
      exports.source_identity({"db_catalog_id": "7690"}) not in logged)

# Change strings carry text the DATABASE supplies - table and column names,
# format_type() output, server error messages. A quoted Postgres identifier
# may hold a newline or a semicolon, and these strings are spliced into the
# package README's fixed-width header block (which states the source
# database and the account's write privileges) and into the audit log's
# "; "-joined clauses. Sanitised where they are built, so all three sinks
# are covered at once.
hostile = "evil\nDB account       : nobody; write privilege on cot_router:\n  none"
injected = details(BASE, variant(
    tables={"cot_router": BASE["tables"]["cot_router"] + [hostile + " text"],
            "groups": BASE["tables"]["groups"]}))
check("a column name cannot carry a newline into a change string",
      injected and all("\n" not in c["detail"] and "\r" not in c["detail"]
                       for c in injected))
check("a column name cannot carry an audit-clause separator either",
      all(";" not in c["detail"] for c in injected))
check("a single enormous identifier cannot push the rest off the page",
      all(len(c["detail"]) <= 300 for c in details(BASE, variant(
          tables={"cot_router": BASE["tables"]["cot_router"] + ["x" * 5000 + " text"],
                  "groups": BASE["tables"]["groups"]}))))

check("the README's 'could not be compared' line is flattened to one line",
      "\n" not in exports._schema_text(
          {"state": "unavailable",
           "detail": 'syntax error\nLINE 1: SELECT\n               ^'}))

check("a different database name is a failure, not a warning - it means the "
      "install was repointed",
      any(c["status"] == dbcheck.FAIL for c in details(BASE, variant(db_name="other"))))

# ---------------------------------------------------------------------------
# The one duplicate that cannot be removed
# ---------------------------------------------------------------------------
# connect-database.sh applies the grants and cannot import Python, so the
# table list exists in both languages. It is a tested duplicate rather than
# a remembered one.
shell = open(os.path.join(REPO, "connect-database.sh"), encoding="utf-8").read()
block = shell[shell.index("grant_tables=\""):]
block = block[len("grant_tables=\""):block.index("\"", len("grant_tables=\""))]
installer_tables = tuple(sorted(block.split()))
# ---------------------------------------------------------------------------
# The TLS private key is never created world-readable
# ---------------------------------------------------------------------------
# _restrict_key() chmods it to 0600, but openssl created it at the process
# umask first, so the key existed readable between those two moments. The
# umask is tightened around the call now, and restored afterwards - this
# process goes on to write the audit database and the certificate, which
# should keep normal modes.
import tls as _tls

_calls = []
_real_run = _tls.subprocess.run
_real_umask = os.umask


def _spy_umask(value):
    # Record the intent. Reading the umask back is not portable: Windows
    # keeps only the write bit, so os.umask(0o077) reads back as 0 there
    # and an observation-based test would fail on the developer's own
    # machine while passing in CI. What matters is that the call is made
    # with the right mask, and that something restores it afterwards.
    _calls.append(value)
    return _real_umask(value)


def _spy_run(*a, **k):
    _calls.append("RUN")
    class _R:
        returncode = 0
        stdout = ""
        stderr = ""
    return _R()


_tls.subprocess.run = _spy_run
os.umask = _spy_umask
try:
    _tmp = tempfile.mkdtemp()
    _cert = os.path.join(_tmp, "c.pem")
    _key = os.path.join(_tmp, "k.pem")
    open(_key, "w").close()      # _restrict_key chmods a real path
    _err = None
    try:
        _tls.ensure_self_signed_cert(_cert, _key, "192.0.2.1")
    except Exception as _e:
        _err = _e
finally:
    _tls.subprocess.run = _real_run
    os.umask = _real_umask

check("the TLS key is generated under a 0077 umask, so it is never created readable",
      len(_calls) >= 2 and _calls[0] == 0o077 and "RUN" in _calls
      and _calls.index(0o077) < _calls.index("RUN"))
check("the umask is restored after generation, so later files keep normal modes",
      "RUN" in _calls and any(not isinstance(c, str) and c != 0o077
                              for c in _calls[_calls.index("RUN"):]))
if not (_calls and _calls[0] == 0o077):
    print(f"       umask/run call order: {_calls!r}  error: {_err!r}")




# ---------------------------------------------------------------------------
# Liveness weighs how long ago the previous check ran
# ---------------------------------------------------------------------------
# It used to compare only whether the newest row had advanced, with no
# regard for the gap between the two checks - so running the check twice a
# couple of minutes apart warned about a healthy server, and so would any
# check that landed during a quiet night. Caught on a live install by
# running it twice in two minutes.
from datetime import datetime, timedelta, timezone

_NOW = datetime(2026, 11, 1, 19, 23, 21, tzinfo=timezone.utc)
_NEWEST = datetime(2026, 11, 1, 19, 5, 20, tzinfo=timezone.utc)
_OLDEST = datetime(2026, 7, 27, 20, 43, 25, tzinfo=timezone.utc)


class _LiveCursor:
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def execute(self, *a, **k): pass
    def fetchone(self): return (_OLDEST, _NEWEST, _NOW)


class _LiveConn:
    def cursor(self): return _LiveCursor()


def _stamp(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%SZ")


def _live(previous_max, previous_checked_utc):
    items, _ = dbcheck._liveness(_LiveConn(), previous_max, previous_checked_utc)
    item = items[0]
    return item.get("status") or item.get("state"), item.get("detail", "")

_s, _d = _live(None, None)
check("liveness: a first run with nothing to compare against is ok", _s == dbcheck.OK)

_s, _d = _live("2026-11-01 18:00:00+00:00", _stamp(_NOW - timedelta(hours=2)))
check("liveness: rows arrived since the last check -> ok",
      _s == dbcheck.OK and "new rows since the last check" in _d)

# The regression this whole section exists for.
_s, _d = _live(str(_NEWEST), _stamp(_NOW - timedelta(minutes=2)))
check("liveness: nothing new, but the last check was 2 minutes ago -> ok, not a warning",
      _s == dbcheck.OK and "too short a gap" in _d)

_s, _d = _live(str(_NEWEST), _stamp(_NOW - timedelta(minutes=29)))
check("liveness: still ok just inside the threshold (29 minutes)", _s == dbcheck.OK)

_s, _d = _live(str(_NEWEST), _stamp(_NOW - timedelta(minutes=31)))
check("liveness: nothing new and the last check was 31 minutes ago -> warn",
      _s == dbcheck.WARN and "NOTHING new" in _d)

_s, _d = _live(str(_NEWEST), _stamp(_NOW - timedelta(hours=6)))
check("liveness: a long silence still warns, and says how long",
      _s == dbcheck.WARN and "6 hours ago" in _d)

# An unreadable or absent timestamp must fall back to warning, not to
# silence - a row written by an older version must not quietly disable the
# check it predates.
_s, _d = _live(str(_NEWEST), "not-a-date")
check("liveness: an unparseable previous timestamp still warns", _s == dbcheck.WARN)
_s, _d = _live(str(_NEWEST), None)
check("liveness: no recorded previous timestamp still warns", _s == dbcheck.WARN)

check("liveness: the threshold is stated in one place",
      isinstance(dbcheck.LIVENESS_MIN_GAP, timedelta)
      and dbcheck.LIVENESS_MIN_GAP == timedelta(minutes=30))

# The age used to render as "0:18:00.427055 ago".
check("durations read as a person would say them",
      dbcheck._short(timedelta(seconds=1)) == "1 second"
      and dbcheck._short(timedelta(minutes=18)) == "18 minutes"
      and dbcheck._short(timedelta(hours=6)) == "6 hours"
      and dbcheck._short(timedelta(days=3)) == "3 days")
check("the liveness line reports a readable age, not a raw timedelta",
      "(18 minutes ago)" in _d and "0:18:00" not in _d)

# previous_check_marks returns both halves, and survives a database it
# cannot read. The path goes in a temp directory, not the repo: sqlite3
# CREATES a file it is pointed at, so naming a path here would litter the
# working tree with an empty database on every run.
_marks = dbcheck.previous_check_marks(
    os.path.join(tempfile.mkdtemp(), "no-such-file.sqlite"))
check("previous_check_marks returns a pair even when it cannot read anything",
      _marks == (None, None))


# ---------------------------------------------------------------------------
# The installers have to be runnable from a fresh clone
# ---------------------------------------------------------------------------
# All three were committed 100644 because this repo is authored on Windows,
# where core.filemode is false and the execute bit is never captured. A
# fresh clone on Linux then answers "Permission denied" to the ./setup.sh
# the README tells people to run - and `sudo ./setup.sh` reports the even
# less helpful "command not found". Caught on a real install.
import subprocess as _sp
_modes = {}
try:
    _out = _sp.run(["git", "ls-files", "-s", "--", "*.sh"], cwd=REPO,
                   capture_output=True, text=True, timeout=30)
    for _line in _out.stdout.splitlines():
        _mode, _rest = _line.split(" ", 1)
        _modes[_rest.split(chr(9))[-1]] = _mode
except Exception as _e:          # no git available - say so rather than pass
    _modes = {"<git unavailable>": str(_e)}

for _script in ("setup.sh", "connect-database.sh", "check-database.sh"):
    check(f"{_script} is committed executable (100755), so a fresh clone can run it",
          _modes.get(_script) == "100755")
if any(v != "100755" for v in _modes.values()):
    print(f"       modes: {_modes}")

# Shell scripts must be stored with LF. A CRLF one dies on Linux with
# "$'\r': command not found", which names no file and reads like a
# corrupted install. The working copy here is CRLF (core.autocrlf), so this
# checks what git actually STORES, not what is on disk.
for _script in ("setup.sh", "connect-database.sh", "check-database.sh"):
    try:
        _blob = _sp.run(["git", "cat-file", "-p", ":" + _script], cwd=REPO,
                        capture_output=True, timeout=30).stdout
        _crlf = _blob.count(b"\r\n")
    except Exception:
        _crlf = -1
    check(f"{_script} is stored with LF endings, not CRLF", _crlf == 0)

# The one that sent a real user to re-run setup.sh against a healthy
# install: `docker compose ps -q web 2>/dev/null` threw away the reason it
# failed, so a daemon that refused us was reported as "the container isn't
# running". Each branch must now name what actually happened.
_cdb = open(os.path.join(REPO, "connect-database.sh"), encoding="utf-8").read()
check("connect-database.sh keeps Docker's own error instead of discarding it",
      'docker_err="$(docker compose ps -q web 2>&1 >/dev/null)"' in _cdb)
check("connect-database.sh tells you to re-run with sudo when Docker refuses it",
      "Cannot reach the Docker daemon" in _cdb and "sudo bash ./$(basename" in _cdb)
check("connect-database.sh still reports a genuinely stopped container as such",
      "The web container isn't running yet" in _cdb)
check("connect-database.sh separates 'docker is absent' from the other two",
      "docker isn't on PATH" in _cdb)


check("connect-database.sh grants exactly the tables exports.GRANTED_TABLES names",
      installer_tables == tuple(sorted(exports.GRANTED_TABLES)))
if installer_tables != tuple(sorted(exports.GRANTED_TABLES)):
    print(f"       only in installer: {set(installer_tables) - set(exports.GRANTED_TABLES)}")
    print(f"       only in exports.py: {set(exports.GRANTED_TABLES) - set(installer_tables)}")

# Every table the census counts should be one the role can actually read.
check("every census table is a granted table",
      all(t in exports.GRANTED_TABLES for t, _label in exports.CENSUS_TABLES))

# ---------------------------------------------------------------------------
# What an export's README says about it
# ---------------------------------------------------------------------------
# Four states, and each has to read as a fact rather than a verdict. A
# structure difference is not evidence that the package is wrong - an
# upgrade changes structure legitimately - and the wording has to say so
# without overstating what a match proves either.

matched = exports._schema_text({"state": "matches baseline"})
check("README: an unchanged structure says what was compared",
      "unchanged" in matched and "geometry columns" in matched)

differs = exports._schema_text(
    {"state": "differs from baseline", "changes": ["cot_router.foo was added"]})
check("README: a difference lists what differed",
      "cot_router.foo was added" in differs)
check("README: a difference is not reported as proof that anything is wrong",
      "not by itself a sign" in differs)

many = exports._schema_text(
    {"state": "differs from baseline", "changes": [f"change {n}" for n in range(25)]})
check("README: a long list of differences is capped and says how many more",
      "and 15 more" in many)

check("README: no baseline says there was nothing to compare against, not that "
      "the check passed",
      "no earlier record" in exports._schema_text({"state": "no baseline"}))

check("README: a failed comparison gives the reason",
      "boom" in exports._schema_text({"state": "unavailable", "detail": "boom"}))

check("README: an absent schema result still renders rather than raising",
      isinstance(exports._schema_text(None), str))


class _NoCatalogue:
    """A connection whose catalogue cannot be read - the state that used to
    pass silently."""

    def cursor(self):
        raise RuntimeError("no catalogue here")

    def rollback(self):
        pass


unavailable = exports.schema_check_result(_NoCatalogue(), BASE)
check("an export never fails because the structure could not be checked",
      unavailable["state"] == "unavailable" and "no catalogue here" in unavailable["detail"])

# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

report = {
    "checked_utc": "2026-09-28 00:00:00Z",
    "sections": [{"name": "Connection", "items": [
        dbcheck._item("x", "something failed", dbcheck.FAIL, "because of a reason")]}],
    "changes": [], "verdict": dbcheck.FAIL,
    "fingerprint_sha256": "a" * 64, "baseline_seeded": False,
}
text = dbcheck.render_text(report)
check("a failing report says so in its verdict", "VERDICT: something is wrong" in text)
check("a failing report ends with what to do about it", "What to do" in text)

seeded = dict(report, verdict=dbcheck.OK, baseline_seeded=True,
              sections=[{"name": "Connection", "items": []}])
check("a first run says plainly that its baseline is not verified against anything",
      "verified against anything earlier" in dbcheck.render_text(seeded))

# ---------------------------------------------------------------------------
# connect-database.sh: superseded pg_hba.conf rules
# ---------------------------------------------------------------------------
# This one runs the real shell. stale_hba_lines() decides which lines of
# somebody's pg_hba.conf get commented out, under sudo, on a live
# database server - a false positive there takes away access that was not
# this tool's to remove, so asserting on the source text is not enough.
#
# The function is written to read the file on STDIN precisely so it can be
# tested: no sudo, no Postgres, no Docker. It is extracted from the script
# rather than copied, so what runs here is what ships.
_DRIVER = r"""
set -Eeuo pipefail
eval "$(sed -n '/^stale_hba_lines() {$/,/^}$/p' "$1")"

HBA="$(mktemp)"
cat > "$HBA" <<'FIXTURE'
# TYPE  DATABASE  USER        ADDRESS          METHOD
local   all       postgres                     peer
host    all       all         127.0.0.1/32     scram-sha-256
host    all       all         ::1/128          scram-sha-256
host    cot       takextract  127.0.0.1/32     scram-sha-256
host    cot       takextract  172.18.0.0/16    scram-sha-256
host    cot       takextract  172.24.0.0/16    scram-sha-256
host    cot       takextract  172.19.0.0/16    md5
host    cot       someoneelse 172.20.0.0/16    scram-sha-256
host    otherdb   takextract  172.21.0.0/16    scram-sha-256
host    cot       takextract  172.22.0.0/16    scram-sha-256 clientcert=verify-full
# superseded 2026-01-01 by connect-database.sh, this app now uses x: host cot takextract 172.23.0.0/16 scram-sha-256
host    all       takextract  172.25.0.0/16    scram-sha-256
FIXTURE

out="$(stale_hba_lines cot takextract 172.24.0.0/16 < "$HBA")"
echo "CIDRS:$(printf '%s\n' "$out" | awk -F'\t' 'NF{print $2}' | awk '{print $4}' | sort | tr '\n' ' ')"

# The edit is by line number, so a reported number must address that rule.
n18="$(printf '%s\n' "$out" | awk -F'\t' '$2 ~ /172\.18\./ {print $1}')"
echo "LINE18:$(sed -n "${n18}p" "$HBA" | awk '{print $4}')"

# Nothing to prune must be empty, and must not abort under set -e.
echo "EMPTY:[$(printf 'host all all 127.0.0.1/32 peer\n' | stale_hba_lines cot takextract 172.24.0.0/16)]"

before="$(wc -l < "$HBA")"
for num in $(printf '%s\n' "$out" | cut -f1); do
    sed -i "${num}s|^|# superseded: |" "$HBA"
done
echo "LINECOUNT:$([ "$(wc -l < "$HBA")" = "$before" ] && echo same || echo changed)"
echo "COMMENTED:$(grep -c '^# superseded: ' "$HBA")"
echo "SECONDRUN:[$(stale_hba_lines cot takextract 172.24.0.0/16 < "$HBA")]"
rm -f "$HBA"
"""

_bash = shutil.which("bash")
if not _bash:
    print("[SKIP] connect-database.sh pg_hba pruning - no bash on this machine")
else:
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False,
                                     newline="\n") as _fh:
        _fh.write(_DRIVER)
        _driver_path = _fh.name
    try:
        _p = subprocess.run(
            [_bash, _driver_path, os.path.join(REPO, "connect-database.sh")],
            capture_output=True, text=True, timeout=120)
    finally:
        os.unlink(_driver_path)
    _got = dict(
        line.split(":", 1) for line in _p.stdout.splitlines() if ":" in line
    ) if _p.returncode == 0 else {}
    if _p.returncode != 0:
        print(_p.stdout, _p.stderr)

    check("the superseded-rule scan reports exactly the rules for subnets no "
          "longer in use", _got.get("CIDRS") == "172.18.0.0/16 172.19.0.0/16 ")
    # Each of these is a line that must NOT be touched, and the reason it
    # must not differs, so they are listed rather than summarised.
    check("and leaves alone the subnet in use, loopback, another role, "
          "another database, 'all', a rule carrying extra options, and one "
          "already commented out",
          _got.get("CIDRS") == "172.18.0.0/16 172.19.0.0/16 ")
    check("a reported line number addresses that exact rule, since the edit "
          "is made by number", _got.get("LINE18") == "172.18.0.0/16")
    check("a file with nothing to prune yields nothing and does not abort "
          "the run", _got.get("EMPTY") == "[]")
    check("commenting a rule out renumbers nothing, so the remaining line "
          "numbers stay valid", _got.get("LINECOUNT") == "same")
    check("exactly the two superseded rules end up commented out",
          _got.get("COMMENTED") == "2")
    check("and a second run finds nothing left to do",
          _got.get("SECONDRUN") == "[]")
    if failures:
        print("       observed:", _got)

# Pruning must never run while the rule for the CURRENT subnet is absent -
# that would take a working connection away instead of tightening a stale
# one. Asserted on the source, because the guard is control flow around
# the privileged edit rather than something the pure function can express.
_cdb_prune = open(os.path.join(REPO, "connect-database.sh"), encoding="utf-8").read()
check("pruning is gated on the current rule being in place",
      '[ "$hba_current" = true ]' in _cdb_prune
      and "hba_current=false" in _cdb_prune)
check("and on this being a Docker install with a known subnet",
      '[ "$install_mode" = docker ] && [ -n "$subnet" ]' in _cdb_prune)
check("a superseded rule is commented out, never deleted",
      "# superseded $(date +%F) by connect-database.sh" in _cdb_prune
      and "sed -i" in _cdb_prune)
check("declining the prune leaves the rules and records them as a manual step",
      "no longer uses. Comment them out in" in _cdb_prune)
check("the prune goes through run(), so --dry-run changes nothing",
      "run sudo sed -i" in _cdb_prune)


print()
if failures:
    print(f"{len(failures)} FAILURE(S):")
    for f in failures:
        print(f"  - {f}")
    raise SystemExit(1)
print("ALL DBCHECK TESTS PASSED")
