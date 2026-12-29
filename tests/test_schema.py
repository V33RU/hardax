"""Validate the bundled command files against the shipped JSON schema, and
enforce cross-file invariants the schema cannot express (regex validity,
unique ids, doc-count consistency)."""
import os
import re
import json
import glob
from collections import Counter

import pytest
from jsonschema import Draft7Validator

from conftest import (COMMANDS_DIR, SCHEMA_PATH, REPO_ROOT, load_all_checks,
                      command_files, load_command_file)


def _schema():
    return json.load(open(SCHEMA_PATH, encoding="utf-8"))


def test_schema_file_ships_and_is_valid_draft7():
    assert os.path.isfile(SCHEMA_PATH), "commands.schema.json must ship in the package"
    Draft7Validator.check_schema(_schema())


def test_every_command_file_matches_schema():
    validator = Draft7Validator(_schema())
    files = command_files()
    assert files, "no check bundles found in hardax/commands - the glob is wrong"
    errors = []
    for fp in files:
        data = load_command_file(fp)
        for err in validator.iter_errors(data):
            errors.append(f"{os.path.basename(fp)}: {list(err.path)}: {err.message}")
    assert not errors, "schema violations:\n" + "\n".join(errors)


def test_all_safe_patterns_compile():
    bad = []
    for c in load_all_checks():
        try:
            re.compile(c["safe_pattern"], re.IGNORECASE | re.MULTILINE | re.DOTALL)
        except re.error as e:
            bad.append(f"{c['_file']} [{c['label']}]: {e}")
    assert not bad, "invalid safe_pattern regex:\n" + "\n".join(bad)


def test_ids_are_unique_across_all_files():
    ids = [(c["id"], c["_file"]) for c in load_all_checks() if c.get("id")]
    counts = Counter(i for i, _ in ids)
    dups = {i: n for i, n in counts.items() if n > 1}
    assert not dups, f"duplicate check ids: {dups}"


def test_categories_and_files_are_consistent():
    checks = load_all_checks()
    assert len(checks) > 700, "unexpectedly few checks"
    # Every check has a non-empty category.
    assert all(c.get("category") for c in checks)


def test_readme_badge_counts_match_reality():
    """Guards against doc drift: the README badges must match the real counts."""
    readme = os.path.join(REPO_ROOT, "README.md")
    if not os.path.isfile(readme):
        pytest.skip("README not present (installed context)")
    text = open(readme, encoding="utf-8").read()
    checks = load_all_checks()
    n_checks = len(checks)
    n_cats = len({c["category"] for c in checks})

    m = re.search(r"badge/checks-(\d+)", text)
    assert m and int(m.group(1)) == n_checks, (
        f"README checks badge {m.group(1) if m else '?'} != actual {n_checks}")
    m = re.search(r"badge/categories-(\d+)", text)
    assert m and int(m.group(1)) == n_cats, (
        f"README categories badge {m.group(1) if m else '?'} != actual {n_cats}")


def test_readme_prose_check_counts_match_reality():
    """The badge was enforced but the prose was not, so the README shipped
    "816 security checks" to PyPI while the badge and the actual bundle said
    826. Every number in the README that claims a check count is pinned here.
    """
    import re, os
    from conftest import load_all_checks
    n = len(load_all_checks())
    readme = os.path.join(REPO_ROOT, "README.md")
    text = open(readme, encoding="utf-8").read()
    claims = re.findall(r"(\d{3,4})\s+(?:[Ss]ecurity\s+)?[Cc]hecks", text)
    wrong = sorted({c for c in claims if int(c) != n})
    assert not wrong, (
        "README claims %s check(s) but the bundle has %d: %s"
        % ("/".join(wrong), n, readme))


def test_labels_are_unique_across_all_files():
    """Two checks sharing a label are indistinguishable in every report, in the
    XLSX filter and in any diff between runs, and the analysis engine keys
    attack-chain membership on the label. Ids were already pinned; labels were
    not."""
    import collections
    seen = collections.Counter(c["label"] for c in load_all_checks())
    dups = {l: n for l, n in seen.items() if n > 1}
    assert not dups, "duplicate check labels: %s" % dups


def test_no_two_checks_scan_the_same_name_set():
    """Guard against re-adding a binary-presence check that duplicates an
    existing one. Two checks may legitimately share a path list, but not a path
    list AND the same `grep -E` name alternation."""
    import re as _re
    seen = {}
    dups = []
    for c in load_all_checks():
        m = _re.search(r"for d in ([^;]+); do.*?grep -E '([^']+)'", c["command"], _re.S)
        if not m:
            continue
        key = (m.group(1).strip(), m.group(2))
        if key in seen:
            dups.append("%s duplicates %s" % (c["label"], seen[key]))
        seen[key] = c["label"]
    assert not dups, "checks scanning an identical path+name set:\n  " + "\n  ".join(dups)


def test_category_table_counts_match_reality():
    """Every category in the bundle appears in COVERAGE.md with the right count.

    This table used to live in the README, hand-maintained, and drifted to a
    total of 816 while the bundle had 855, with 9 of 29 rows stale. The README
    was later cut back to Overview, Installation, Usage and Roadmap, so the
    table now lives only in the generated COVERAGE.md.

    That makes this a different guard from
    test_committed_doc_matches_the_generator, which regenerates the doc and
    compares. Regeneration cannot catch a category missing from the
    generator's own display-name map, because both sides of that comparison
    run the same code: `NICE.get(cat, cat)` falls back to the raw key, so a
    new category would silently appear as SOME_RAW_KEY in a table of prose
    names. This checks the doc against the bundle instead.
    """
    import collections
    import importlib.util
    from conftest import load_all_checks

    real = collections.Counter(c["category"] for c in load_all_checks())
    gen = os.path.join(REPO_ROOT, "tools", "gen_coverage.py")
    spec = importlib.util.spec_from_file_location("gen_coverage_names", gen)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    missing = sorted(set(real) - set(mod.NICE))
    assert not missing, (
        "categories with no display name in tools/gen_coverage.py NICE, which "
        "would print as a raw key: %s" % missing)

    doc = open(os.path.join(REPO_ROOT, "COVERAGE.md"), encoding="utf-8").read()
    rows = re.findall(r"^\| ([A-Za-z][^|]*?) \| (\d+) \| \d+ \| \d+ \|$",
                      doc, re.M)
    assert rows, "category table not found in COVERAGE.md"
    by_name = {name.strip(): int(n) for name, n in rows}

    wrong = []
    for cat, n in sorted(real.items()):
        name = mod.NICE[cat]
        if by_name.get(name) != n:
            wrong.append("%s (%s): doc %s, bundle %d"
                         % (cat, name, by_name.get(name), n))
    assert not wrong, "stale category counts in COVERAGE.md: " + "; ".join(wrong)

    extra = sorted(set(by_name) - {mod.NICE[c] for c in real})
    assert not extra, "COVERAGE.md lists categories the bundle does not have: %s" % extra


def test_no_shadowed_helpers_within_a_test_file():
    """A second def of the same name silently replaces the first.

    Appending a helper named _apk to a file that already had one made three
    unrelated NSC tests fail, because they were calling the new function with
    the old signature. Python raises nothing for this, so it is pinned here.
    """
    import ast
    import glob
    import collections
    problems = []
    for path in sorted(glob.glob(os.path.join(REPO_ROOT, "tests", "*.py"))):
        tree = ast.parse(open(path, encoding="utf-8").read())
        names = [n.name for n in tree.body
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        dupes = [n for n, c in collections.Counter(names).items() if c > 1]
        if dupes:
            problems.append("%s: %s" % (os.path.basename(path), sorted(dupes)))
    assert not problems, "module-level names defined twice: " + "; ".join(problems)


# Metadata a check may declare that the engine deliberately does not read.
# Everything else a bundle declares must be consumed somewhere in hardax/, or
# it is decoration that reads as coverage without being coverage.
INTENTIONALLY_UNREAD_KEYS = {
    # Operational note on which checks need root. Nothing gates on it yet; the
    # engine reports a refused probe as UNMEASURED instead of predicting it.
    "requires_root",
}


def test_every_declared_metadata_key_is_read_by_the_engine():
    """A key a bundle declares but no code reads is decoration.

    194 such lines accumulated across the bundles: 41 `requires_manual_review`
    that were always true, a `[meta]` table left over from an imported
    testcase format, and 54 real NIST SP 800-121 section mappings split across
    two spellings of the same key name, none of which reached a report. The
    compliance ones looked like coverage in the source and were absent from
    every output. This pins the set, so a new key has to be wired up or
    declared unread on purpose.
    """
    declared = set()
    for chk in load_all_checks():
        declared.update(chk.keys())
    declared.discard("_file")  # added by the loader, not by a bundle

    src = ""
    for name in ("__init__.py", "ai.py", "analysis.py"):
        p = os.path.join(REPO_ROOT, "hardax", name)
        if os.path.isfile(p):
            src += open(p, encoding="utf-8").read()

    unread = sorted(
        k for k in declared
        if k not in INTENTIONALLY_UNREAD_KEYS
        and f'"{k}"' not in src and f"'{k}'" not in src
    )
    assert not unread, (
        "bundle keys no code reads (wire them into the report or add them to "
        "INTENTIONALLY_UNREAD_KEYS with a reason): " + ", ".join(unread))


def test_compliance_mappings_reach_the_report_row():
    """The NIST and CIS mappings must survive into a check row.

    nist_800_121 and cis_level were declared on 71 checks and copied into no
    row, so no report, search index or export could show them. Reading them
    off the bundle is not enough: the row dict is what every writer consumes.
    """
    import hardax
    for key, expected_min in (("nist_800_121", 54), ("cis_level", 17),
                              ("nist_800_53", 39), ("cis_id", 17)):
        carrying = [c for c in load_all_checks() if c.get(key)]
        assert len(carrying) >= expected_min, (
            f"{key}: {len(carrying)} checks declare it, expected at least "
            f"{expected_min}")
        src = open(os.path.join(REPO_ROOT, "hardax", "__init__.py"),
                   encoding="utf-8").read()
        assert f'chk.get("{key}"' in src, (
            f"{key} is declared on {len(carrying)} checks but never copied "
            f"onto a check row, so no writer can emit it")
