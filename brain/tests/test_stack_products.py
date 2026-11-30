"""The scanner's stack-pass map (scanner/config/stack_products.txt) and the brain's curated product map
(app/nvd/products.py) name the same components and the same products: the two containers share no code, so this test
reads both files."""
import os

import fixtures
from app.nvd import products as P

MAP = os.path.join(fixtures.REPO, "scanner", "config", "stack_products.txt")


def scanner_rows():
    rows = []
    with open(MAP, encoding="utf-8") as fh:
        for line in fh.read().split("\n"):
            if not line.strip() or line.startswith("#"):
                continue
            name, product = line.split("\t")
            rows.append((name, product))
    return rows


def brain_rows():
    return [(comp, f"{v}:{p}") for _, _, comps, pairs in P.TABLE for comp in comps for v, p in pairs]


def test_the_scanner_map_equals_the_brains_product_map():
    assert sorted(scanner_rows()) == sorted(brain_rows())


def test_no_line_twice_and_names_stay_distinct_when_case_folded():
    rows = scanner_rows()
    assert len(rows) == len(set(rows))
    names = {n for n, _ in rows}
    assert len({n.casefold() for n in names}) == len(names)
