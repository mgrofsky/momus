"""Test harness for tests/e2e/run_browser.sh only: store one answered NVD lookup in the lab brain's app database, from
a recorded answer read on standard input, through the app's own functions (app/nvd/parse.py clean_page, store.py
store_answer). Run with docker exec inside the lab brain container (working folder /opt/brain):
    docker exec -i <brain> python3 -B -c "$(cat tests/e2e/nvd_seed.py)" <product> <version> < brain/tests/nvd_recorded/<file>.json
It adds no route, setting or code path to the application; the lab brain has no route off the machine, so this is
the only way an answer can reach its cache in a test. The recorded answer is public NVD data, shortened for tests."""
import json
import sys

from app import db as dbm
from app.config import from_env
from app.nvd import parse, store

product, version = sys.argv[1], sys.argv[2]
assert product in parse.CPE_PRODUCTS and parse.valid_version(version), "a product and version Momus would look up"
settings = from_env()
page = parse.clean_page(json.load(sys.stdin))
db = dbm.connect(settings.db_path)
try:
    store.store_answer(db, (store.VERSION, product, version),
                       {"cves": page["cves"], "total": page["total"], "skipped": page["skipped"], "incomplete": False},
                       dbm.iso(), keep=store.limited(store.wanted(settings, db))[0])
    row = store.lookup(db, store.VERSION, product, version)
    print(f"seeded {product} {version}: state {row['state']}, {row['stored']} CVE(s)")
finally:
    db.close()
