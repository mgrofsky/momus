"""Unit tests for template_index.py: the strict line reader on ordinary and hostile template files, the walk of a set
(no link followed, size cap, inside the folder), the index file and its strict reader, the published counts, the
product a template declares (on ordinary and hostile files), and the products file bound to its index."""
import json
import os
import shutil
import tempfile
import unittest

import template_index as T

GOOD = """id: CVE-2099-0001

info:
  name: Example product - remote code execution
  author: someone
  severity: critical
  description: |
    tags: injected-by-description
    severity: info
    cve-id: CVE-2099-9999
  reference:
    - https://example.test/advisory
  classification:
    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    cvss-score: 9.8
    cve-id: CVE-2099-0001
    cwe-id: CWE-77
  metadata:
    max-request: 1
    tags: not-these
  tags: cve,cve2099,rce,kev

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "marker"
"""


def write(root, rel, text, mode="w"):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, mode) as fh:
        fh.write(text)
    return p


def with_product(cpe=None, vendor=None, product=None, extra_meta=""):
    """GOOD with a classification cpe line and metadata vendor and product lines (each only when given)."""
    t = GOOD
    if cpe is not None:
        t = t.replace("    cwe-id: CWE-77\n", f"    cwe-id: CWE-77\n    cpe: {cpe}\n")
    meta = "".join(f"    {k}: {v}\n" for k, v in (("vendor", vendor), ("product", product)) if v is not None) + extra_meta
    return t.replace("    max-request: 1\n", "    max-request: 1\n" + meta)


CPE_PHP = "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"


class ProductReader(unittest.TestCase):
    def test_reads_the_cpe_and_the_metadata_pair(self):
        self.assertEqual(T.read_product(with_product(cpe=CPE_PHP)), "php:php")
        self.assertEqual(T.read_product(with_product(vendor="php", product="php")), "php:php")
        self.assertEqual(T.read_product(with_product(cpe=CPE_PHP, vendor="php", product="php")), "php:php")
        self.assertEqual(T.read_product(with_product(cpe="CPE:2.3:A:Apache:HTTP_Server:*:*:*:*:*:*:*:*")), "apache:http_server")
        self.assertEqual(T.read_product(with_product(cpe="cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*")), "joomla:joomla\\!")
        self.assertEqual(T.read_product(with_product(cpe=f"'{CPE_PHP}'")), "php:php")
        self.assertEqual(T.read_product(with_product(vendor="php", product="php  # a comment")), "php:php")
        # the index reads the template the same with or without a product
        self.assertEqual(T.read_template(with_product(cpe=CPE_PHP))["cves"], ["CVE-2099-0001"])

    def test_no_product_declared(self):
        self.assertIsNone(T.read_product(GOOD))
        self.assertIsNone(T.read_product(with_product(vendor="php")))           # vendor without product
        self.assertIsNone(T.read_product(with_product(product="php")))          # product without vendor

    def test_more_than_the_reader_can_state_exactly(self):
        hostile = {
            "cpe and metadata disagree": with_product(cpe=CPE_PHP, vendor="f5", product="nginx"),
            "a CPE of an operating system": with_product(cpe="cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"),
            "a CPE with a wildcard product": with_product(cpe="cpe:2.3:a:php:*:*:*:*:*:*:*:*:*"),
            "a CPE short of fields": with_product(cpe="cpe:2.3:a:php:php"),
            "a CPE with an escaped colon": with_product(cpe="cpe:2.3:a:php\\:x:php:*:*:*:*:*:*:*:*"),
            "a CPE 2.2 URI": with_product(cpe="cpe:/a:php:php"),
            "a CPE in a flow list": with_product(cpe=f"[{CPE_PHP}]"),
            "a quoted CPE with an escape": with_product(cpe='"cpe:2.3:a:joomla:joomla\\!:*:*:*:*:*:*:*:*"'),
            "a product list": with_product(vendor="php", product="[php, php-fpm]"),
            "a comma-separated product": with_product(vendor="php", product="php,php-fpm"),
            "a product with a space": with_product(vendor="php", product="'php fpm'"),
            "a block-list product": with_product(vendor="php", extra_meta="    product:\n      - php\n      - other\n"),
            "an anchored vendor": with_product(vendor="&v php", product="php"),
            "an alias product": with_product(vendor="php", product="*p"),
            "a duplicate metadata key": with_product(vendor="php", product="php", extra_meta="    product: other\n"),
            "a block scalar product": with_product(vendor="php", extra_meta="    product: |\n      php\n"),
            "a list item where metadata keys are": GOOD.replace("    max-request: 1\n", "    - vendor: php\n"),
            "a NUL byte": with_product(cpe=CPE_PHP) + "\x00",
            "a line separator": with_product(cpe=CPE_PHP).replace("max-request: 1", "max-request: 1\u2028"),
            "a tab in an indentation": with_product(vendor="php", product="php").replace("    vendor:", "\tvendor:"),
            "a document marker": with_product(cpe=CPE_PHP) + "---\nid: other\n",
            "a CR inside a line": with_product(cpe=CPE_PHP).replace("cpe: cpe", "cpe:\r cpe"),
            "a long vendor": with_product(vendor="v" * 65, product="php"),
            "an upper-case escape other than !": with_product(cpe="cpe:2.3:a:php:php\\?:*:*:*:*:*:*:*:*"),
        }
        for why, text in hostile.items():
            self.assertIsNone(T.read_product(text), why)

    def test_description_and_nested_keys_never_set_a_product(self):
        t = GOOD.replace("    severity: info\n", "    severity: info\n    vendor: php\n    product: php\n"
                                                    "    cpe: cpe:2.3:a:php:php:*:*:*:*:*:*:*:*\n")
        self.assertIsNone(T.read_product(t))
        nested = GOOD.replace("    max-request: 1\n", "    max-request: 1\n    other:\n      vendor: php\n      product: php\n")
        self.assertIsNone(T.read_product(nested))


class ProductsFile(unittest.TestCase):
    """The products file: every indexed template's SHA-256 at build and the product it declares (or null), bound to
    the index it was written with."""
    P1, P2 = "http/cves/CVE-2099-0001.yaml", "http/cves/CVE-2099-0002.yaml"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tprod-")
        self.set = os.path.join(self.tmp, "set")
        write(self.set, self.P1, with_product(cpe=CPE_PHP))
        write(self.set, self.P2, GOOD.replace("CVE-2099-0001", "CVE-2099-0002"))
        write(self.set, "network/n.yaml", with_product(cpe=CPE_PHP).replace("http:", "tcp:"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sha(self, rel):
        import hashlib
        with open(os.path.join(self.set, rel), "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()

    def test_build_records_hash_and_product_of_every_indexed_template(self):
        prods = {}
        ix = T.build(self.set, "v1.2.3", products=prods)
        self.assertEqual(prods, {self.P1: {"sha256": self.sha(self.P1), "product": "php:php"},
                                 self.P2: {"sha256": self.sha(self.P2), "product": None}})
        self.assertEqual(ix, T.build(self.set, "v1.2.3", now=None) | {"created_at": ix["created_at"]})   # the index is unchanged
        T.write_index(self.set, ix)
        T.write_products(self.set, ix, prods)
        loaded = T.load_index(self.set)
        self.assertEqual(T.load_products(self.set, loaded), prods)
        self.assertEqual(json.load(open(os.path.join(self.set, T.PRODUCTS_FILE)))["schema"], "momus-template-products-v2")

    def test_strict_reader_and_binding(self):
        prods = {}
        ix = T.build(self.set, "v1.2.3", products=prods)
        T.write_index(self.set, ix)
        T.write_products(self.set, ix, prods)
        p = os.path.join(self.set, T.PRODUCTS_FILE)
        good = json.load(open(p))
        row = good["templates"][self.P1]
        bad = [dict(good, index_created_at="2000-01-01T00:00:00Z"),            # written with another index
               dict(good, version="v9.9.9"),
               dict(good, schema="momus-template-products-v1"),
               dict(good, extra=1),
               dict(good, templates={**good["templates"], "http/missing.yaml": row}),   # a path the index does not hold
               dict(good, templates={self.P1: row}),                                    # an indexed path left out
               dict(good, templates={**good["templates"], self.P1: dict(row, product="php")}),
               dict(good, templates={**good["templates"], self.P1: dict(row, product="PHP:PHP")}),
               dict(good, templates={**good["templates"], self.P1: dict(row, product=["php:php"])}),
               dict(good, templates={**good["templates"], self.P1: dict(row, sha256="ABC")}),
               dict(good, templates={**good["templates"], self.P1: dict(row, sha256=row["sha256"].upper())}),
               dict(good, templates={**good["templates"], self.P1: dict(row, extra=1)}),
               dict(good, templates={**good["templates"], self.P1: "php:php"}),
               dict(good, templates=[])]
        for doc in bad:
            json.dump(doc, open(p, "w"))
            self.assertIsNone(T.load_products(self.set, T.load_index(self.set)), doc)
        open(p, "w").write('{"schema": "a", "schema": "b"}')
        self.assertIsNone(T.load_products(self.set, T.load_index(self.set)))
        os.remove(p)
        self.assertIsNone(T.load_products(self.set, T.load_index(self.set)))
        os.symlink(os.path.join(self.tmp, "elsewhere"), p)
        self.assertIsNone(T.load_products(self.set, T.load_index(self.set)))
        self.assertIsNone(T.load_products(self.set, None))

    def test_the_main_entry_writes_both_files(self):
        self.assertEqual(T.main(["build", "--templates", self.set, "--version", "v1.2.3"]), 0)
        ix = T.load_index(self.set)
        self.assertEqual(T.load_products(self.set, ix)[self.P1], {"sha256": self.sha(self.P1), "product": "php:php"})


class Reader(unittest.TestCase):
    def test_reads_an_ordinary_template_and_ignores_look_alikes(self):
        t = T.read_template(GOOD)
        self.assertEqual(t, {"id": "CVE-2099-0001", "severity": "critical", "cves": ["CVE-2099-0001"],
                             "tags": ["cve", "cve2099", "kev", "rce"], "keys": ["http", "id", "info"]})

    def test_list_forms(self):
        flow = GOOD.replace("  tags: cve,cve2099,rce,kev", "  tags: [cve, 'kev']").replace(
            "    cve-id: CVE-2099-0001", "    cve-id: [CVE-2099-0001, cve-2099-0002]")
        self.assertEqual(T.read_template(flow)["cves"], ["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(T.read_template(flow)["tags"], ["cve", "kev"])
        block = GOOD.replace("  tags: cve,cve2099,rce,kev", "  tags:\n    - cve\n    - kev").replace(
            "    cve-id: CVE-2099-0001", "    cve-id:\n    - CVE-2099-0003")
        self.assertEqual(T.read_template(block)["cves"], ["CVE-2099-0003"])
        self.assertEqual(T.read_template(block)["tags"], ["cve", "kev"])

    def test_no_cve_and_no_severity(self):
        t = T.read_template("id: plain-check\ninfo:\n  name: x\n  tags: misconfig\n")
        self.assertEqual(t, {"id": "plain-check", "severity": "unknown", "cves": [], "tags": ["misconfig"], "keys": ["id", "info"]})
        self.assertEqual(T.read_template(GOOD.replace("\n", "\r\n"))["cves"], ["CVE-2099-0001"])     # CRLF lines are read

    def test_hostile_templates_are_skipped(self):
        hostile = {
            "tab indent": GOOD.replace("  severity: critical", "\tseverity: critical"),
            "two documents": GOOD + "---\nid: other\ninfo:\n  severity: low\n",
            "duplicate id": GOOD.replace("id: CVE-2099-0001", "id: CVE-2099-0001\nid: other"),
            "duplicate tags": GOOD.replace("  tags: cve,cve2099,rce,kev", "  tags: cve\n  tags: rce"),
            "duplicate cve-id": GOOD.replace("    cwe-id: CWE-77", "    cve-id: CVE-2099-0005"),
            "duplicate info": GOOD + "info:\n  severity: low\n",
            "merge key": GOOD.replace("  author: someone", "  <<: *base"),
            "anchor in tags": GOOD.replace("tags: cve,cve2099,rce,kev", "tags: &t cve"),
            "alias in cve": GOOD.replace("    cve-id: CVE-2099-0001", "    cve-id: *c"),
            "explicit tag": GOOD.replace("  severity: critical", "  severity: !!str critical"),
            "block scalar tags": GOOD.replace("  tags: cve,cve2099,rce,kev", "  tags: |\n    rce"),
            "open quote": GOOD.replace("  severity: critical", "  severity: \"critical"),
            "open flow": GOOD.replace("  tags: cve,cve2099,rce,kev", "  tags: [cve,\n    rce]"),
            "escape in quotes": GOOD.replace("  severity: critical", '  severity: "crit\\x69cal"'),
            "bad severity": GOOD.replace("  severity: critical", "  severity: catastrophic"),
            "bad cve": GOOD.replace("    cve-id: CVE-2099-0001", "    cve-id: CVE-99-1"),
            "bad tag": GOOD.replace("tags: cve,cve2099,rce,kev", "tags: cve,$(id)"),
            "bad id": GOOD.replace("id: CVE-2099-0001", "id: ../../etc/passwd"),
            "no id": GOOD.replace("id: CVE-2099-0001", "name: x"),
            "no info": "id: x\nhttp:\n  - method: GET\n",
            "info as flow": "id: x\ninfo: {severity: low, tags: rce}\n",
            "uneven keys": "id: x\ninfo:\n  name: x\n tags: rce\n",
            "continuation into tags": GOOD.replace("  tags: cve,cve2099,rce,kev", "  tags:\n    - cve\n      rce"),
            "item in info": GOOD.replace("  author: someone", "  - author"),
            "deeper key under a value": GOOD.replace("  name: Example product - remote code execution",
                                                     "  name: x\n      tags: evil"),
            "quoted key": GOOD.replace("  tags: cve,cve2099,rce,kev", '  "tags": rce'),
            "complex key": GOOD.replace("  tags: cve,cve2099,rce,kev", "  ? tags\n  : rce"),
            "NUL byte": GOOD.replace("name: Example", "name: Ex\x00ample"),
            "control character": GOOD.replace("name: Example", "name: Ex\x1bample"),
            "U+2028 inside a value": GOOD.replace("  author: someone", "  author: someone\u2028  tags: dos"),
            "NEL inside a value": GOOD.replace("  author: someone", "  author: someone\x85  tags: dos"),
            "a CR inside a line": GOOD.replace("  author: someone", "  author: someone\r  tags: dos"),
        }
        for name, text in hostile.items():
            self.assertIsNone(T.read_template(text), name)

    def test_only_plain_http_templates_are_checks(self):
        t = T.read_template(GOOD)
        self.assertTrue(T.is_check_template("http/cves/x.yaml", t))
        self.assertFalse(T.is_check_template("network/x.yaml", t))
        for extra in ("self-contained: true\n", "flow: http(1)\n", "workflows:\n  - template: x.yaml\n", "headless:\n  - steps: []\n",
                      "code:\n  - engine: [sh]\n", "javascript:\n  - code: x\n", "tcp:\n  - inputs: []\n", "unknown-key: 1\n"):
            t = T.read_template(GOOD + extra)
            self.assertFalse(t is not None and T.is_check_template("http/cves/x.yaml", t), extra)
        self.assertTrue(T.is_check_template("http/cves/x.yaml", T.read_template(GOOD + "variables:\n  a: b\n")))
        legacy = T.read_template(GOOD.replace("http:\n", "requests:\n"))
        self.assertFalse(T.is_check_template("http/cves/x.yaml", legacy))      # the legacy key is no plain HTTP template

    def test_description_text_never_sets_a_field(self):
        t = T.read_template(GOOD)
        self.assertNotIn("CVE-2099-9999", t["cves"])
        self.assertNotIn("injected-by-description", t["tags"])
        self.assertNotIn("not-these", t["tags"])


class SetFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tindex-")
        self.set = os.path.join(self.tmp, "set")
        os.makedirs(self.set)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_build_skips_links_large_files_and_counts(self):
        write(self.set, "http/cves/2099/CVE-2099-0001.yaml", GOOD)
        write(self.set, "http/misc/plain.yaml", "id: plain\ninfo:\n  severity: low\n  tags: misconfig\nhttp:\n  - method: GET\n")
        write(self.set, "http/misc/flow.yaml", "id: flowed\ninfo:\n  severity: low\nflow: http(1)\nhttp:\n  - method: GET\n")
        write(self.set, "dns/d.yaml", "id: d\ninfo:\n  severity: low\ndns:\n  - name: x\n")
        write(self.set, "http/misc/broken.yaml", "id: broken\ninfo: {x: 1}\n")
        write(self.set, "http/misc/huge.yaml", GOOD + "#" * (T.MAX_TEMPLATE_BYTES + 1))
        write(self.set, "http/misc/binary.yaml", b"id: x\ninfo:\n  severity: \xff\n", mode="wb")
        outside = write(self.tmp, "outside/CVE-2099-7777.yaml", GOOD.replace("CVE-2099-0001", "CVE-2099-7777"))
        os.symlink(outside, os.path.join(self.set, "http", "misc", "linked.yaml"))
        os.symlink(os.path.dirname(outside), os.path.join(self.set, "http", "linkdir"))
        os.mkfifo(os.path.join(self.set, "http", "misc", "fifo.yaml"))
        write(self.set, "http/misc/notes.txt", GOOD)
        ix = T.build(self.set, "v1.2.3")
        paths = [t["path"] for t in ix["templates"]]
        self.assertEqual(paths, ["http/cves/2099/CVE-2099-0001.yaml", "http/misc/plain.yaml"])
        self.assertEqual((ix["files"], ix["read"], ix["skipped"], ix["not_checks"]), (7, 2, 3, 2))  # broken, huge, binary;
        # flow and dns: no plain HTTP template; a FIFO is no file
        self.assertNotIn("CVE-2099-7777", json.dumps(ix))           # nothing behind a link is read
        self.assertEqual(ix["version"], "v1.2.3")

    def test_index_round_trip_and_strict_reader(self):
        write(self.set, "http/cves/CVE-2099-0001.yaml", GOOD)
        T.write_index(self.set, T.build(self.set, "v1.2.3"))
        self.assertEqual(T.load_index(self.set)["templates"][0]["id"], "CVE-2099-0001")
        p = os.path.join(self.set, T.INDEX_FILE)
        good = json.load(open(p))
        bad_rows = [dict(good["templates"][0], path="../x.yaml"), dict(good["templates"][0], cves=["cve-1"]),
                    dict(good["templates"][0], extra=1), dict(good["templates"][0], tags=["a b"]), "x"]
        for row in bad_rows:
            doc = dict(good, templates=[good["templates"][0], row])
            json.dump(doc, open(p, "w"))
            self.assertIsNone(T.load_index(self.set), row)          # one bad row: no index at all
        open(p, "w").write('{"schema": "a", "schema": "b"}')
        self.assertIsNone(T.load_index(self.set))
        os.remove(p)
        os.symlink(os.path.join(self.tmp, "elsewhere"), p)
        self.assertIsNone(T.load_index(self.set))
        self.assertIsNone(T.load_index(os.path.join(self.tmp, "missing")))

    def test_checks_and_published_counts(self):
        excluded = {"dos", "fuzz", "intrusive"}
        ix = {"version": "v1.2.3", "templates": [
            {"path": "http/a.yaml", "id": "a", "cves": ["CVE-2099-0001"], "tags": ["cve"], "severity": "high"},
            {"path": "http/b.yaml", "id": "b", "cves": ["CVE-2099-0001"], "tags": ["rce"], "severity": "high"},
            {"path": "http/c.yaml", "id": "c", "cves": ["CVE-2099-0002"], "tags": ["sqli"], "severity": "high"},
            {"path": "http/d.yaml", "id": "d", "cves": ["CVE-2099-0003"], "tags": ["dos"], "severity": "high"},
            {"path": "network/e.yaml", "id": "e", "cves": ["CVE-2099-0004"], "tags": ["cve"], "severity": "high"}]}
        self.assertEqual([t["id"] for t in T.checks(ix, "CVE-2099-0001", excluded)], ["a", "b"])
        self.assertEqual([t["id"] for t in T.checks(ix, "CVE-2099-0001", excluded, "safe")], ["a"])
        self.assertEqual(T.checks(ix, "CVE-2099-0003", excluded), [])     # an always-excluded tag is never run
        self.assertEqual(T.checks(ix, "CVE-2099-0004", excluded), [])     # not an http/ template
        doc = T.published_doc([ix], excluded)
        self.assertEqual(doc["cves"], [{"id": "CVE-2099-0001", "checks": 2, "profile": "safe"},
                                       {"id": "CVE-2099-0002", "checks": 1, "profile": "active"}])
        text = json.dumps(doc)
        for leak in ("http/", "a.yaml", '"a"', "sqli"):
            self.assertNotIn(leak, text)                                  # no path, name or tag is published
        pub = os.path.join(self.tmp, "pub")
        self.assertTrue(T.publish(pub, doc))
        self.assertFalse(T.publish(pub, dict(doc, created_at="2099-01-01T00:00:00Z")))   # unchanged: not rewritten
        self.assertTrue(T.publish(pub, dict(doc, cves=doc["cves"][:1])))

    def test_exclude_tags_fail_closed(self):
        conf = os.path.join(self.tmp, "conf")
        os.makedirs(conf)
        self.assertIsNone(T.read_exclude_tags(conf))
        write(conf, "exclude_tags.txt", "# nothing\n\n")
        self.assertIsNone(T.read_exclude_tags(conf))
        write(conf, "exclude_tags.txt", "dos\nfuzz # comment\n")
        self.assertEqual(T.read_exclude_tags(conf), {"dos", "fuzz"})


if __name__ == "__main__":
    unittest.main()
