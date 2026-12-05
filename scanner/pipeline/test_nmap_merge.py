"""nmap_merge.py: every host of every nmap burst reaches nmap.xml exactly once, with one chunk, several, or none."""
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET  # nosec B405 -- test fixtures written by this test

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nmap_merge as NM  # noqa: E402


def chunk(addrs):
    hosts = "".join(f'<host><status state="up"/><address addr="{a}" addrtype="ipv4"/>'
                    f'<ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host>' for a in addrs)
    return f'<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sT"><scaninfo type="connect"/>{hosts}<runstats/></nmaprun>'


class Merge(unittest.TestCase):
    def setUp(self):
        self.run = tempfile.mkdtemp(prefix="nmap-merge-")
        self.addCleanup(shutil.rmtree, self.run, True)
        os.makedirs(os.path.join(self.run, "nmap_parts"))

    def write(self, chunks):
        for i, addrs in enumerate(chunks):
            base = os.path.join(self.run, "nmap_parts", f"chunk_{i:03d}")
            with open(base, "w") as fh:
                fh.write("".join(a + "\n" for a in addrs))
            with open(base + ".xml", "w") as fh:
                fh.write(chunk(addrs))
            with open(base + ".txt", "w") as fh:
                fh.write(f"burst {i}\n")

    def merged(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(NM.main([self.run]), 0)
        p = os.path.join(self.run, "nmap.xml")
        addrs = [h.find("address").get("addr") for h in ET.parse(p).getroot().findall("host")] if os.path.exists(p) else None  # nosec B314 -- written by this test
        return addrs, out.getvalue().strip()

    def test_one_chunk_keeps_every_host(self):
        self.write([["192.0.2.1", "192.0.2.2", "192.0.2.3"]])
        self.assertEqual(self.merged(), (["192.0.2.1", "192.0.2.2", "192.0.2.3"], "nmap merged hosts: 3"))

    def test_two_chunks_keep_every_host_once_in_order(self):
        self.write([["192.0.2.1", "192.0.2.2"], ["198.51.100.1"]])
        addrs, line = self.merged()
        self.assertEqual((addrs, line), (["192.0.2.1", "192.0.2.2", "198.51.100.1"], "nmap merged hosts: 3"))
        root = ET.parse(os.path.join(self.run, "nmap.xml")).getroot()  # nosec B314 -- written by this test
        self.assertEqual((root.tag, len(root.findall("scaninfo")), len(root.findall("runstats"))), ("nmaprun", 1, 1))
        with open(os.path.join(self.run, "nmap.txt")) as fh:
            self.assertEqual(fh.read(), "burst 0\nburst 1\n")

    def test_no_chunk_writes_no_xml(self):
        self.assertEqual(self.merged(), (None, "nmap merged hosts: 0"))

    def test_an_unreadable_chunk_is_left_out(self):
        self.write([["192.0.2.1"], ["198.51.100.1"]])
        with open(os.path.join(self.run, "nmap_parts", "chunk_000.xml"), "w") as fh:
            fh.write("<nmaprun><host>")              # a burst cut short
        self.assertEqual(self.merged(), (["198.51.100.1"], "nmap merged hosts: 1"))


if __name__ == "__main__":
    unittest.main()
