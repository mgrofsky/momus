#!/usr/bin/env python3
"""nmap_merge.py - merge the XML of recon's nmap bursts (nmap_parts/chunk_*.xml) into one nmap.xml, and their normal
output into nmap.txt. Standard library only.

The first readable chunk's root element (with its scan information) is kept, with its own hosts and then every other
chunk's hosts, in chunk order, each exactly once. A chunk that does not parse is left out. With no readable chunk no
nmap.xml is written. Prints "nmap merged hosts: <n>"."""
import glob
import os
import sys
import xml.etree.ElementTree as ET  # nosec B405 -- nmap's own output from this run, written by nmap in the run folder


def merge(paths):
    """(root element or None, number of hosts) for the XML files in paths, in that order."""
    root, hosts = None, 0
    for f in paths:
        try:
            r = ET.parse(f).getroot()  # nosec B314 -- nmap's own output from this run, written by nmap in the run folder
        except (ET.ParseError, OSError):
            continue
        found = list(r.findall("host"))      # taken before the first root's hosts are moved
        if root is None:
            root = r
            for h in found:
                root.remove(h)
        for h in found:
            root.append(h)
            hosts += 1
    return root, hosts


def main(argv=None):
    run_dir = (argv or sys.argv[1:] or ["."])[0]
    parts = os.path.join(run_dir, "nmap_parts")
    root, hosts = merge(sorted(glob.glob(os.path.join(parts, "chunk_*.xml"))))
    if root is not None:
        ET.ElementTree(root).write(os.path.join(run_dir, "nmap.xml"), encoding="unicode", xml_declaration=True)
    with open(os.path.join(run_dir, "nmap.txt"), "w") as out:
        for f in sorted(glob.glob(os.path.join(parts, "chunk_*.txt"))):
            with open(f) as fh:
                out.write(fh.read())
    print("nmap merged hosts:", hosts)
    return 0


if __name__ == "__main__":
    sys.exit(main())
