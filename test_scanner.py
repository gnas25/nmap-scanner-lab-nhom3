#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bo kiem thu don vi (Unit Test) cho nmap_auto_scanner.py."""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nmap_auto_scanner as s


def main():
    # 1. Kiem tra validate_target & chan Command Injection
    assert s.validate_target("192.168.56.102") == "192.168.56.102"
    assert s.validate_target("192.168.56.0/24") == "192.168.56.0/24"
    assert s.validate_target("scanme.nmap.org") == "scanme.nmap.org"
    for bad in ("192.168.56.102; rm -rf /", "127.0.0.1 && id", "$(whoami)", "10.0.0.1 | cat /etc/passwd"):
        try:
            s.validate_target(bad)
            raise AssertionError(f"Khong chan duoc chuoi nguy hiem: {bad}")
        except ValueError:
            pass

    # 2. Kiem tra boc tach XML & phan loai rui ro
    sample_xml = '''<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sS -sV --script vuln -oX - 192.168.56.102" version="7.99" startstr="Mon Dec 21 06:50:17 2026">
  <host>
    <status state="up"/>
    <address addr="192.168.56.102" addrtype="ipv4"/>
    <address addr="8E:C7:82:EA:6C:18" addrtype="mac"/>
    <ports>
      <port protocol="tcp" portid="21">
        <state state="open"/>
        <service name="ftp" product="vsftpd" version="2.3.4"><cpe>cpe:/a:vsftpd:vsftpd:2.3.4</cpe></service>
        <script id="ftp-vsftpd-backdoor" output="VULNERABLE: CVE-2011-2523"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="4.7p1"/>
      </port>
      <port protocol="tcp" portid="8009">
        <state state="open"/>
        <service name="ajp13" product="Apache Jserv"/>
      </port>
    </ports>
    <os><osmatch name="Linux 4.15 - 5.19" accuracy="97"/></os>
  </host>
  <runstats><finished elapsed="12.40"/></runstats>
</nmaprun>'''

    parsed = s.parse_xml(sample_xml)
    ports = parsed["hosts"][0]["ports"]
    assert ports[0]["risk"] == "CAO (CO LO HONG)"
    assert ports[1]["risk"] == "TRUNG BINH"
    assert ports[2]["risk"] == "THAP"

    # 3. Kiem tra xuat bao cao 3 dinh dang (JSON, CSV, HTML) trong thu muc tam
    with tempfile.TemporaryDirectory() as tmpdir:
        base = os.path.join(tmpdir, "sample_report")
        s.export_reports(parsed, base)
        for ext in (".json", ".csv", ".html"):
            fpath = base + ext
            assert os.path.isfile(fpath) and os.path.getsize(fpath) > 80, f"Tep loi: {fpath}"

    s.print_summary(parsed)
    print("\nSCANNER_UNIT_TEST_PASSED")


if __name__ == "__main__":
    main()
