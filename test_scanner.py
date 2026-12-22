#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Bo kiem thu don vi (Unit Test) cho nmap_auto_scanner.py."""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nmap_auto_scanner as s


def main():
    # 1. Kiem tra validate_target & chan Command/Argument Injection
    assert s.validate_target("192.168.56.102") == "192.168.56.102"
    assert s.validate_target("192.168.56.0/24") == "192.168.56.0/24"
    assert s.validate_target("scanme.nmap.org") == "scanme.nmap.org"
    assert s.validate_target("localhost") == "localhost"
    assert s.validate_target("2001:db8::1") == "2001:db8::1"
    for bad in (
        "192.168.56.102; rm -rf /",
        "127.0.0.1 && id",
        "$(whoami)",
        "10.0.0.1 | cat /etc/passwd",
        "--script=evil.nse",
        "-oN.txt",
        "...",
        "-.-",
    ):
        try:
            s.validate_target(bad)
            raise AssertionError(f"Khong chan duoc chuoi nguy hiem: {bad}")
        except ValueError:
            pass

    # 2. Kiem tra validate_ports & build_command
    assert s.validate_ports("22,80,1-1000") == "22,80,1-1000"
    assert s.validate_ports("T:21-25,U:53,161") == "T:21-25,U:53,161"
    for bad_port in ("--script", "0", "70000", "100-50", "80;id", ""):
        try:
            s.validate_ports(bad_port)
            raise AssertionError(f"Khong chan duoc cong khong hop le: {bad_port}")
        except ValueError:
            pass

    cmd_quick = s.build_command("nmap", "192.168.56.102", "quick", ports="22,80", timing="T3")
    assert "--top-ports" not in cmd_quick and "100" not in cmd_quick
    assert "-p" in cmd_quick and "22,80" in cmd_quick and "-T3" in cmd_quick
    cmd_vuln = s.build_command("nmap", "192.168.56.102", "vuln")
    assert "--script-timeout" in cmd_vuln
    cmd_v6 = s.build_command("nmap", "2001:db8::1", "quick")
    assert "-6" in cmd_v6

    # 3. Kiem tra boc tach XML & phan loai rui ro (bao gom chong bao dong gia NOT VULNERABLE)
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
      <port protocol="tcp" portid="25">
        <state state="open"/>
        <service name="smtp" product="Postfix smtpd"/>
        <script id="smtp-vuln-cve2010-4344" output="The SMTP server is not Exim: NOT VULNERABLE (CVE-2010-4344)"/>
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
    assert ports[2]["risk"] == "TRUNG BINH", f"Bao dong gia NOT VULNERABLE: {ports[2]['risk']}"
    assert ports[3]["risk"] == "THAP"

    # 4. Kiem tra xuat bao cao 3 dinh dang (JSON, CSV, HTML) trong thu muc tam
    with tempfile.TemporaryDirectory() as tmpdir:
        base = os.path.join(tmpdir, "sample_report")
        s.export_reports(parsed, base)
        for ext in (".json", ".csv", ".html"):
            fpath = base + ext
            assert os.path.isfile(fpath) and os.path.getsize(fpath) > 80, f"Tep loi: {fpath}"

        # 5. Kiem tra che do discovery (host khong co cong) van hien thi trong CSV va HTML
        disc_xml = '''<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sn -PR -PE -oX - 192.168.56.0/24" startstr="Mon Dec 21 06:50:17 2026">
  <host>
    <status state="up"/>
    <address addr="192.168.56.102" addrtype="ipv4"/>
  </host>
  <runstats><finished elapsed="0.45"/></runstats>
</nmaprun>'''
        disc_base = os.path.join(tmpdir, "discovery_report")
        s.export_reports(s.parse_xml(disc_xml), disc_base)
        with open(disc_base + ".html", encoding="utf-8") as fh:
            html_content = fh.read()
        assert "192.168.56.102" in html_content, "Bao cao HTML che do discovery bi trong!"

    s.print_summary(parsed)
    print("\nSCANNER_UNIT_TEST_PASSED")


if __name__ == "__main__":
    main()
