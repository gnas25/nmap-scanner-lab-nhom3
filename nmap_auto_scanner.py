#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""nmap_auto_scanner.py - Cong cu ra quet Nmap va xuat bao cao tu dong (Nhom 3 - HVKTMM)."""

import argparse, csv, datetime, html, ipaddress, json, os, re, shutil, subprocess, sys
import xml.etree.ElementTree as ET

SCAN_PROFILES = {
    "discovery": ["-sn", "-PR", "-PE"],
    "quick":     ["-sS", "-T4", "--top-ports", "100"],
    "service":   ["-sS", "-sV", "-O", "--osscan-guess", "-T4"],
    "vuln":      ["-sS", "-sV", "--script", "vuln", "--script-timeout", "20s", "-T4"],
}
HIGH_RISK_PORTS = {21, 23, 135, 139, 445, 512, 513, 514, 1524, 3389, 5900, 6667}
MED_RISK_PORTS  = {22, 25, 53, 80, 111, 1433, 2049, 3306, 5432, 8080, 8180}

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
PORT_TOKEN_RE = re.compile(r"^(?:[TU]:)?(\d{1,5})(?:-(\d{1,5}))?$")
VULN_WORD_RE = re.compile(r"\bVULNERABLE\b")


def validate_target(target: str) -> str:
    """Kiem tra dinh dang IP/CIDR/Domain va ngan chan Command/Argument Injection."""
    target = target.strip()
    if not target or target.startswith("-") or any(ch in target for ch in ";|&`$ \t\n\r"):
        raise ValueError(f"Muc tieu khong hop le hoac khong an toan: {target}")
    try:
        ipaddress.ip_network(target, strict=False)
        return target
    except ValueError:
        if target.lower() == "localhost" or HOSTNAME_RE.match(target):
            return target
        raise ValueError(f"Sai dinh dang IP/CIDR/Domain: {target}")


def validate_ports(ports: str) -> str:
    """Kiem tra danh sach/dai cong Nmap hop le (vi du: 22,80,1-1000 hoac T:22,U:53)."""
    ports = ports.strip()
    if not ports or ports.startswith("-"):
        raise ValueError(f"Danh sach cong khong hop le: {ports}")
    for token in ports.split(","):
        m = PORT_TOKEN_RE.match(token)
        if not m:
            raise ValueError(f"Cu phap cong khong hop le: {token}")
        start = int(m.group(1))
        end = int(m.group(2)) if m.group(2) is not None else start
        if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
            raise ValueError(f"So cong nam ngoai khoang 1-65535: {token}")
    return ports


def build_command(nmap_bin: str, target: str, mode: str, ports=None, timing=None):
    """Tao danh sach tham so Nmap an toan (khong dung shell=True)."""
    target = validate_target(target)
    cmd = [nmap_bin] + list(SCAN_PROFILES[mode])
    try:
        if ipaddress.ip_network(target, strict=False).version == 6:
            cmd.insert(1, "-6")
    except ValueError:
        pass
    if os.name == "posix" and os.geteuid() != 0 and "-sS" in cmd:
        print("[!] Khong co quyen root: tu dong chuyen -sS sang -sT va bo -O.")
        cmd = ["-sT" if x == "-sS" else x for x in cmd if x not in ("-O", "--osscan-guess")]
    if ports and mode != "discovery":
        ports = validate_ports(ports)
        cleaned, skip_next = [], False
        for x in cmd:
            if skip_next:
                skip_next = False
                continue
            if x == "--top-ports":
                skip_next = True
                continue
            cleaned.append(x)
        cmd = cleaned + ["-p", ports]
    if timing:
        cmd = [x for x in cmd if not x.startswith("-T")] + [f"-{timing}"]
    return cmd + ["-oX", "-", target]


def run_scan(cmd, timeout: int = 300) -> str:
    """Thuc thi tien trinh Nmap va thu luong XML tu stdout."""
    print(f"[*] Dang chay: {' '.join(cmd)}")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0 and not proc.stdout.lstrip().startswith("<?xml"):
        raise RuntimeError(f"Loi Nmap (ma {proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def classify_risk(port_id: int, scripts: list) -> str:
    """Gan nhan rui ro so bo theo so cong va dau ra tap lenh NSE."""
    for s in scripts:
        out = s["output"].upper()
        if "NOT VULNERABLE" in out and "STATE: VULNERABLE" not in out and "LIKELY VULNERABLE" not in out:
            continue
        if VULN_WORD_RE.search(out) or "CVE-" in out or "*EXPLOIT*" in out:
            return "CAO (CO LO HONG)"
    if port_id in HIGH_RISK_PORTS:
        return "CAO"
    return "TRUNG BINH" if port_id in MED_RISK_PORTS else "THAP"


def parse_xml(xml_text: str) -> dict:
    """Boc tach XML dau ra cua Nmap thanh cau truc dictionary chuan."""
    root = ET.fromstring(xml_text)
    fin = root.find("./runstats/finished")
    data = {
        "args": root.attrib.get("args", ""),
        "start_time": root.attrib.get("startstr", ""),
        "elapsed": fin.attrib.get("elapsed", "0") if fin is not None else "0",
        "hosts": [],
    }
    for h_el in root.findall("host"):
        st = h_el.find("status")
        ip = mac = vendor = ""
        for a in h_el.findall("address"):
            atype = a.attrib.get("addrtype")
            if atype in ("ipv4", "ipv6") and not ip:
                ip = a.attrib.get("addr", "")
            elif atype == "mac":
                mac, vendor = a.attrib.get("addr", ""), a.attrib.get("vendor", "")
        os_list = [f"{m.attrib.get('name','')} ({m.attrib.get('accuracy','')}%)"
                   for m in h_el.findall("./os/osmatch")[:2]]
        ports = []
        for p_el in h_el.findall("./ports/port"):
            ps = p_el.find("state")
            pstate = ps.attrib.get("state", "") if ps is not None else ""
            if pstate not in ("open", "open|filtered", "filtered"):
                continue
            pid, proto = int(p_el.attrib["portid"]), p_el.attrib.get("protocol", "tcp")
            sv = p_el.find("service")
            svc = sv.attrib.get("name", "unknown") if sv is not None else "unknown"
            ver = f"{sv.attrib.get('product','')} {sv.attrib.get('version','')}".strip() if sv is not None else ""
            cpe_el = sv.find("cpe") if sv is not None else None
            scripts = [{"id": sc.attrib.get("id", ""), "output": sc.attrib.get("output", "").strip()}
                       for sc in p_el.findall("script")]
            ports.append({"port": pid, "protocol": proto, "state": pstate, "service": svc,
                          "version": ver, "cpe": cpe_el.text if cpe_el is not None else "",
                          "scripts": scripts, "risk": classify_risk(pid, scripts)})
        data["hosts"].append({"ip": ip, "mac": mac, "vendor": vendor,
                              "status": st.attrib.get("state", "unknown") if st is not None else "unknown",
                              "os": os_list, "ports": ports})
    return data


def export_reports(data: dict, base_path: str) -> None:
    """Xuat dong thoi 3 dinh dang bao cao: JSON, CSV (UTF-8-SIG) va HTML."""
    with open(f"{base_path}.json", "w", encoding="utf-8") as fj:
        json.dump(data, fj, ensure_ascii=False, indent=2)

    cols = ["IP", "TrangThai", "Cong", "GiaoThuc", "TrangThaiCong", "DichVu", "PhienBan", "MucRuiRo"]
    with open(f"{base_path}.csv", "w", newline="", encoding="utf-8-sig") as fc:
        w = csv.DictWriter(fc, fieldnames=cols)
        w.writeheader()
        for h in data["hosts"]:
            for p in (h["ports"] or [{"port": "-", "protocol": "-", "state": "-", "service": "-", "version": "-", "risk": "THAP"}]):
                w.writerow({"IP": h["ip"], "TrangThai": h["status"], "Cong": p["port"], "GiaoThuc": p["protocol"],
                            "TrangThaiCong": p["state"], "DichVu": p["service"], "PhienBan": p["version"] or "-", "MucRuiRo": p["risk"]})

    rows = []
    for h in data["hosts"]:
        entries = h["ports"] or [{"port": "-", "protocol": "-", "state": h["status"], "service": "-", "version": "-", "scripts": [], "risk": "THAP"}]
        for p in entries:
            cls = "hi" if "CAO" in p["risk"] else ("md" if "TRUNG" in p["risk"] else "lo")
            nse = "; ".join(f"{s['id']}: {' '.join(s['output'].split())[:120]}" for s in p.get("scripts", [])) or "-"
            port_label = "-" if p["port"] == "-" else f"{p['port']}/{p['protocol']}"
            rows.append(
                f"<tr><td>{html.escape(str(h['ip']))}</td><td>{html.escape(port_label)}</td>"
                f"<td>{html.escape(str(p['state']))}</td><td>{html.escape(str(p['service']))}</td>"
                f"<td>{html.escape(str(p['version'] or '-'))}</td>"
                f"<td><b class='{cls}'>{html.escape(str(p['risk']))}</b></td><td>{html.escape(nse)}</td></tr>"
            )
    css = ("body{font-family:Segoe UI,Arial;margin:24px}h2{color:#1b365d}table{width:100%;border-collapse:collapse;font-size:13px}"
           "th{background:#1b365d;color:#fff;padding:8px;text-align:left}td{border:1px solid #cbd5e1;padding:7px}"
           ".hi{color:#b91c1c}.md{color:#92400e}.lo{color:#166534}")
    doc = (f"<!DOCTYPE html><html lang='vi'><head><meta charset='UTF-8'><title>Bao cao Nmap</title>"
           f"<style>{css}</style></head><body><h2>BAO CAO RA QUET MANG TU DONG (NMAP)</h2>"
           f"<p><b>Lenh:</b> <code>{html.escape(str(data['args']))}</code> | <b>Thoi gian:</b> {html.escape(str(data['elapsed']))}s</p>"
           f"<table><thead><tr><th>IP</th><th>Cong</th><th>Trang thai</th><th>Dich vu</th>"
           f"<th>Phien ban</th><th>Rui ro</th><th>Ghi chu NSE</th></tr></thead><tbody>{''.join(rows)}</tbody></table></body></html>\n")
    with open(f"{base_path}.html", "w", encoding="utf-8") as fh:
        fh.write(doc)


def print_summary(data: dict) -> None:
    """In bang tom tat ket qua quet ra cua so dong lenh."""
    print(f"\n{'='*74}\nKET QUA QUET NMAP ({data['start_time']}) | Thoi gian: {data['elapsed']}s\n{'='*74}")
    for h in data["hosts"]:
        print(f"\n[+] Host: {h['ip']} ({h['status']}) | MAC: {h['mac'] or 'N/A'} | OS: {h['os'][0] if h['os'] else 'N/A'}")
        for p in h["ports"]:
            print(f"    {p['port']}/{p['protocol']:<6} {p['state']:<13} {p['service']:<12} {(p['version'] or '-')[:22]:<24} [{p['risk']}]")


def main() -> int:
    ap = argparse.ArgumentParser(description="Cong cu ra quet Nmap tu dong (Nhom 3 - HVKTMM)")
    ap.add_argument("-t", "--target", required=True, help="IP, dai CIDR hoac domain muc tieu")
    ap.add_argument("-m", "--mode", choices=list(SCAN_PROFILES), default="service")
    ap.add_argument("-p", "--ports", default=None, help="Danh sach/dai cong tuy chon")
    ap.add_argument("-T", "--timing", choices=["T0", "T1", "T2", "T3", "T4", "T5"], default=None)
    ap.add_argument("-o", "--outdir", default="reports", help="Thu muc luu bao cao")
    args = ap.parse_args()
    try:
        nmap_bin = shutil.which("nmap")
        if not nmap_bin:
            raise RuntimeError("Khong tim thay trinh thuc thi nmap trong PATH.")
        target = validate_target(args.target)
        ports = validate_ports(args.ports) if args.ports else None
        data = parse_xml(run_scan(build_command(nmap_bin, target, args.mode, ports, args.timing)))
        print_summary(data)
        os.makedirs(args.outdir, exist_ok=True)
        base = os.path.join(args.outdir, f"nmap_{args.mode}_{datetime.datetime.now():%Y%m%d_%H%M%S}")
        export_reports(data, base)
        print(f"\n[OK] Da xuat bao cao: {base}.{{json,csv,html}}")
        return 0
    except Exception as exc:
        print(f"[LOI] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
