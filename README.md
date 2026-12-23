# Nghiên cứu công cụ Nmap Scanner và Thực nghiệm

> **Học viện Kỹ thuật Mật mã (ACTVN / KMA)** – Khoa An toàn thông tin  
> **Học phần:** Lập trình kịch bản  
> **Thực hiện:** Nhóm 3  
> **Năm học:** 2026

---

## 1. Giới thiệu tổng quan

Kho mã nguồn này chứa toàn bộ công cụ lập trình kịch bản tự động hóa, tập lệnh NSE tùy biến, kịch bản dựng môi trường phòng thí nghiệm cô lập và dữ liệu kết quả thực nghiệm thật của đề tài **"Nghiên cứu công cụ Nmap scanner và thực nghiệm"**.

Các thành phần chính trong dự án bao gồm:
- **`nmap_auto_scanner.py`**: Công cụ dòng lệnh (CLI) viết bằng **Python 3 thuần** (chỉ sử dụng thư viện chuẩn, không phụ thuộc gói bên ngoài) giúp kiểm soát đầu vào an toàn chống *Command Injection* và *Argument Injection*, tự động điều phối Nmap theo 4 hồ sơ quét (`discovery`, `quick`, `service`, `vuln`), phân tích cú pháp XML chuẩn (`-oX -`), gán nhãn mức độ rủi ro sơ bộ và xuất đồng thời 3 định dạng báo cáo (**JSON**, **CSV UTF-8-SIG**, **HTML**).
- **`custom_scripts/http-sec-headers.nse`**: Tập lệnh NSE tùy biến viết bằng ngôn ngữ **Lua** để kiểm tra sự tồn tại của 4 HTTP Security Headers quan trọng (`X-Frame-Options`, `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`) trên máy chủ Web.
- **`scripts/setup_docker_lab.sh`**: Tập lệnh dựng nhanh mô hình Lab ảo hóa nhẹ trên **1 máy ảo Kali Linux kết hợp Docker** (mạng cầu nối cô lập `br-nmaplab` dải `192.168.56.0/24`) với 2 máy mục tiêu (`target1-msf2` và `target2-fw`).
- **`scripts/run_all_scans.sh`**: Tập lệnh tái lập tự động toàn bộ 5 kịch bản thực nghiệm Nmap, thu gói tin `.pcap` đối chứng trên Wireshark, chạy công cụ Python và kiểm thử NSE tùy biến.
- **`lab_outputs/`**: Bộ dữ liệu kết quả thực nghiệm chạy trực tiếp trên Kali Linux (`Nmap 7.99`, `Python 3.14.7`) gồm các tệp `.nmap`, `.xml`, `.gnmap`, `.pcap` và báo cáo `.json`, `.csv`, `.html`.


---

## 2. Cấu trúc thư mục

```text
nmap-scanner-lab-nhom3/
├── README.md                                 # Tài liệu hướng dẫn cài đặt và vận hành
├── requirements.txt                          # Yêu cầu thư viện Python (chỉ dùng Standard Library)
├── .gitignore                                # Quy tắc loại trừ tệp tạm khi đẩy lên GitHub
├── nmap_auto_scanner.py                      # Công cụ Python tự động hóa Nmap & xuất báo cáo
├── test_scanner.py                           # Bộ kiểm thử đơn vị (Unit Test) cho công cụ Python
├── images/                                   # Sơ đồ kiến trúc và ảnh chụp kết quả thực nghiệm thật
│   ├── 00_lab_architecture.png               # Sơ đồ kiến trúc mạng Lab cô lập (Kali VM + Docker)
│   ├── 01_lab_setup_docker.png               # Trạng thái Docker containers và cầu nối br-nmaplab
│   ├── 02_lab_ping_versions.png              # Kiểm tra kết nối ICMP, ARP & phiên bản công cụ
│   ├── 03_kb1_host_discovery_terminal.png    # Kịch bản 1: Host Discovery (-PR, -PE, -PS)
│   ├── 04_kb1_host_discovery_wireshark.png   # Kịch bản 1: Bắt gói ARP/ICMP trên Wireshark
│   ├── 05_kb2_syn_connect_scan.png           # Kịch bản 2: So sánh -sS và -sT kèm Wireshark
│   ├── 06_kb2_udp_fin_scan.png               # Kịch bản 2: Quét UDP (-sU) và FIN (-sF) kèm Wireshark
│   ├── 07_kb3_service_os_detection.png       # Kịch bản 3: Nhận diện dịch vụ (-sV) & OS (-O)
│   ├── 08_kb4_vuln_nse.png                   # Kịch bản 4: Rà quét lỗ hổng NSE (--script vuln)
│   ├── 09_kb4_nmap_vulners_cve.png           # Kịch bản 4: Liệt kê CVE/CVSS qua nmap-vulners
│   ├── 10_kb5_firewall_evasion.png           # Kịch bản 5: Tường lửa iptables & kỹ thuật né tránh
│   ├── 11_python_scanner_terminal.png        # Thực thi nmap_auto_scanner.py trên Terminal
│   └── 12_python_scanner_html_report.png     # Báo cáo HTML trực quan xuất từ công cụ Python
├── custom_scripts/
│   └── http-sec-headers.nse                  # Tập lệnh NSE tùy biến kiểm tra HTTP Security Headers
├── scripts/
│   ├── setup_docker_lab.sh                   # Script tự động dựng mạng Lab Docker cô lập
│   └── run_all_scans.sh                      # Script tái lập toàn bộ 5 kịch bản thực nghiệm
└── lab_outputs/                              # Dữ liệu đầu ra thực nghiệm thu thập thực tế
    ├── kb1_arp.nmap                          # Kịch bản 1: ARP Host Discovery
    ├── kb1_discovery.pcap                    # Gói tin bắt trên br-nmaplab (Kịch bản 1)
    ├── kb2_syn.nmap                          # Kịch bản 2: TCP SYN Scan (-sS)
    ├── kb2_connect.nmap                      # Kịch bản 2: TCP Connect Scan (-sT)
    ├── kb2_syn_connect.pcap                  # Gói tin đối chứng -sS và -sT
    ├── syn_scan_1000.nmap                    # Quét 1.000 cổng TCP mặc định (-sS -T4)
    ├── kb2_udp.nmap                          # Kịch bản 2: UDP Scan (-sU)
    ├── kb2_fin.nmap                          # Kịch bản 2: TCP FIN Scan (-sF)
    ├── kb2_udp_fin.pcap                      # Gói tin đối chứng -sU (ICMP Type 3 Code 3) & -sF
    ├── lab_kichban3_service_os.{nmap,xml,gnmap}  # Kịch bản 3: Nhận diện dịch vụ (-sV) & OS (-O)
    ├── lab_kichban4_vuln.{nmap,xml,gnmap}    # Kịch bản 4: Quét lỗ hổng NSE (--script vuln)
    ├── lab_kichban4_vulners.nmap             # Kịch bản 4: Liệt kê CVE & điểm CVSS (nmap-vulners)
    ├── kb5_syn_fw.nmap                       # Kịch bản 5: Quét SYN qua tường lửa iptables
    ├── kb5_ack_fw.nmap                       # Kịch bản 5: Quét ACK (-sA) lập bản đồ luật lọc
    ├── kb5_evasion.pcap                      # Gói tin đối chứng -sA, phân mảnh (-f), mồi nhử (-D)
    ├── custom_nse_headers.nmap               # Kết quả chạy tập lệnh tùy biến http-sec-headers.nse
    └── reports/
        ├── nmap_vuln_20261221_065017.json    # Báo cáo JSON xuất từ nmap_auto_scanner.py
        ├── nmap_vuln_20261221_065017.csv     # Báo cáo CSV (UTF-8-SIG) mở chuẩn trên Excel
        └── nmap_vuln_20261221_065017.html    # Báo cáo HTML trực quan phân mức rủi ro
```

---

## 3. Kiến trúc môi trường Lab thực nghiệm

Để mọi người có thể tự cài đặt và tái lập thực nghiệm nhẹ nhàng chỉ với **01 máy ảo Kali Linux** (2 vCPU, 4 GB RAM), dự án sử dụng kiến trúc mạng cầu nối Docker cô lập `br-nmaplab` (`192.168.56.0/24`):

| Nút mạng | Vai trò | Địa chỉ IP | Phần mềm / Cấu hình chính |
|---|---|---|---|
| **Kali Linux (Host/Scanner)** | Máy rà quét & phân tích gói tin | `192.168.56.1` (`br-nmaplab`) | Nmap `7.9x`, Wireshark / tcpdump, Python `3.10+`, `nmap-vulners` |
| **target1-msf2 (Docker)** | Máy chủ mục tiêu chứa lỗ hổng | `192.168.56.102` | Image `tleemcjr/metasploitable2` (vsftpd 2.3.4, OpenSSH 4.7p1, Apache 2.2.8, Samba, MySQL 5.0, PostgreSQL 8.3...) |
| **target2-fw (Docker)** | Máy chủ có tường lửa Stateful | `192.168.56.103` | Image `ubuntu:22.04` (`--cap-add=NET_ADMIN`), SSH (22), Nginx (80), `iptables` mặc định `INPUT DROP` |

---

## 4. Yêu cầu hệ thống và hướng dẫn cài đặt

### 4.1. Yêu cầu môi trường
- **Hệ điều hành:** Kali Linux (khuyến nghị) hoặc Ubuntu/Debian Linux (có quyền `sudo`).
- **Công cụ:** `nmap` (`>= 7.90`), `python3` (`>= 3.8`), `docker.io`, `tcpdump` / `wireshark`, `git`.
- **Thư viện Python ngoài:** **Không cần cài thêm** (chương trình sử dụng 100% Python Standard Library: `argparse`, `csv`, `datetime`, `html`, `ipaddress`, `json`, `os`, `re`, `shutil`, `subprocess`, `sys`, `xml.etree.ElementTree`).

### 4.2. Cài đặt nhanh môi trường Lab bằng 1 lệnh

```bash
# 1. Sao chép kho mã nguồn về máy
git clone https://github.com/gnas25/nmap-scanner-lab-nhom3.git
cd nmap-scanner-lab-nhom3

# 2. Cấp quyền thực thi cho các script
chmod +x scripts/setup_docker_lab.sh scripts/run_all_scans.sh

# 3. Cài đặt Docker, tạo mạng cô lập br-nmaplab (192.168.56.0/24), khởi chạy 2 container & cài nmap-vulners
sudo ./scripts/setup_docker_lab.sh
```

Sau khi lệnh hoàn tất, kiểm tra nhanh trạng thái Lab:

```bash
docker ps --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"
ip -br addr show br-nmaplab
ping -c 2 192.168.56.102
ping -c 2 192.168.56.103
```

---

## 5. Hướng dẫn sử dụng công cụ và chạy thực nghiệm

### 5.1. Chạy công cụ rà quét tự động bằng Python (`nmap_auto_scanner.py`)

Xem đầy đủ tham số dòng lệnh:

```bash
python3 nmap_auto_scanner.py --help
```

| Tham số | Mô tả | Giá trị hỗ trợ / mặc định |
|---|---|---|
| `-t`, `--target` | *(Bắt buộc)* Địa chỉ IP, dải CIDR hoặc tên miền mục tiêu (có kiểm tra chống Command/Argument Injection) | Ví dụ: `192.168.56.102`, `192.168.56.0/24` |
| `-m`, `--mode` | Hồ sơ quét dựng sẵn | `discovery`, `quick`, `service` *(mặc định)*, `vuln` |
| `-p`, `--ports` | Chỉ định danh sách hoặc dải cổng mục tiêu (có kiểm tra định dạng hợp lệ) | Ví dụ: `21,22,25,80,445,3306` hoặc `1-1000` |
| `-T`, `--timing` | Chế độ điều chỉnh tốc độ quét Nmap | `T0`, `T1`, `T2`, `T3`, `T4`, `T5` |
| `-o`, `--outdir` | Thư mục lưu bộ 3 tệp báo cáo (`.json`, `.csv`, `.html`) | Mặc định: `reports` |

**Các lệnh mẫu sử dụng thực tế:**

```bash
# 1. Khám phá máy chủ đang hoạt động trên toàn mạng Lab
sudo python3 nmap_auto_scanner.py -t 192.168.56.0/24 -m discovery -o reports

# 2. Quét nhanh Top 100 cổng phổ biến trên Metasploitable 2
sudo python3 nmap_auto_scanner.py -t 192.168.56.102 -m quick -o reports

# 3. Nhận diện phiên bản dịch vụ (-sV) và hệ điều hành (-O)
sudo python3 nmap_auto_scanner.py -t 192.168.56.102 -m service -p 21,22,23,25,80,139,445,3306,5432 -o reports

# 4. Rà quét lỗ hổng NSE (--script vuln) và tự động xuất báo cáo phân loại rủi ro
sudo python3 nmap_auto_scanner.py -t 192.168.56.102 -m vuln -p 21,22,25,139,445,3306,5432 -o reports
```

> Lưu ý: Nếu chạy không có quyền `sudo`, công cụ sẽ tự động phát hiện và chuyển từ TCP SYN Scan (`-sS`) sang TCP Connect Scan (`-sT`) đồng thời bỏ tùy chọn `-O` để đảm bảo tiến trình không bị lỗi quyền thực thi.

Sau khi chạy xong, mở báo cáo HTML trực quan trên trình duyệt:

```bash
firefox reports/nmap_vuln_*.html
```

### 5.2. Chạy kiểm thử đơn vị (Unit Test) cho công cụ Python

Không cần khởi chạy Docker hoặc Nmap, có thể chạy ngay trên Windows hoặc Linux để kiểm chứng logic chống Command/Argument Injection, kiểm tra định dạng cổng, phân tích XML, phân loại rủi ro và xuất 3 định dạng báo cáo:

```bash
python3 test_scanner.py
```

Kết quả mong đợi kết thúc bằng dòng: `SCANNER_UNIT_TEST_PASSED`.

### 5.3. Chạy tập lệnh NSE tùy biến (`custom_scripts/http-sec-headers.nse`)

```bash
sudo nmap -sS -p 80 --script ./custom_scripts/http-sec-headers.nse 192.168.56.102
```

Đầu ra mẫu thực tế trên máy chủ Apache 2.2.8 (`192.168.56.102`):

```text
PORT   STATE SERVICE
80/tcp open  http
| http-sec-headers:
|   x-frame-options: THIEU (Chua cau hinh)
|   content-security-policy: THIEU (Chua cau hinh)
|   strict-transport-security: THIEU (Chua cau hinh)
|_  x-content-type-options: THIEU (Chua cau hinh)
```

### 5.4. Tái lập tự động toàn bộ 5 kịch bản thực nghiệm + bắt gói Wireshark

```bash
sudo ./scripts/run_all_scans.sh
```

Toàn bộ kết quả `.nmap`, `.xml`, `.gnmap`, `.pcap` và báo cáo Python sẽ được xuất vào thư mục `run_outputs/` để đối chứng trực tiếp trên Wireshark (ví dụ mở `lab_outputs/kb2_syn_connect.pcap` hoặc `lab_outputs/kb5_evasion.pcap`).

---

## 6. Hình ảnh thực nghiệm trực quan

Toàn bộ ảnh chụp màn hình dưới đây được thu thập trực tiếp từ môi trường Lab thực tế trên Kali Linux (`Nmap 7.99`, `Python 3.14.7`, `Wireshark`, mạng cầu nối Docker cô lập `br-nmaplab` dải `192.168.56.0/24`), khớp hoàn toàn với dữ liệu gốc lưu trong thư mục `lab_outputs/`.

### 6.1. Mô hình kiến trúc và kiểm tra môi trường Lab

![Sơ đồ kiến trúc mạng Lab cô lập](images/00_lab_architecture.png)
*Hình 1. Sơ đồ kiến trúc mô hình mạng Lab thực nghiệm cô lập (Kali VM + Docker `br-nmaplab`).*

![Trạng thái container Docker và mạng br-nmaplab](images/01_lab_setup_docker.png)
*Hình 2. Trạng thái hai container mục tiêu (`target1-msf2`: `192.168.56.102`, `target2-fw`: `192.168.56.103`) và cầu nối `br-nmaplab`.*

![Kiểm tra ping và phiên bản công cụ](images/02_lab_ping_versions.png)
*Hình 3. Kiểm tra kết nối ICMP, bảng láng giềng ARP và phiên bản công cụ (`Nmap 7.99`, `Python 3.14.7`).*

### 6.2. Kịch bản 1: Khám phá máy chủ đang hoạt động (Host Discovery)

![Kịch bản 1 Host Discovery Terminal](images/03_kb1_host_discovery_terminal.png)
*Hình 4. Kết quả khám phá máy chủ bằng các kỹ thuật `-PR`, `-PE`, `-PS` kèm tùy chọn `--reason`.*

![Kịch bản 1 Wireshark ARP ICMP](images/04_kb1_host_discovery_wireshark.png)
*Hình 5. Gói tin ARP Request/Reply và ICMP thu được trên Wireshark (`lab_outputs/kb1_discovery.pcap`).*

### 6.3. Kịch bản 2: So sánh kỹ thuật quét cổng TCP SYN, Connect, UDP và FIN

![Kịch bản 2 SYN và Connect Scan kèm Wireshark](images/05_kb2_syn_connect_scan.png)
*Hình 6. Đối chứng kết quả Terminal và gói tin Wireshark giữa TCP SYN Scan (`-sS`) và TCP Connect Scan (`-sT`).*

![Kịch bản 2 UDP và FIN Scan kèm Wireshark](images/06_kb2_udp_fin_scan.png)
*Hình 7. Quét cổng UDP (`-sU`) và TCP FIN (`-sF`) đối chứng gói tin ICMP Port Unreachable (`lab_outputs/kb2_udp_fin.pcap`).*

### 6.4. Kịch bản 3: Nhận diện phiên bản dịch vụ (`-sV`) và hệ điều hành (`-O`)

![Kịch bản 3 Service và OS Detection](images/07_kb3_service_os_detection.png)
*Hình 8. Kết quả nhận diện phiên bản dịch vụ và dấu vân tay TCP/IP dự đoán hệ điều hành trên `192.168.56.102`.*

### 6.5. Kịch bản 4: Rà quét lỗ hổng bảo mật với NSE và `nmap-vulners`

![Kịch bản 4 NSE vuln](images/08_kb4_vuln_nse.png)
*Hình 9. Phát hiện lỗ hổng nghiêm trọng (như `vsftpd 2.3.4 backdoor` – CVE-2011-2523, `ssl-dh-params`) bằng `--script "vuln and not vulners"`.*

![Kịch bản 4 nmap-vulners CVE CVSS](images/09_kb4_nmap_vulners_cve.png)
*Hình 10. Liệt kê mã CVE và điểm CVSS (`mincvss=7.0`) thông qua tập lệnh `nmap-vulners`.*

### 6.6. Kịch bản 5: Đánh giá tường lửa `iptables` và kỹ thuật né tránh

![Kịch bản 5 Tường lửa và né tránh kèm Wireshark](images/10_kb5_firewall_evasion.png)
*Hình 11. Đối chứng quét `-sS`/`-sA` qua `iptables` cùng gói tin phân mảnh (`-f`) và mồi nhử (`-D`) trên Wireshark (`lab_outputs/kb5_evasion.pcap`).*

### 6.7. Công cụ tự động hóa Python (`nmap_auto_scanner.py`)

![Thực thi nmap_auto_scanner.py trên Terminal](images/11_python_scanner_terminal.png)
*Hình 12. Thực thi `nmap_auto_scanner.py` ở chế độ `-m vuln` và xuất bộ ba báo cáo JSON, CSV, HTML.*

![Báo cáo HTML xuất từ nmap_auto_scanner.py](images/12_python_scanner_html_report.png)
*Hình 13. Giao diện báo cáo HTML trực quan phân mức rủi ro và tổng hợp ghi chú NSE.*

---

## 7. Dọn dẹp môi trường Lab sau khi thực nghiệm

```bash
docker rm -f target1-msf2 target2-fw
docker network rm nmap_lab_net
```
