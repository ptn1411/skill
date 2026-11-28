# Authorized Artifact Auditor

Bộ công cụ và tập hợp skill hỗ trợ phân tích phần mềm, khôi phục cấu trúc nguồn ở mức cần thiết, rà soát bảo mật, kiểm tra phụ thuộc và xây dựng kế hoạch khắc phục cho các hệ thống mà bạn sở hữu hoặc được phép đánh giá.

Dự án cung cấp cả hướng dẫn cho AI agent lẫn các CLI Python có thể chạy độc lập. Mọi workflow đều ưu tiên thu thập bằng chứng, báo cáo có thể kiểm chứng và biện pháp phòng thủ.

> [!IMPORTANT]
> Chỉ sử dụng dự án trên artifact, máy chủ, ứng dụng và hạ tầng thuộc quyền sở hữu của bạn hoặc nằm trong phạm vi được ủy quyền rõ ràng. Việc phân tích không mặc nhiên cho phép vượt xác thực, bản quyền, giấy phép, thanh toán hoặc các biện pháp kiểm soát truy cập. Xem [MASTER_POLICY.md](./MASTER_POLICY.md).

## Khả năng chính

| Nhóm | Khả năng |
|---|---|
| Điều phối đa tầng | Tự động phân loại mục tiêu (`IP`, `URL`, `CVE`, `EDB-ID`, `vuln-XXXX.md`, `APK`, binary, source repo) theo 3 tầng ủy quyền (Passive / `--authorized --active` / `--allow-write`); gom và xác thực `findings.json` theo `report-schema.json` |
| Artifact & Source Repo | Ghi nhận `SHA-256`, fingerprint binary/compiler/packager, khôi phục cấu trúc và quét đa ngôn ngữ (secret ẩn danh `sha256`, license robustness, pre-deploy web/sourcemap/XSS, OpenAPI) |
| Web, API & Logic | Kiểm tra TLS/header/CORS, subdomain takeover, active probes không phá hủy (`XSS`, `LFI`, `CRLF`, `SSTI`, `SSRF`), kiểm thử **REST/GraphQL/OpenAPI/JWT** (`api-security-tester`), SQLi có kiểm soát và lỗi logic/IDOR/race (`web-logic-auditor`) |
| Mobile Android | Phân tích tĩnh `APK/XAPK/APKS`, kiểm tra quyền nguy hiểm, ẩn danh API key rò rỉ và thiết lập môi trường kiểm thử emulator/mitmproxy/Frida có ủy quyền |
| Phụ thuộc và hạ tầng | Lập SBOM, rà soát supply chain, Docker, Kubernetes, Terraform và cấu hình cloud |
| Windows | Threat hunting trên Windows Event Logs (`windows-log-hunter`) và dọn dẹp an toàn bộ nhớ đệm phát triển (`windows-disk-cleanup`) |
| CVE và Threat Intel | Tra cứu đa nguồn CISA KEV, FIRST EPSS, NIST NVD, Shodan InternetDB, Exploit-DB và tự động làm giàu CVE (`--cve-enrich`) |
| Báo cáo & PoC kiểm chứng | Chuẩn hóa verdict (`confirmed` / `needs_validation` / `rejected`), sinh PoC + script verify tự động có bước cleanup (`pentest-script-generator`) |

Các skill chuyên biệt nằm trong từng thư mục con. Điểm vào chính là [SKILL.md](./SKILL.md); danh sách công cụ ngoài và điều kiện cài đặt nằm trong [TOOLS.md](./TOOLS.md).

## Cài đặt và Tích hợp

Yêu cầu Python 3.10 trở lên. Hướng dẫn chi tiết từng bước xem tại [INSTALL.md](https://github.com/ptn1411/skill/blob/main/INSTALL.md).

### 1. Cài đặt môi trường

```powershell
git clone https://github.com/ptn1411/skill.git
cd skill
uv pip install -r requirements.txt   # Hoặc: python -m pip install -r requirements.txt
```

> [!TIP]
> Các công cụ bên ngoài (Node.js, `asar`, Android SDK, JADX, Nmap, `ilspycmd`) chỉ cần cài khi workflow tương ứng yêu cầu. Chi tiết xem tại [TOOLS.md](./TOOLS.md).

### 2. Cài đặt / Đồng bộ Skill vào AI Agent (Gemini CLI, Claude Code, Antigravity)

Dự án cung cấp sẵn script đồng bộ toàn bộ skill vào thư mục cấu hình toàn cục của các AI agent:

```powershell
# Sao chép skill vào ~/.gemini/config/skills và ~/.claude/skills (khuyên dùng trên Windows)
python scripts\link_skills.py

# Hoặc tạo Directory Junction (NTFS):
python scripts\link_skills.py --mode junction
```

Đối với các CLI Agent khác (Codex, OpenAI), xem hướng dẫn cấu hình manifest trong [INSTALL.md](https://github.com/ptn1411/skill/blob/main/INSTALL.md#c%C3%A0i-v%C3%A0o-cli-agent).

---

## Các câu lệnh hay dùng

### 1. Điều phối & Đánh giá toàn diện (Orchestration & Assessment)

Tự động phân loại mục tiêu (IP, URL web, binary, file bundle, sourcemap) và chạy chuỗi skill tương ứng:

```powershell
# Chạy chuỗi đánh giá thụ động mặc định (Tier 1: Nmap -> Web Recon -> findings.json đã xác thực)
python scripts\full_assess.py https://app.example.com --out output\assessment

# Chạy chuỗi kiểm thử chủ động đầy đủ trong phạm vi được ủy quyền (Tier 2: Active Web + API/GraphQL/OpenAPI + CVE Intel)
python scripts\full_assess.py https://app.example.com --authorized --active --crawl 1 --api --cve-enrich --out output\assessment
python scripts\full_assess.py 192.168.1.10 --authorized --active --cve-enrich --out output\assessment

# Tự động nhận diện và audit artifact nhị phân, APK, hoặc thư mục mã nguồn (Web/API/IaC/SBOM)
python scripts\orchestrate.py "C:\path\to\owned-app.exe" --out output
python scripts\orchestrate.py "C:\path\to\source-repo" --out output

# Bộ điều phối đơn điểm hỗ trợ IP, URL, CVE, EDB-ID, vuln-XXXX.md, APK, thư mục dự án
python scripts\assess.py CVE-2024-6387 --dry-run
python scripts\assess.py https://api.example.com --type api --authorized --active --dry-run
```

### 2. Tra cứu lỗ hổng & Threat Intelligence

Tra cứu thông tin tình báo CVE, exploit công khai mà không cần chạy payload nguy hiểm:

```powershell
# Tra cứu đa nguồn (CISA KEV, FIRST EPSS, NIST NVD, Exploit-DB, PoC GitHub)
python vulnerability-lookup\scripts\lookup_vuln.py --cve CVE-2024-6387
python vulnerability-lookup\scripts\lookup_vuln.py --cve CVE-2021-44228 --out output\cve-report

# Tìm kiếm mã khai thác và tài liệu trong Exploit-DB cục bộ
python searching-exploit-db\scripts\search_exploit_db.py --cve CVE-2021-44228
python searching-exploit-db\scripts\search_exploit_db.py --query "OpenSSH 9.8"
```

### 3. Rà soát Hạ tầng, Cloud & Chuỗi cung ứng (Cloud, Docker & SBOM)

```powershell
# Kiểm tra Dockerfile, Kubernetes YAML, Terraform, Cloud configs
python container-cloud-auditor\scripts\analyze_container_cloud.py . --out output\container-cloud

# Lập SBOM, audit phụ thuộc, phát hiện dependency confusion và package độc hại
python sbom-supply-chain-auditor\scripts\analyze_supply_chain.py . --out output\sbom
```

### 4. Rà soát Web, API/JWT/GraphQL & Quét mạng

```powershell
# Trinh sát thụ động hoặc kiểm thử chủ động không phá hủy (--active --authorized)
python web-app-scanner\scripts\web_recon.py https://example.com --active --crawl 1 --authorized --out output\web-recon

# Audit mã nguồn trước khi deploy (secret yếu, sourcemap lộ, default admin, XSS sink)
python web-app-scanner\scripts\deploy_audit.py C:\path\to\webapp --out output\deploy-audit

# Kiểm thử bảo mật REST API, OpenAPI/Swagger, GraphQL Introspection & JWT
python api-security-tester\scripts\test_api_security.py --jwt "<JWT_TOKEN>" --out output\api-jwt
python api-security-tester\scripts\test_api_security.py --openapi openapi.json --out output\api-spec
python api-security-tester\scripts\test_api_security.py https://api.example.com --active --authorized --out output\api

# Kiểm thử phân quyền đối tượng (IDOR/BOLA) & Race Condition có ủy quyền
python web-logic-auditor\scripts\authz_diff.py --url "https://app.example.com/api/orders/1001" --auth-a "Authorization: Bearer A" --auth-b "Authorization: Bearer B" --authorized
python web-logic-auditor\scripts\race_probe.py --url "https://app.example.com/api/redeem" --method POST --data "code=TEST" -n 15 --authorized --allow-write

# Kiểm tra SQLi có kiểm soát trên tham số (yêu cầu cờ --authorized)
python web-app-scanner\scripts\sqli_test.py "https://example.com/item?id=1" --authorized

# Quét cổng & dịch vụ bằng Nmap tích hợp
python network-scanner\scripts\nmap_scan.py 192.168.1.0/24 --profile quick --out output\nmap
```

### 5. Khôi phục cấu trúc & Rà soát nhị phân (Binary & Reverse Engineering)

Phục vụ phân tích cấu trúc, audit mã nguồn và tìm kiếm secret bị mã hóa cứng:

```powershell
# Nhận diện ngôn ngữ, trình biên dịch, packager của file nhị phân
python binary-identifier\scripts\identify_app.py target.exe

# Bung gói ứng dụng Electron / ASAR để audit offline
python electron-builder-unpacker\scripts\unpack_electron_builder.py app-dir --out output\electron-unpacked

# Audit cấu hình bảo mật Electron (IPC, webPreferences, preload bridges)
python electron-app-analyzer\scripts\analyze_electron.py output\electron-unpacked --out output\electron-analysis

# Khôi phục mã nguồn từ file JS sourcemap (.map)
python javascript-deobfuscator\scripts\extract_sourcemap.py "https://example.com/app.js.map" output\recovered-js

# Phân tích tĩnh gói ứng dụng Android APK/XAPK nội bộ
python android-apk-pentester\scripts\analyze_apk.py app.apk --out output\apk-analysis

# Threat hunting trên Windows Event Logs (dò tìm tấn công, tài khoản mới, xóa log)
python windows-log-hunter\scripts\hunt_eventlog.py --out output\hunt
```

### 6. Kiểm thử & Phát triển Skill mới

```powershell
# Chạy toàn bộ unit test hồi quy của dự án
python -m unittest discover -s tests -v

# Kiểm tra tính hợp lệ hợp đồng (contract) của một skill mới
python orchestrator-plugin-sdk\scripts\validate_skill_contract.py container-cloud-auditor
```

## Cấu trúc dự án

```text
skill/
├── SKILL.md                 # Điều phối và phạm vi chung
├── MASTER_POLICY.md         # Ranh giới ủy quyền và an toàn
├── INSTALL.md               # Hướng dẫn cài đặt chi tiết
├── TOOLS.md                 # Công cụ ngoài theo workflow
├── scripts/                 # Dispatcher và orchestrator
├── tests/                   # Kiểm thử hồi quy toàn dự án
├── <skill-name>/            # Skill chuyên biệt
│   ├── SKILL.md
│   ├── scripts/
│   └── references/
└── output/                  # Báo cáo và artifact do công cụ tạo
```

## Kiểm thử

Chạy toàn bộ unit test trước khi gửi thay đổi:

```powershell
python -m unittest discover -s tests -v
```

Khi thêm hoặc sửa một skill, kiểm tra contract của skill đó:

```powershell
python orchestrator-plugin-sdk\scripts\validate_skill_contract.py <skill-name>
```

Không commit dữ liệu nhạy cảm, token, thông tin xác thực, memory dump, traffic capture hoặc output thu từ hệ thống thật. Báo cáo công khai phải che giá trị bí mật và chỉ giữ vị trí hoặc fingerprint cần thiết.

## Đóng góp

Issue, tài liệu, test, workflow phòng thủ và cải tiến khả năng tương thích đều được chào đón.

1. Fork repository và tạo branch cho thay đổi của bạn.
2. Giữ mỗi pull request tập trung vào một vấn đề hoặc một skill.
3. Với skill mới, thêm `SKILL.md`, test có ý nghĩa và đăng ký skill trong dispatcher hoặc tài liệu liên quan.
4. Chạy toàn bộ test và kiểm tra không có secret hoặc output nhạy cảm trong diff.
5. Mở pull request, mô tả mục tiêu, phạm vi ủy quyền giả định và bằng chứng kiểm thử.

Bạn có thể [mở issue](https://github.com/ptn1411/skill/issues) để báo lỗi, đề xuất tính năng hoặc thảo luận trước một thay đổi lớn.

Cảm ơn bạn đã sử dụng, phản hồi và đóng góp cho dự án.
