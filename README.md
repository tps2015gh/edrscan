# edrscan — EDR / XDR / Antivirus Inventory (Windows)

A small, portable Windows CLI (single Go `.exe`) that answers one practical
question: **what security software is actually on this endpoint, is it running,
and how current is the OS patch level?** It produces a self-contained Thai HTML
report plus raw JSON for automation.

> **Read-only by design** — it never reads sensor memory, injects code,
> loads/unloads drivers, starts/stops services, edits the registry, or sends
> data over the network during an EDR scan.

- **Repository:** <https://github.com/tps2015gh/edrscan>
- **Documents:** [soal.md](soal.md) (problem statement) · [ai.md](ai.md) (AI usage disclosure) · [advice.md](advice.md) (independent advisor notes)
- **Versioned binary:** [`edrscan-v1.0.0.exe`](edrscan-v1.0.0.exe) — SHA-256 `BCCBEDCBAFD5448B2B19E04A1A492A2597B06D096779AA90CB1B8E50CA54AB0C`

---

## AI opinion / ความเห็นของ AI

### English (my take)

This is a **well-scoped, pragmatic tool**. The best design decision is the
read-only contract: a security inventory utility that cannot change the thing
it inspects is dramatically safer to roll out across many endpoints, and the
offline EDR scan means it does not exfiltrate anything. Shipping as one `.exe`
with the PowerShell collector and HTML templates embedded removes dependency
friction for responders, while the JSON side-car makes results scriptable.

The trade-offs are honest ones: detection is heuristic (vendor name + service +
driver + process matching), so hidden or uncommon products can be missed or
mislabelled; results are a point-in-time snapshot, not continuous monitoring;
Windows Server often lacks `root\SecurityCenter2`; and the generated reports
contain host-identifying data (hostname, user, hardware, installed software),
so they must be treated as sensitive local artifacts.

**Verdict:** a solid incident-response / baseline-audit tool — excellent for
"what do we actually have on this box?", not a compliance-grade asset
inventory system. A good next step is a signed release, deterministic test
fixtures, a built-in redaction/anonymisation option for reports, and CI.

### ภาษาไทย (ความเห็นของผม)

โปรเจกต์นี้เป็น **เครื่องมือที่ออกแบบมาดีและใช้งานได้จริง** จุดแข็งที่สุดคือแนวคิด
แบบ read-only — เครื่องมือตรวจความปลอดภัยที่ไม่เปลี่ยนแปลงสิ่งที่ตัวเองตรวจ ย่อมปลอดภัยกว่า
มากเมื่อต้องรันบนเครื่องหลายเครื่อง และการสแกน EDR ที่ไม่แตะเครือข่ายก็ช่วยให้ข้อมูลไม่หลุดออกไป
การบรรจุเป็น `.exe` ไฟล์เดียวที่ฝังสคริปต์ PowerShell และ HTML template ไว้ข้างใน ทำให้ไม่ต้อง
ติดตั้ง dependency เพิ่มเติม และยังมีไฟล์ JSON ให้นำไปใช้ต่อแบบอัตโนมัติได้

ข้อจำกัดที่ควรรับรู้คือ การตรวจจับใช้วิธีจับคู่ชื่อผู้ผลิต/service/driver/process จึงอาจพลาดหรือ
จัดหมวดหมู่ผิดสำหรับผลิตภัณฑ์ที่ซ่อนตัวหรือไม่พบบ่อย ผลลัพธ์เป็นภาพ ณ เวลาที่สแกน ไม่ใช่ระบบ
เฝ้าระวังแบบต่อเนื่อง และบน Windows Server มักไม่มี namespace `SecurityCenter2` นอกจากนี้
รายงานที่สร้างขึ้นมีข้อมูลระบุตัวตนของเครื่อง (hostname, ผู้ใช้, ฮาร์ดแวร์, ซอฟต์แวร์ที่ติดตั้ง)
จึงต้องจัดการเป็นข้อมูลละเอียดอ่อนและไม่ควรเผยแพร่

**สรุป:** เป็นเครื่องมือที่ดีมากสำหรับงานตอบเหตุการณ์และตรวจสอบ baseline — เหมาะกับคำถามว่า
"เครื่องนี้มีอะไรติดอยู่จริง" มากกว่าการใช้เป็นระบบ inventory ระดับ compliance แนวทางที่ควรทำต่อ
คือเพิ่ม release ที่เซ็นชื่อ, ชุดทดสอบที่ผลลัพธ์แน่นอน, ตัวเลือกซ่อน/ทำให้ไม่ระบุตัวตนในรายงาน
และระบบ CI ครับ

### AI assistance / ข้อมูลผู้ช่วย AI

| รายการ | รายละเอียด |
|---|---|
| **Model** | **Hy4 flash** (`hy4-flash`) |
| **Provider** | **opencode-go** |
| **Used for** | repo setup, documentation (README / soal.md / ai.md), sensitive-data review |
| **Not used for** | writing the core Go scanner logic; publishing to GitHub |
| **Details** | [ai.md](ai.md) · [advice.md](advice.md) |

---

## เริ่มใช้งานเร็ว

```powershell
# 1) เปิดเมนู
.\edrscan.exe

# 2) หรือสแกนทันทีแล้วออก
.\edrscan.exe -auto

# 3) สแกน + เปิดรายงาน
.\edrscan.exe -auto -open

# 4) ตรวจ patch ล่าสุด + จำนวน patch ที่ยังไม่ได้ติดตั้ง (WU/WSUS)
.\edrscan.exe -patchcheck
```

แนะนำให้รัน **Run as administrator** เพื่อให้อ่าน process path และสถานะ Defender ได้ครบขึ้น
(ไม่บังคับ — โปรแกรมยังทำงานได้ด้วยสิทธิ์ผู้ใช้ทั่วไป)

ทุกการสแกนจะสร้าง **HTML + JSON** โดยใช้ชื่อเครื่องและวันเวลาเดียวกัน:

```
reports\edr-report_<HOSTNAME>_<YYYYMMDD-HHMMSS>.html
reports\edr-report_<HOSTNAME>_<YYYYMMDD-HHMMSS>.json
reports\patch-report_<HOSTNAME>_<YYYYMMDD-HHMMSS>.html
reports\patch-report_<HOSTNAME>_<YYYYMMDD-HHMMSS>.json
reports\latest.html / latest.json
reports\latest-patch.html / latest-patch.json
```

ค่าเริ่มต้นเก็บที่ `<โฟลเดอร์ exe>\reports\`
ถ้าเขียนไม่ได้จะ fallback ไปที่ `%TEMP%\EDR-Reports\`

> **หมายเหตุเรื่องความปลอดภัยของข้อมูล:** ไฟล์ใน `reports/` มีข้อมูลของเครื่องจริง จึงถูกกันไม่ให้
> เข้าสู่ Git ผ่าน `.gitignore` — ดู [ai.md](ai.md)

---

## เมนู

| ตัวเลข | รายการ | รายละเอียด |
|---|---|---|
| `1` | Full scan + HTML/JSON | EDR/XDR/AV + Windows + patch + Defender + hotfix |
| `2` | Security products only | เน้นตารางผลิตภัณฑ์และสถานะ (ยังสร้างรายงานเต็ม) |
| `3` | Windows & patch only | เน้นเวอร์ชัน Windows / build / patch ที่ติดตั้ง |
| `4` | **Patch status & missing** | **patch ล่าสุด + จำนวน patch ที่ยังไม่ได้ติดตั้ง** (WU/WSUS) |
| `5` | Open latest report | เปิด `reports\latest.html` |
| `6` | Quick start guide | เปิด `quickstart.html` |
| `7` | Safety & help | ความปลอดภัย แหล่งข้อมูล ข้อจำกัด |
| `0` | Exit | ออกจากโปรแกรม |

### เมนู 4 — Patch ล่าสุด & patch ที่ยังไม่ได้ติดตั้ง

- แสดง **patch ล่าสุดที่ติดตั้งแล้ว** (KB + วันที่ + อายุเป็นวัน)
- นับ **จำนวน patch ที่ยังไม่ได้ติดตั้ง** จาก Windows Update Agent
  (`Microsoft.Update.Session`, criteria `IsInstalled=0 and IsHidden=0`)
- แยกประเภท **security / driver / feature upgrade / definition / other**
- บอกจำนวนที่ **ต้องรีบูต** และสถานะ pending reboot ของเครื่อง
- ใช้แหล่งอัปเดตตามนโยบายเครื่อง (Windows Update หรือ WSUS)
- **ไม่ติดตั้ง/ดาวน์โหลด/ซ่อน/อนุมัติ update** — เป็นการค้นหา metadata เท่านั้น
- เมนูนี้ต้องเชื่อมต่อ Windows Update/WSUS (ต่างจากเมนู 1–3 ที่ offline)

---

## Command line flags

| Flag | ความหมาย |
|---|---|
| `-auto` | สแกน EDR แล้วออกทันที (ไม่แสดงเมนู) |
| `-patchcheck` | ตรวจ patch ที่ขาดกับ Windows Update/WSUS แล้วสร้างรายงาน |
| `-out <path>` | กำหนด path ของรายงาน HTML (JSON จะใช้ชื่อฐานเดียวกัน) |
| `-open` | เปิดรายงานหลังสแกนเสร็จ |
| `-json <path>` | กำหนด path ของ JSON เอง (ถ้าไม่ระบุจะสร้างคู่กับ HTML อัตโนมัติ) |
| `-quickstart` | เปิดคู่มือ `quickstart.html` |
| `-version` | แสดงเวอร์ชัน |

ตัวอย่าง:

```powershell
.\edrscan.exe -auto -out C:\Reports\pc01.html -json C:\Reports\pc01.json
```

Exit code: `0` = สำเร็จ, `1` = เกิดข้อผิดพลาด

---

## สิ่งที่ตรวจและวิธีตรวจ

| แหล่งข้อมูล (อ่านอย่างเดียว) | ใช้ทำอะไร |
|---|---|
| `root\SecurityCenter2` → `AntiVirusProduct`, `AntiSpywareProduct` | AV ที่ Windows ลงทะเบียน + `productState` (เปิด/ปิด, ลายเซ็น) |
| `Get-MpComputerStatus` / `MSFT_MpComputerStatus` | Defender: RTP, Tamper, mode, signature, scan age |
| `Get-MpPreference` | จำนวน exclusions / ค่าตั้งที่เกี่ยวข้อง |
| `Win32_Service`, `Win32_SystemDriver` | สถานะ service/driver ของผลิตภัณฑ์ |
| `Get-Process` / `Win32_Process` | process ของ sensor ที่กำลังทำงาน |
| Registry `Uninstall` keys | รายการติดตั้ง + เวอร์ชัน |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | ProductName, DisplayVersion, Build, UBR, EditionID |
| `Win32_OperatingSystem` | Caption, Version, LastBoot, ProductType, Architecture |
| `Win32_QuickFixEngineering` | รายการ hotfix/KB + วันที่ติดตั้ง |
| Registry reboot-pending keys | CBS / Windows Update / PendingFileRenameOperations |

การจับคู่ผู้ผลิตใช้ชื่อผลิตภัณฑ์, service, driver, process และรายการติดตั้ง
เทียบกับฐานข้อมูลภายใน (`model.go`) ครอบคลุมผลิตภัณฑ์หลัก เช่น
Microsoft Defender (+MDE), CrowdStrike, SentinelOne, Palo Alto Cortex XDR,
Trend Micro, Sophos, Trellix/McAfee, Symantec, Carbon Black, Cybereason,
Elastic, HarfangLab, Kaspersky, ESET, Bitdefender, Check Point, Fortinet,
Cisco, Cylance, Huntress, Arctic Wolf, Rapid7, Tanium, Cynet, Acronis,
VIPRE, Webroot, Malwarebytes, Avast, AVG, Avira, G Data, F-Secure/WithSecure,
Comodo/Xcitium, Dr.Web, Emsisoft, Panda/WatchGuard, Quick Heal, Seqrite, eScan,
K7, Norton, TotalAV ฯลฯ

### ความหมายของสถานะ

| สถานะ | ความหมาย |
|---|---|
| `Active` | ลงทะเบียน/เปิดใช้งาน และ service ทำงาน (หรือ Defender ปกติ) |
| `Running` | service ทำงาน แต่ไม่ได้ลงทะเบียนใน Security Center |
| `Passive` | ทำงานแต่ไม่ใช่ AV หลัก (เช่น Defender เมื่อมี AV อื่น) |
| `Stopped` | มี service แต่ไม่ได้ทำงาน / WSC เปิดแต่ service หยุด |
| `Disabled` | ถูกปิดใช้งาน (WSC หรือ Defender) |
| `Installed` | พบเฉพาะรายการติดตั้ง ไม่พบ service/WSC |
| `Unknown` | ข้อมูลไม่พอ |

---

## ความปลอดภัย (Read-only contract)

โปรแกรมนี้ **ไม่** ทำสิ่งต่อไปนี้:

- ไม่เรียก `Start-Service`, `Stop-Service`, `sc start`, `sc stop`, `net start/stop`
- ไม่เรียก `Set-MpPreference`, `Set-Service`, `netsh`, `wevtutil` หรือคำสั่งเปลี่ยน config
- ไม่โหลด/ถอด driver, ไม่ inject DLL, ไม่อ่าน memory ของ sensor
- ไม่แก้ registry / ไฟล์ระบบ
- ไม่ติดตั้ง/ดาวน์โหลด/ซ่อน/อนุมัติ Windows Update
- การสแกน EDR (เมนู 1–3) ไม่เชื่อมต่อเครือข่ายเลย
- เมนู 4 (patch check) เชื่อมต่อเฉพาะ Windows Update/WSUS ตามนโยบายเครื่อง
  เพื่อค้นหา metadata ของ update เท่านั้น — ไม่ส่งข้อมูลออกนอกนั้น

โปรแกรมเรียก `powershell.exe` หนึ่งครั้งต่อการทำงาน (ซ่อนหน้าต่าง)
เพื่อรันสคริปต์อ่านค่าที่ฝังอยู่ในตัว exe (`scripts/collect.ps1` /
`scripts/patchcheck.ps1`) แล้วเขียนผลเป็น JSON ชั่วคราว + HTML ในโฟลเดอร์รายงาน
จากนั้นลบไฟล์ชั่วคราว

> หมายเหตุ: ระบบ EDR ขององค์กรอาจบันทึกการเรียก PowerShell เป็น telemetry ปกติ
> ซึ่งไม่ใช่การเปลี่ยนแปลงสถานะของ sensor

---

## Build

ต้องมี Go ตามที่ระบุใน `go.mod` (ปัจจุบัน `1.27`) และ PowerShell 5.1+ (มากับ Windows)

```powershell
go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o edrscan.exe .
# หรือ
.\build.ps1
```

ไฟล์ที่เกี่ยวข้อง:

```
main.go              เมนู CLI, flags, console output
model.go             structs + ฐานข้อมูลผู้ผลิต + classification
scan.go              เรียก PowerShell collector, จัดการ path/รายงาน
report.go            สร้าง view model + render HTML
patch.go             ตรวจ patch/status
templates/report.html.tmpl   template รายงาน
templates/patch.html.tmpl    template รายงาน patch
scripts/collect.ps1  collector แบบ read-only (ฝังใน exe)
scripts/patchcheck.ps1       patch collector (ฝังใน exe)
quickstart.html      คู่มือผู้ใช้ (ฝังใน exe)
console_windows.go   UTF-8 console, ANSI, ซ่อนหน้าต่าง PowerShell
console_other.go     stub สำหรับแพลตฟอร์มอื่น
```

### ไฟล์ Binary ที่จัดเก็บใน Repo

ใน repo นี้มีไฟล์ **`edrscan-v1.0.0.exe`** ที่สร้างจากโค้ดชุดนี้โดยเฉพาะ (ตรวจแล้วว่าไม่มีข้อมูลระบุตัวตนของเครื่องฝังอยู่) สามารถดาวน์โหลดไปใช้ได้ทันทีโดยไม่ต้อง build เอง

```powershell
# ตรวจสอบความถูกต้องของไฟล์
Get-FileHash .\edrscan-v1.0.0.exe -Algorithm SHA256
# BCCBEDCBAFD5448B2B19E04A1A492A2597B06D096779AA90CB1B8E50CA54AB0C
```

> ไฟล์ที่สร้างทั่วไป (`edrscan.exe`, `edrscan.exe~`, `reports/`) ถูกกันไม่ให้เข้าสู่ Git ผ่าน `.gitignore` — เฉพาะไฟล์ที่ระบุเวอร์ชัน `edrscan-v*.exe` เท่านั้นที่อนุญาต

---

## ข้อจำกัด

- ผลิตภัณฑ์บางตัวไม่ลงทะเบียนกับ Windows Security Center หรือซ่อน service/process
  อาจต้องตรวจยืนยันด้วย console ของผู้ผลิต
- ค่าสถานะเป็น snapshot ณ เวลาที่สแกน
- Windows Server มักไม่มี namespace `root\SecurityCenter2` — โปรแกรมจะ fallback
  ไปใช้ service/driver/software และแจ้งเตือนในรายงาน
- `Get-MpComputerStatus` อาจไม่พร้อมใช้งานบนเครื่องที่ถอด Defender ออกหรือถูกบล็อกโดยนโยบาย
  (รายงานจะแสดงว่าไม่พร้อมใช้งาน)
- จำนวน patch ที่ขาด (เมนู 4) อ้างอิง Windows Update Agent ตามนโยบาย WSUS ของเครื่อง
  และอาจรวม driver/feature upgrade — ตัวเลขอาจต่างจาก Windows Update UI เล็กน้อย

---

## Troubleshooting

| อาการ | แนวทาง |
|---|---|
| `collector ล้มเหลว` | ทดสอบ `powershell -NoProfile -Command "$PSVersionTable.PSVersion"` |
| ไม่พบ EDR ที่ติดตั้งอยู่ | ลอง Run as administrator / ตรวจกับ console ผู้ผลิต |
| เขียนรายงานไม่ได้ | ย้าย exe ไปโฟลเดอร์ที่เขียนได้ หรือใช้ `-out` |
| ภาษาไทยใน console เพี้ยน | ใช้ Windows Terminal / PowerShell 7 (โปรแกรมตั้ง UTF-8 ให้แล้ว) |
| Defender ไม่แสดงรายละเอียด | Defender ถูกปิด/ถอด หรือต้องรัน elevated |
| เมนู 4 ขึ้น error `0x8024...` | ตรวจการเชื่อมต่อ WSUS/Windows Update, proxy และนโยบายองค์กร; ลองรันเป็น Administrator |
| ตัวเลข patch ไม่ตรงกับ Windows Update UI | ขึ้นกับ WSUS target group, hidden updates และ optional/driver updates — ตัวเลขเป็นการประมาณจาก WUA |

ดูคู่มือแบบภาพได้ที่ `quickstart.html` (หรือเมนู `5` ในโปรแกรม)
