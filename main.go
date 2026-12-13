package main

import (
	"bufio"
	_ "embed"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
)

var version = "1.0.0"

//go:embed quickstart.html
var quickstartHTML []byte

var (
	flagAuto       = flag.Bool("auto", false, "สแกนทันทีและออกจากโปรแกรม (ไม่แสดงเมนู)")
	flagOut        = flag.String("out", "", "กำหนด path ของรายงาน HTML (เช่น C:\\Reports\\machine.html)")
	flagOpen       = flag.Bool("open", false, "เปิดรายงาน HTML อัตโนมัติเมื่อสแกนเสร็จ")
	flagJSON       = flag.String("json", "", "กำหนด path JSON เอง (ค่าเริ่มต้น: ชื่อเดียวกับ HTML แต่เป็น .json)")
	flagPatchCheck = flag.Bool("patchcheck", false, "ตรวจ patch ที่ขาดกับ Windows Update/WSUS และสร้างรายงาน")
	flagQuickstart = flag.Bool("quickstart", false, "เปิดคู่มือ quickstart.html แล้วออก")
	flagVersion    = flag.Bool("version", false, "แสดงเวอร์ชันของโปรแกรม")
)

var colorEnabled bool

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiCyan    = "\x1b[36m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiRed     = "\x1b[31m"
	ansiBlue    = "\x1b[34m"
	ansiMagenta = "\x1b[35m"
)

func colorize(code, s string) string {
	if !colorEnabled {
		return s
	}
	return code + s + ansiReset
}

func main() {
	enableUTF8Console()
	colorEnabled = enableANSI()

	flag.Usage = usage
	flag.Parse()

	if *flagVersion {
		fmt.Printf("edrscan %s\n", version)
		return
	}
	if *flagQuickstart {
		if err := openQuickstart(); err != nil {
			fmt.Fprintln(os.Stderr, "เปิด quickstart ไม่สำเร็จ: "+err.Error())
			os.Exit(1)
		}
		return
	}
	if runtime.GOOS != "windows" {
		fmt.Println("โปรแกรมนี้รองรับ Windows เท่านั้น ( collector ใช้ WMI/registry ของ Windows )")
		os.Exit(1)
	}
	if *flagPatchCheck {
		runPatchAuto()
		return
	}
	if *flagAuto {
		runAuto()
		return
	}
	runMenu()
}

func usage() {
	fmt.Fprintf(flag.CommandLine.Output(), `edrscan %s — read-only EDR/XDR/Antivirus inventory

Usage:
  edrscan                 เปิดเมนูแบบเลือกตัวเลข
  edrscan -auto           สแกนทันที + สร้างรายงาน HTML/JSON แล้วออก
  edrscan -auto -open     สแกน + เปิดรายงานทันที
  edrscan -patchcheck     ตรวจ patch ที่ขาดกับ Windows Update/WSUS
  edrscan -quickstart     เปิดคู่มือการใช้งาน

Options:
`, version)
	flag.PrintDefaults()
	fmt.Fprintln(flag.CommandLine.Output(), `
Safety: the scanner only reads WMI, service/driver state, process list,
          registry values, installed software and hotfix list. It never
          starts/stops/installs/reconfigures any sensor or antivirus.`)
}

// ---------------------------------------------------------------------------
// Menu mode
// ---------------------------------------------------------------------------

func runMenu() {
	reader := bufio.NewReader(os.Stdin)
	for {
		printHeader()
		printMenu()

		fmt.Print("\n  เลือกตัวเลข (0-7) แล้วกด Enter > ")
		line, err := reader.ReadString('\n')
		choice := strings.TrimSpace(line)
		if err != nil && choice == "" {
			fmt.Println("\n  จบการทำงาน")
			return
		}

		switch choice {
		case "1":
			doScan(reader, "full")
		case "2":
			doScan(reader, "products")
		case "3":
			doScan(reader, "os")
		case "4":
			doPatchCheck(reader)
		case "5":
			doOpenLatest(reader)
		case "6":
			doOpenQuickstart(reader)
		case "7":
			showHelp(reader)
		case "0", "q", "Q":
			fmt.Println("\n  ขอบคุณที่ใช้งาน — โปรแกรมนี้ไม่มีการเปลี่ยนแปลงใด ๆ กับ sensor")
			return
		default:
			fmt.Println(colorize(ansiYellow, "\n  ! กรุณาเลือกตัวเลข 0-7"))
			pause(reader)
		}
	}
}

func printHeader() {
	dir, _ := reportsDir()
	line := strings.Repeat("=", 68)
	fmt.Println()
	fmt.Println(colorize(ansiBlue, "  "+line))
	fmt.Println("   " + colorize(ansiBold, "EDR / XDR / ANTIVIRUS INVENTORY") + colorize(ansiDim, "   v"+version))
	fmt.Println("   " + colorize(ansiGreen, "READ-ONLY") + colorize(ansiDim, " · ตรวจสถานะโดยไม่แตะ/ไม่หยุด sensor"))
	fmt.Println("   " + colorize(ansiDim, "EDR/XDR/AV · Windows · Patch status · HTML + JSON"))
	fmt.Println(colorize(ansiBlue, "  "+line))
	if dir != "" {
		fmt.Println(colorize(ansiDim, "  รายงานจะถูกเก็บที่: "+dir))
	}
}

func printMenu() {
	fmt.Println()
	fmt.Println("   " + colorize(ansiBold, "เมนูหลัก") + colorize(ansiDim, "  /  Main menu"))
	fmt.Println()
	fmt.Printf("   %s  %-26s %s\n", colorize(ansiCyan, "[1]"), "Full scan + HTML/JSON", "สแกนทั้งหมด (EDR/XDR/AV + Windows + patch)")
	fmt.Printf("   %s  %-26s %s\n", colorize(ansiCyan, "[2]"), "Security products only", "ดูเฉพาะ EDR / XDR / Antivirus และสถานะ")
	fmt.Printf("   %s  %-26s %s\n", colorize(ansiCyan, "[3]"), "Windows & patch only", "ดูเวอร์ชัน Windows และรายการ patch ที่ติดตั้ง")
	fmt.Printf("   %s  %-26s %s\n", colorize(ansiCyan, "[4]"), "Patch status & missing", "patch ล่าสุด + จำนวนที่ยังไม่ได้ติดตั้ง (WU/WSUS)")
	fmt.Printf("   %s  %-26s %s\n", colorize(ansiCyan, "[5]"), "Open latest report", "เปิดรายงาน EDR HTML ล่าสุด")
	fmt.Printf("   %s  %-26s %s\n", colorize(ansiCyan, "[6]"), "Quick start guide", "เปิดคู่มือ quickstart.html")
	fmt.Printf("   %s  %-26s %s\n", colorize(ansiCyan, "[7]"), "Safety & help", "ความปลอดภัย แหล่งข้อมูล และข้อจำกัด")
	fmt.Printf("   %s  %-26s %s\n", colorize(ansiCyan, "[0]"), "Exit", "ออกจากโปรแกรม")
}

func doScan(reader *bufio.Reader, mode string) {
	fmt.Println()
	fmt.Println(colorize(ansiDim, "  กำลังเก็บข้อมูลแบบอ่านอย่างเดียว (read-only) — ไม่เริ่ม/ไม่หยุด service หรือ sensor ใด ๆ..."))
	start := time.Now()
	res, err := performScan("", "")
	if err != nil {
		fmt.Println(colorize(ansiRed, "\n  [x] สแกนไม่สำเร็จ: "+err.Error()))
		pause(reader)
		return
	}

	fmt.Println(colorize(ansiGreen, fmt.Sprintf("\n  [ok] สแกนเสร็จใน %.2f วินาที", time.Since(start).Seconds())))
	switch mode {
	case "products":
		printMachineLine(res)
		printProductTable(res.Products)
		printConsoleAlerts(res.Raw, res.Products)
	case "os":
		printOSSection(res.Raw)
		printConsoleAlerts(res.Raw, res.Products)
	default:
		printFullSummary(res)
	}

	fmt.Println()
	fmt.Println("  " + colorize(ansiBold, "ไฟล์ผลลัพธ์:"))
	fmt.Println("  HTML : " + colorize(ansiCyan, res.ReportPath))
	fmt.Println("  JSON : " + colorize(ansiCyan, res.JSONPath))
	if askYesNo(reader, "\n  เปิดรายงานในเบราว์เซอร์ตอนนี้หรือไม่? (y/N): ") {
		if err := openPath(res.ReportPath); err != nil {
			fmt.Println(colorize(ansiRed, "  เปิดรายงานไม่สำเร็จ: "+err.Error()))
		}
	}
	pause(reader)
}

func printMachineLine(res *scanResult) {
	raw := res.Raw
	fmt.Println()
	fmt.Println(colorize(ansiBold, "  ── สรุปเครื่อง ──"))
	fmt.Printf("  Host      : %s   User: %s\\%s   Admin: %s\n",
		dash(raw.System.ComputerName), dash(raw.System.Domain), dash(raw.System.UserName), yesNo(raw.Meta.Elevated))
	osName := osDisplayName(raw.System, atoiSafe(raw.System.Build))
	if v := strings.TrimSpace(raw.System.DisplayVersion); v != "" {
		osName += " (" + v + ")"
	}
	fmt.Printf("  Windows   : %s\n", osName)
	fmt.Printf("  Build     : %s   DisplayVersion: %s   Arch: %s\n",
		fullBuild(raw.System), dash(raw.System.DisplayVersion), dash(raw.System.OSArchitecture))
	fmt.Printf("  Uptime    : %s\n", uptimeText(raw.System.LastBoot))
}

func printOSSection(raw *RawData) {
	fmt.Println()
	fmt.Println(colorize(ansiBold, "  ── Windows & Patch ──"))
	latestID, latestDate, patchAge, patchKnown := latestPatchInfo(raw.Hotfixes)
	patchText := "ไม่พบข้อมูล hotfix"
	if latestID != "" {
		patchText = latestID + " · " + latestDate
		if patchKnown {
			patchText += fmt.Sprintf(" (%d วันก่อน)", patchAge)
		}
	}
	fmt.Printf("  Patch     : %s\n", patchText)
	fmt.Printf("  Hotfix    : %d รายการ\n", len(raw.Hotfixes))
	pending := "ไม่มีรายการรอรีบูต"
	if raw.PendingReboot.Any() {
		pending = colorize(ansiYellow, "มีรายการรอรีบูต — "+strings.Join(raw.PendingReboot.Reasons(), " · "))
	}
	fmt.Printf("  Reboot    : %s\n", pending)
	fmt.Println(colorize(ansiDim, "  * จำนวน patch ที่ยังไม่ได้ติดตั้ง ตรวจได้ที่เมนู 4 (Windows Update/WSUS)"))
}

func printFullSummary(res *scanResult) {
	printMachineLine(res)
	printOSSection(res.Raw)
	printProductTable(res.Products)
	printConsoleAlerts(res.Raw, res.Products)
}

func fullBuild(s SystemInfo) string {
	build := dash(s.Build)
	if s.UBR != "" && s.UBR != "0" {
		build += "." + s.UBR
	}
	return build
}

func uptimeText(lastBoot string) string {
	if t, ok := parseAnyTime(lastBoot); ok {
		return humanizeDuration(time.Since(t))
	}
	return "—"
}

func printProductTable(products []Product) {
	fmt.Println()
	fmt.Println(colorize(ansiBold, "  ── ผลิตภัณฑ์ความปลอดภัย ──"))
	if len(products) == 0 {
		fmt.Println(colorize(ansiRed, "  ไม่พบ EDR / XDR / Antivirus"))
		return
	}
	fmt.Printf("  %-3s %-34s %-10s %-10s %s\n", "#", "PRODUCT", "TYPE", "STATUS", "DETAIL")
	fmt.Println("  " + strings.Repeat("-", 100))
	for i, p := range products {
		types := strings.Join(p.Types, "/")
		status := padRight(p.Status, 10)
		status = colorize(statusColorCode(p.Status), status)
		fmt.Printf("  %-3d %-34s %-10s %s %s\n",
			i+1,
			padRight(truncateRunes(p.Name, 34), 34),
			padRight(truncateRunes(types, 10), 10),
			status,
			truncateRunes(p.Detail, 70),
		)
	}
}

func printConsoleAlerts(raw *RawData, products []Product) {
	active, av, edr, _ := summarizeProducts(products)
	alerts := buildAlerts(raw, products, av, edr)
	if len(alerts) == 0 {
		return
	}
	fmt.Println()
	fmt.Println(colorize(ansiBold, "  ── ข้อควรทราบ ──"))
	shown := 0
	for _, a := range alerts {
		if shown >= 6 {
			break
		}
		icon := colorize(ansiBlue, "[i]")
		if a.Level == "critical" {
			icon = colorize(ansiRed, "[x]")
		} else if a.Level == "warn" {
			icon = colorize(ansiYellow, "[!]")
		}
		fmt.Printf("  %s %s\n      %s\n", icon, a.Title, colorize(ansiDim, a.Detail))
		shown++
	}
	_ = active
}

func summarizeProducts(products []Product) (active, av, edr, xdr int) {
	for _, p := range products {
		if p.Active() {
			active++
			if p.HasType("AV") {
				av++
			}
		}
		if p.HasType("EDR") {
			edr++
		}
		if p.HasType("XDR") {
			xdr++
		}
	}
	return
}

func latestPatchInfo(hotfixes []HotfixInfo) (id, date string, ageDays int, known bool) {
	var latest time.Time
	for _, h := range hotfixes {
		t, ok := parseAnyTime(h.InstalledOn)
		if !ok {
			continue
		}
		if id == "" || t.After(latest) {
			latest = t
			id = h.ID
			date = t.Local().Format("02 Jan 2006")
			known = true
		}
	}
	if known {
		ageDays = int(time.Since(latest).Hours() / 24)
		if ageDays < 0 {
			ageDays = 0
		}
	}
	return
}

func doPatchCheck(reader *bufio.Reader) {
	fmt.Println()
	fmt.Println(colorize(ansiBold, "  ── ตรวจ patch ที่ยังไม่ได้ติดตั้ง ──"))
	fmt.Println(colorize(ansiDim, "  จะสอบถาม Windows Update/WSUS เฉพาะ metadata — ไม่ดาวน์โหลด/ติดตั้ง update"))
	fmt.Println(colorize(ansiDim, "  และไม่แตะ EDR/XDR/AV sensor · อาจใช้เวลา 1-3 นาที ขึ้นกับ WSUS/เครือข่าย"))
	if !askYesNoDefault(reader, "\n  ดำเนินการต่อ? (Y/n): ") {
		pause(reader)
		return
	}

	fmt.Println(colorize(ansiDim, "\n  กำลังอ่าน patch และสอบถาม Windows Update/WSUS..."))
	start := time.Now()
	res, err := performPatchCheck("", "")
	if err != nil {
		fmt.Println(colorize(ansiRed, "\n  [x] ตรวจ patch ไม่สำเร็จ: "+err.Error()))
		pause(reader)
		return
	}
	fmt.Println(colorize(ansiGreen, fmt.Sprintf("\n  [ok] ตรวจเสร็จใน %.1f วินาที", time.Since(start).Seconds())))
	printPatchSummary(res)

	fmt.Println()
	fmt.Println("  " + colorize(ansiBold, "ไฟล์ผลลัพธ์:"))
	fmt.Println("  HTML : " + colorize(ansiCyan, res.ReportPath))
	fmt.Println("  JSON : " + colorize(ansiCyan, res.JSONPath))
	if askYesNo(reader, "\n  เปิดรายงาน patch ในเบราว์เซอร์ตอนนี้หรือไม่? (y/N): ") {
		if err := openPath(res.ReportPath); err != nil {
			fmt.Println(colorize(ansiRed, "  เปิดรายงานไม่สำเร็จ: "+err.Error()))
		}
	}
	pause(reader)
}

func printPatchSummary(res *patchResult) {
	d := res.Data
	fmt.Println()
	fmt.Println(colorize(ansiBold, "  ── สรุป patch ──"))

	sys := d.System.asSystemInfo()
	name := osDisplayName(sys, atoiSafe(d.System.Build))
	if v := strings.TrimSpace(d.System.DisplayVersion); v != "" {
		name += " (" + v + ")"
	}
	fmt.Printf("  Windows     : %s\n", name)
	build := dash(d.System.Build)
	if d.System.UBR != "" && d.System.UBR != "0" {
		build += "." + d.System.UBR
	}
	fmt.Printf("  Build       : %s\n", build)

	latestID, latestDate, age, known := latestPatchInfo(d.Installed.Hotfixes)
	switch {
	case latestID == "":
		fmt.Printf("  Patch ล่าสุด : %s\n", colorize(ansiYellow, "ไม่พบข้อมูล hotfix"))
	case known:
		fmt.Printf("  Patch ล่าสุด : %s · %s (%d วันก่อน)\n", latestID, latestDate, age)
	default:
		fmt.Printf("  Patch ล่าสุด : %s · %s\n", latestID, latestDate)
	}
	fmt.Printf("  Hotfix      : %d รายการ\n", len(d.Installed.Hotfixes))

	if d.PendingReboot.Any() {
		fmt.Printf("  รอรีบูต     : %s\n", colorize(ansiYellow, "ใช่ — "+strings.Join(d.PendingReboot.Reasons(), " · ")))
	} else {
		fmt.Printf("  รอรีบูต     : ไม่ใช่\n")
	}
	fmt.Printf("  แหล่งตรวจ   : %s\n", dash(d.Missing.Source))

	switch {
	case !d.Missing.Searched:
		fmt.Printf("  Patch ค้าง  : %s\n", colorize(ansiYellow, "ยังไม่ได้ตรวจสอบ"))
		return
	case d.Missing.Error != "":
		fmt.Printf("  Patch ค้าง  : %s\n", colorize(ansiRed, "ตรวจสอบไม่สำเร็จ"))
		fmt.Println("                " + colorize(ansiDim, truncateText(d.Missing.Error, 160)))
		return
	}

	count := d.Missing.Count
	if count < len(d.Missing.Updates) {
		count = len(d.Missing.Updates)
	}
	security, drivers, features, definitions, reboot := 0, 0, 0, 0, 0
	for _, u := range d.Missing.Updates {
		switch classifyUpdate(u) {
		case updateSecurity:
			security++
		case updateDriver:
			drivers++
		case updateFeature:
			features++
		case updateDefinition:
			definitions++
		}
		if u.RebootRequired {
			reboot++
		}
	}
	countText := fmt.Sprintf("%d รายการ", count)
	if count > 0 {
		countText = colorize(ansiRed, countText)
	} else {
		countText = colorize(ansiGreen, countText)
	}
	fmt.Printf("  Patch ค้าง  : %s   (security %d · driver %d · feature %d · definition %d · ต้องรีบูต %d)\n",
		countText, security, drivers, features, definitions, reboot)

	shown := 0
	for _, u := range sortedPatchUpdates(d.Missing.Updates) {
		if shown >= 15 {
			break
		}
		mark := ""
		if u.RebootRequired {
			mark = colorize(ansiYellow, " [reboot]")
		}
		kindLabel, _ := updateKindLabel(classifyUpdate(u))
		fmt.Printf("    %2d. %-14s %-15s %s%s\n",
			shown+1,
			truncateRunes(dash(u.KB), 14),
			truncateRunes(kindLabel, 15),
			truncateRunes(u.Title, 58),
			mark,
		)
		shown++
	}
	if count > shown {
		fmt.Println(colorize(ansiDim, fmt.Sprintf("    … และอีก %d รายการ (ดูทั้งหมดในรายงาน HTML)", count-shown)))
	}
}

func doOpenLatest(reader *bufio.Reader) {
	path, err := findLatestReport()
	if err != nil {
		fmt.Println(colorize(ansiYellow, "\n  "+err.Error()))
		pause(reader)
		return
	}
	fmt.Println("\n  เปิดรายงาน: " + colorize(ansiCyan, path))
	if err := openPath(path); err != nil {
		fmt.Println(colorize(ansiRed, "  เปิดไม่สำเร็จ: "+err.Error()))
	}
	pause(reader)
}

func doOpenQuickstart(reader *bufio.Reader) {
	fmt.Println()
	if err := openQuickstart(); err != nil {
		fmt.Println(colorize(ansiRed, "  เปิดคู่มือไม่สำเร็จ: "+err.Error()))
	} else {
		fmt.Println(colorize(ansiGreen, "  เปิด quickstart.html ในเบราว์เซอร์แล้ว"))
	}
	pause(reader)
}

func showHelp(reader *bufio.Reader) {
	fmt.Println()
	fmt.Println(colorize(ansiBold, "  ── ความปลอดภัย & วิธีใช้ ──"))
	fmt.Println(`
  โปรแกรมนี้เป็น read-only scanner:
    • ไม่อ่าน memory ของ sensor, ไม่ inject, ไม่โหลด/ถอด driver
    • ไม่เรียก Start-Service / Stop-Service / sc start / sc stop
    • ไม่เรียก Set-MpPreference / netsh / คำสั่งเปลี่ยน configuration
    • ไม่แก้ registry, ไม่ติดตั้ง/ดาวน์โหลด update
    • การสแกน EDR (เมนู 1-3) ทำงานแบบ offline ไม่เชื่อมต่อเครือข่าย
    • เรียก PowerShell หนึ่งครั้ง (ซ่อนหน้าต่าง) เพื่ออ่านข้อมูลที่มีอยู่แล้ว

  เมนู 4 — ตรวจ patch ที่ขาด:
    • ใช้ Microsoft.Update.Session (Windows Update Agent) ค้นหา metadata
    • เชื่อมต่อเฉพาะ Windows Update หรือ WSUS ตามนโยบายเครื่อง
    • Windows อาจเริ่ม service wuauserv ตามปกติ (ไม่ใช่ EDR/AV sensor)
    • ไม่มี Install / Download / Hide / Approve update ใด ๆ

  แหล่งข้อมูล:
    • Windows Security Center (root\SecurityCenter2) — AV ที่ลงทะเบียน
    • Get-MpComputerStatus / Get-MpPreference (อ่านค่าอย่างเดียว)
    • Win32_Service, Win32_SystemDriver, Win32_Process
    • Registry Uninstall keys, CurrentVersion, สถานะ pending reboot
    • Win32_OperatingSystem, Win32_QuickFixEngineering
    • Microsoft.Update.Session (เฉพาะเมนู 4)

  ข้อจำกัด:
    • EDR บางตัวไม่ลงทะเบียนกับ WSC และอาจไม่ปรากฏชื่อในบริการ
    • ค่าสถานะเป็น snapshot ณ เวลาที่สแกน
    • จำนวน patch ที่ขาดขึ้นกับนโยบาย WSUS/hidden updates ขององค์กร
    • ควรรันเป็น Administrator เพื่อให้ได้ข้อมูลครบที่สุด

  ไฟล์ผลลัพธ์ (สร้างทั้ง HTML และ JSON ทุกครั้ง):
    reports\edr-report_<HOST>_<YYYYMMDD-HHMMSS>.html / .json
    reports\patch-report_<HOST>_<YYYYMMDD-HHMMSS>.html / .json
    reports\latest.html / latest.json
    reports\latest-patch.html / latest-patch.json

  CLI:
    edrscan -auto [-out path.html] [-open] [-json raw.json]
    edrscan -patchcheck [-out patch.html] [-open]
    edrscan -quickstart
    edrscan -version`)
	pause(reader)
}

// ---------------------------------------------------------------------------
// Auto mode
// ---------------------------------------------------------------------------

func runAuto() {
	fmt.Println("EDR/XDR/AV Inventory v" + version + " — read-only scan")
	fmt.Println(colorize(ansiDim, "Collecting (WMI, services, drivers, registry, hotfixes)…"))

	res, err := performScan(*flagOut, *flagJSON)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: "+err.Error())
		os.Exit(1)
	}

	printFullSummary(res)
	fmt.Println()
	fmt.Println("Report HTML: " + res.ReportPath)
	fmt.Println("Report JSON: " + res.JSONPath)
	if *flagOpen {
		if err := openPath(res.ReportPath); err != nil {
			fmt.Fprintln(os.Stderr, "Cannot open report: "+err.Error())
		}
	}
}

func runPatchAuto() {
	fmt.Println("EDR/XDR/AV Inventory v" + version + " — patch check (read-only)")
	fmt.Println(colorize(ansiDim, "Searching Windows Update/WSUS metadata… (may take 1-3 minutes)"))

	res, err := performPatchCheck(*flagOut, *flagJSON)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR: "+err.Error())
		os.Exit(1)
	}

	printPatchSummary(res)
	fmt.Println()
	fmt.Println("Report HTML: " + res.ReportPath)
	fmt.Println("Report JSON: " + res.JSONPath)
	if *flagOpen {
		if err := openPath(res.ReportPath); err != nil {
			fmt.Fprintln(os.Stderr, "Cannot open report: "+err.Error())
		}
	}
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

func askYesNo(reader *bufio.Reader, prompt string) bool {
	fmt.Print(prompt)
	line, err := reader.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes", "ใช่", "1":
		return true
	}
	return false
}

func askYesNoDefault(reader *bufio.Reader, prompt string) bool {
	fmt.Print(prompt)
	line, err := reader.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "n", "no", "ไม่", "0":
		return false
	}
	return true
}

func pause(reader *bufio.Reader) {
	fmt.Print(colorize(ansiDim, "\n  กด Enter เพื่อกลับเมนู..."))
	_, _ = reader.ReadString('\n')
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}

func padRight(s string, n int) string {
	l := len([]rune(s))
	if l >= n {
		return s
	}
	return s + strings.Repeat(" ", n-l)
}

func yesNo(v bool) string {
	if v {
		return "Yes"
	}
	return "No"
}

func statusColorCode(status string) string {
	switch status {
	case "Active", "Running":
		return ansiGreen
	case "Passive":
		return ansiCyan
	case "Stopped":
		return ansiYellow
	case "Disabled":
		return ansiRed
	default:
		return ansiDim
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return "—"
}
