package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed templates/report.html.tmpl
var reportTemplateSource string

type Badge struct {
	Label string
	Class string
}

type AlertView struct {
	Level  string
	Class  string
	Title  string
	Detail string
}

type ProductView struct {
	Name         string
	Vendor       string
	Types        []Badge
	Status       string
	StatusClass  string
	StatusDetail string
	Version      string
	Signature    string
	SigClass     string
	Evidence     []string
	Notes        []string
	Registered   bool
}

type SummaryView struct {
	Total          int
	Active         int
	AVActive       int
	EDR            int
	XDR            int
	DefenderStatus string
	DefenderClass  string
	LatestPatch    string
	PatchClass     string
}

type DefenderView struct {
	Status           string
	StatusClass      string
	Mode             string
	ProductVersion   string
	EngineVersion    string
	SignatureVersion string
	SignatureUpdated string
	SignatureAge     string
	Realtime         bool
	Behavior         bool
	IOAV             bool
	Tamper           bool
	TamperSource     string
	Exclusions       string
	QuickScanAge     string
	FullScanAge      string
	Notes            []string
}

type HotfixView struct {
	ID          string
	Description string
	InstalledOn string
	InstalledBy string
}

type ServiceRow struct {
	Name        string
	DisplayName string
	State       string
	StartMode   string
	StateClass  string
}

type DriverRow struct {
	Name       string
	State      string
	StartMode  string
	StateClass string
}

type ReportData struct {
	ToolVersion    string
	GeneratedAt    string
	GeneratedAtUTC string
	Duration       string
	Hostname       string
	UserName       string
	Domain         string
	Elevated       bool
	IsServer       bool
	PSVersion      string

	OSName           string
	OSDisplayVersion string
	OSBuild          string
	OSVersionFull    string
	OSArch           string
	InstallDate      string
	Uptime           string
	Manufacturer     string
	Model            string
	BIOS             string
	RAM              string
	Locale           string
	TimeZone         string

	Summary  SummaryView
	Alerts   []AlertView
	Products []ProductView
	Defender *DefenderView

	Hotfixes         []HotfixView
	RecentHotfixes   []HotfixView
	HotfixCount      int
	LatestHotfixID   string
	LatestHotfixDate string
	PatchAgeDays     int
	PatchAgeKnown    bool
	PatchAgeClass    string

	PendingReboot  bool
	PendingReasons []string

	Services []ServiceRow
	Drivers  []DriverRow

	Errors       []string
	WSCAvailable bool
	ReadOnly     bool
}

func statusClass(status string) string {
	switch status {
	case "Active", "Running":
		return "ok"
	case "Passive":
		return "info"
	case "Stopped":
		return "warn"
	case "Disabled":
		return "bad"
	default:
		return "muted"
	}
}

func boolBadge(v bool) string {
	if v {
		return "เปิด"
	}
	return "ปิด"
}

func scanAgeLabel(v int64) string {
	if v < 0 || v > 3650 {
		return "ไม่เคยสแกน"
	}
	if v == 0 {
		return "วันนี้"
	}
	return fmt.Sprintf("%d วันก่อน", v)
}

func buildReport(raw *RawData, products []Product, duration time.Duration) *ReportData {
	now := time.Now()
	host := raw.System.ComputerName
	if host == "" {
		host = raw.Meta.Hostname
	}

	buildNum := atoiSafe(raw.System.Build)
	osName := osDisplayName(raw.System, buildNum)
	isServer := isServerOS(raw.System)

	buildFull := raw.System.Build
	if raw.System.UBR != "" && raw.System.UBR != "0" {
		buildFull += "." + raw.System.UBR
	}

	installDate := "—"
	if t, ok := parseAnyTime(raw.System.InstallDate); ok {
		installDate = t.Local().Format("02 Jan 2006 15:04")
	}
	uptime := "—"
	if t, ok := parseAnyTime(raw.System.LastBoot); ok {
		uptime = humanizeDuration(time.Since(t))
	}

	// ------------------------------------------------------------- products --
	views := make([]ProductView, 0, len(products))
	activeCount, activeAV := 0, 0
	edrCount, xdrCount := 0, 0

	for _, p := range products {
		if p.Active() {
			activeCount++
			if p.HasType("AV") {
				activeAV++
			}
		}
		if p.HasType("EDR") {
			edrCount++
		}
		if p.HasType("XDR") {
			xdrCount++
		}

		var badges []Badge
		for _, t := range p.Types {
			c := "t-av"
			switch t {
			case "EDR":
				c = "t-edr"
			case "XDR":
				c = "t-xdr"
			}
			badges = append(badges, Badge{Label: t, Class: c})
		}

		evidence := p.Evidence
		if len(evidence) > 8 {
			rest := len(evidence) - 8
			evidence = append(append([]string{}, evidence[:8]...), fmt.Sprintf("+%d รายการอื่น", rest))
		}

		version := p.Version
		if version == "" {
			version = "—"
		}

		views = append(views, ProductView{
			Name:         p.Name,
			Vendor:       p.Vendor,
			Types:        badges,
			Status:       p.Status,
			StatusClass:  statusClass(p.Status),
			StatusDetail: p.Detail,
			Version:      version,
			Signature:    p.Signature,
			SigClass:     p.SigClass,
			Evidence:     evidence,
			Notes:        p.Notes,
			Registered:   p.Registered,
		})
	}

	// -------------------------------------------------------------- alerts ---
	alerts := buildAlerts(raw, products, activeAV, edrCount)

	// ------------------------------------------------------- defender view ---
	var defView *DefenderView
	defStatus, defClass := "ไม่ติดตั้ง / ไม่พร้อมใช้งาน", "muted"
	if raw.Defender != nil && raw.Defender.Available {
		d := raw.Defender
		switch {
		case !d.AMServiceEnabled && !d.AntivirusEnabled:
			defStatus, defClass = "ปิดใช้งาน (Disabled)", "bad"
		case strings.Contains(strings.ToLower(d.AMRunningMode), "passive"):
			defStatus, defClass = "พาสซีฟ (Passive)", "info"
		case d.AntivirusEnabled:
			defStatus, defClass = "ทำงานอยู่ (Active)", "ok"
		default:
			defStatus, defClass = "ไม่ทำงาน", "warn"
		}

		sigAge := "—"
		if t, ok := parseAnyTime(d.AntivirusSignatureLastUpdated); ok {
			days := int(time.Since(t).Hours() / 24)
			if days < 0 {
				days = 0
			}
			sigAge = fmt.Sprintf("%d วันก่อน", days)
		}
		excl := "0 รายการ"
		if raw.DefenderPrefs != nil && raw.DefenderPrefs.Available {
			pr := raw.DefenderPrefs
			total := pr.ExclusionPathCount + pr.ExclusionExtensionCount + pr.ExclusionProcessCount + pr.ExclusionIPCount
			excl = fmt.Sprintf("%d รายการ (path %d · ext %d · process %d · IP %d)",
				total, pr.ExclusionPathCount, pr.ExclusionExtensionCount, pr.ExclusionProcessCount, pr.ExclusionIPCount)
		}
		var notes []string
		if d.AMRunningMode != "" {
			notes = append(notes, "AMRunningMode: "+d.AMRunningMode)
		}
		if d.TamperProtectionSource != "" {
			notes = append(notes, "Tamper source: "+d.TamperProtectionSource)
		}
		if raw.DefenderPrefs != nil && raw.DefenderPrefs.Available && raw.DefenderPrefs.DisableRealtimeMonitoring {
			notes = append(notes, "นโยบาย DisableRealtimeMonitoring = เปิดใช้งาน")
		}
		if raw.DefenderReg != nil {
			if v := raw.DefenderReg["disableAntiSpyware"]; v == "1" {
				notes = append(notes, "Registry: DisableAntiSpyware = 1")
			}
			if v := raw.DefenderReg["policyDisableAntiSpyware"]; v == "1" {
				notes = append(notes, "Policy: DisableAntiSpyware = 1")
			}
			if v := raw.DefenderReg["passiveMode"]; v == "1" {
				notes = append(notes, "Registry: PassiveMode = 1")
			}
		}

		defView = &DefenderView{
			Status:           defStatus,
			StatusClass:      defClass,
			Mode:             d.AMRunningMode,
			ProductVersion:   dash(d.AMProductVersion),
			EngineVersion:    dash(d.AMEngineVersion),
			SignatureVersion: dash(d.AntivirusSignatureVersion),
			SignatureUpdated: dash(d.AntivirusSignatureLastUpdated),
			SignatureAge:     sigAge,
			Realtime:         d.RealTimeProtectionEnabled,
			Behavior:         d.BehaviorMonitorEnabled,
			IOAV:             d.IoavProtectionEnabled,
			Tamper:           d.IsTamperProtected,
			TamperSource:     dash(d.TamperProtectionSource),
			Exclusions:       excl,
			QuickScanAge:     scanAgeLabel(d.QuickScanAge),
			FullScanAge:      scanAgeLabel(d.FullScanAge),
			Notes:            notes,
		}
	}

	// ------------------------------------------------------------- hotfixes --
	hotfixes := append([]HotfixInfo(nil), raw.Hotfixes...)
	sort.SliceStable(hotfixes, func(i, j int) bool {
		ti, oki := parseAnyTime(hotfixes[i].InstalledOn)
		tj, okj := parseAnyTime(hotfixes[j].InstalledOn)
		if oki && okj {
			return ti.After(tj)
		}
		if oki != okj {
			return oki
		}
		return hotfixes[i].ID > hotfixes[j].ID
	})

	var hfViews []HotfixView
	var latestID, latestDate string
	var latestTime time.Time
	for i, h := range hotfixes {
		installed := dash(h.InstalledOn)
		if t, ok := parseAnyTime(h.InstalledOn); ok {
			installed = t.Local().Format("02 Jan 2006")
			if latestID == "" || t.After(latestTime) {
				latestTime = t
				latestID = h.ID
				latestDate = installed
			}
		}
		if i < 25 {
			hfViews = append(hfViews, HotfixView{
				ID:          dash(h.ID),
				Description: dash(h.Description),
				InstalledOn: installed,
				InstalledBy: dash(h.InstalledBy),
			})
		}
	}

	patchAge := 0
	patchAgeKnown := false
	patchClass := "muted"
	if latestID != "" {
		patchAgeKnown = true
		patchAge = int(time.Since(latestTime).Hours() / 24)
		switch {
		case patchAge <= 45:
			patchClass = "ok"
		case patchAge <= 90:
			patchClass = "warn"
		default:
			patchClass = "bad"
		}
	}
	latestPatch := "ไม่พบข้อมูล"
	if latestID != "" {
		latestPatch = latestID + " · " + latestDate
	}

	// ------------------------------------------------------ service/driver ---
	productServices := map[string]bool{}
	productDrivers := map[string]bool{}
	for _, p := range products {
		for _, s := range p.Services {
			productServices[strings.ToLower(s)] = true
		}
		for _, d := range p.Drivers {
			productDrivers[strings.ToLower(d)] = true
		}
	}
	var svcRows []ServiceRow
	for _, s := range raw.Services {
		if !productServices[strings.ToLower(s.Name)] {
			continue
		}
		svcRows = append(svcRows, ServiceRow{
			Name: s.Name, DisplayName: dash(s.DisplayName), State: s.State,
			StartMode: dash(s.StartMode), StateClass: statusClass(stateTitle(s.State)),
		})
	}
	sort.SliceStable(svcRows, func(i, j int) bool {
		ri, rj := stateOrder(svcRows[i].State), stateOrder(svcRows[j].State)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(svcRows[i].Name) < strings.ToLower(svcRows[j].Name)
	})
	var drvRows []DriverRow
	for _, d := range raw.Drivers {
		if !productDrivers[strings.ToLower(d.Name)] {
			continue
		}
		drvRows = append(drvRows, DriverRow{
			Name: d.Name, State: d.State, StartMode: dash(d.StartMode),
			StateClass: statusClass(stateTitle(d.State)),
		})
	}
	sort.SliceStable(drvRows, func(i, j int) bool {
		ri, rj := stateOrder(drvRows[i].State), stateOrder(drvRows[j].State)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(drvRows[i].Name) < strings.ToLower(drvRows[j].Name)
	})

	recent := hfViews
	if len(recent) > 10 {
		recent = recent[:10]
	}

	return &ReportData{
		ToolVersion:    version,
		GeneratedAt:    now.Format("02 Jan 2006 15:04:05"),
		GeneratedAtUTC: now.UTC().Format(time.RFC3339),
		Duration:       duration.Round(time.Millisecond).String(),
		Hostname:       dash(host),
		UserName:       dash(raw.System.UserName),
		Domain:         dash(raw.System.Domain),
		Elevated:       raw.Meta.Elevated,
		IsServer:       isServer,
		PSVersion:      dash(raw.Meta.PSVersion),

		OSName:           osName,
		OSDisplayVersion: dash(raw.System.DisplayVersion),
		OSBuild:          dash(buildFull),
		OSVersionFull:    dash(raw.System.OSVersion),
		OSArch:           dash(raw.System.OSArchitecture),
		InstallDate:      installDate,
		Uptime:           uptime,
		Manufacturer:     dash(raw.System.Manufacturer),
		Model:            dash(raw.System.Model),
		BIOS:             dash(raw.System.BIOSVersion),
		RAM:              formatGB(raw.System.TotalRAMBytes),
		Locale:           dash(raw.System.Locale),
		TimeZone:         dash(raw.System.TimeZone),

		Summary: SummaryView{
			Total:          len(products),
			Active:         activeCount,
			AVActive:       activeAV,
			EDR:            edrCount,
			XDR:            xdrCount,
			DefenderStatus: defStatus,
			DefenderClass:  defClass,
			LatestPatch:    latestPatch,
			PatchClass:     patchClass,
		},
		Alerts:   alerts,
		Products: views,
		Defender: defView,

		Hotfixes:         hfViews,
		RecentHotfixes:   recent,
		HotfixCount:      len(raw.Hotfixes),
		LatestHotfixID:   latestID,
		LatestHotfixDate: latestDate,
		PatchAgeDays:     patchAge,
		PatchAgeKnown:    patchAgeKnown,
		PatchAgeClass:    patchClass,

		PendingReboot:  raw.PendingReboot.Any(),
		PendingReasons: raw.PendingReboot.Reasons(),

		Services: svcRows,
		Drivers:  drvRows,

		Errors:       raw.Meta.Errors,
		WSCAvailable: len(raw.SecurityCenter) > 0,
		ReadOnly:     true,
	}
}

func buildAlerts(raw *RawData, products []Product, activeAV, edrCount int) []AlertView {
	var alerts []AlertView
	add := func(level, title, detail string) {
		class := "info"
		switch level {
		case "critical":
			class = "bad"
		case "warn":
			class = "warn"
		}
		alerts = append(alerts, AlertView{Level: level, Class: class, Title: title, Detail: detail})
	}

	if len(products) == 0 {
		add("critical", "ไม่พบผลิตภัณฑ์ความปลอดภัย",
			"ไม่พบ EDR/XDR/Antivirus ทั้งใน Security Center, service, driver, process หรือรายการติดตั้ง ควรตรวจสอบเครื่องนี้โดยตรง")
	}
	if len(products) > 0 && activeAV == 0 {
		add("critical", "ไม่มี Antivirus ที่ทำงานอยู่",
			"พบผลิตภัณฑ์ติดตั้งอยู่ แต่ไม่มีตัวใดมีสถานะ Active/Running — เครื่องอาจไม่ได้รับการป้องกันแบบ real-time")
	}
	if activeAV > 1 {
		add("warn", fmt.Sprintf("พบ Antivirus ทำงานพร้อมกัน %d ตัว", activeAV),
			"AV หลายตัวอาจชนกันและทำให้เครื่องช้า ควรเหลือตัวเดียวที่ได้รับอนุมัติจากองค์กร")
	}

	// Defender-specific
	if raw.Defender != nil && raw.Defender.Available {
		d := raw.Defender
		thirdPartyActive := false
		for _, p := range products {
			if p.Key != "microsoft-defender" && p.Active() && p.HasType("AV") {
				thirdPartyActive = true
			}
		}
		disabled := !d.AMServiceEnabled && !d.AntivirusEnabled
		passive := strings.Contains(strings.ToLower(d.AMRunningMode), "passive")
		if disabled && !thirdPartyActive {
			add("critical", "Microsoft Defender ถูกปิดใช้งาน",
				"Defender ไม่ทำงาน และไม่พบ AV อื่นที่ทำงานอยู่ — ความเสี่ยงสูง")
		} else if disabled && thirdPartyActive {
			add("info", "Microsoft Defender ถูกปิดใช้งาน",
				"Defender ถูกปิด/แทนที่โดย AV อื่น ซึ่งเป็นพฤติกรรมปกติเมื่อมี AV ตัวอื่นเป็นหลัก")
		} else if passive {
			add("info", "Microsoft Defender อยู่ในโหมด Passive",
				"Defender ทำงานแบบ passive เนื่องจากมี AV อื่นเป็นตัวหลัก — ยังสแกนตามคำสั่งได้")
		}
		if d.AMServiceEnabled && !d.RealTimeProtectionEnabled {
			add("warn", "Defender Real-time Protection ปิดอยู่", "แม้ service ทำงาน แต่การป้องกันแบบ real-time ถูกปิด")
		}
		if !d.IsTamperProtected && d.AMServiceEnabled && !disabled {
			add("info", "Defender Tamper Protection ปิดอยู่", "ควรเปิด Tamper Protection เพื่อป้องกันการถูกปิดโดยไม่ได้รับอนุญาต")
		}
		if d.AntivirusSignatureLastUpdated != "" {
			if t, ok := parseAnyTime(d.AntivirusSignatureLastUpdated); ok {
				days := int(time.Since(t).Hours() / 24)
				if days > 7 {
					add("warn", fmt.Sprintf("ลายเซ็น Defender เก่า %d วัน", days),
						"ควรตรวจสอบการอัปเดตลายเซ็น (AntivirusSignatureLastUpdated: "+d.AntivirusSignatureLastUpdated+")")
				}
			}
		}
	}

	// Per-product warnings (skip Defender disabled case handled above)
	for _, p := range products {
		if p.Status != "Stopped" && p.Status != "Disabled" {
			continue
		}
		if p.Key == "microsoft-defender" {
			continue
		}
		add("warn", fmt.Sprintf("%s สถานะ %s", p.Name, p.Status),
			"ผลิตภัณฑ์ถูกติดตั้ง/ลงทะเบียนแต่ sensor หรือ service ไม่ได้ทำงาน — ตรวจสอบโดยไม่สั่ง start/stop จากเครื่องมือนี้")
	}

	if raw.PendingReboot.Any() {
		add("warn", "มีรายการรอรีบูต (Pending reboot)",
			strings.Join(raw.PendingReboot.Reasons(), " · ")+" — patch อาจยังไม่สมบูรณ์จนกว่าจะรีบูต")
	}
	if !raw.Meta.Elevated {
		add("info", "สแกนด้วยสิทธิ์ผู้ใช้ทั่วไป (ไม่ใช่ Administrator)",
			"ข้อมูลบางส่วนอาจไม่ครบ เช่น process path ของระบบ หรือสถานะ Defender บางฟิลด์ แนะนำให้รันแบบ Run as administrator")
	}
	if len(raw.SecurityCenter) == 0 {
		msg := "ไม่พบข้อมูล Windows Security Center (root\\SecurityCenter2) — พบบ่อยบน Windows Server หรือเครื่องที่ปิด WSC"
		add("info", "Security Center ไม่พร้อมใช้งาน", msg)
	}
	if edrCount == 0 {
		add("info", "ไม่พบ EDR/XDR",
			"พบเฉพาะ Antivirus หรือไม่พบผลิตภัณฑ์เลย — หากองค์กรต้องการ EDR/XDR ควรตรวจสอบนโยบายการติดตั้ง")
	}
	if len(raw.Meta.Errors) > 0 {
		add("info", fmt.Sprintf("ตัวเก็บข้อมูลรายงานปัญหา %d รายการ", len(raw.Meta.Errors)),
			strings.Join(raw.Meta.Errors, " | "))
	}
	return alerts
}

func osDisplayName(s SystemInfo, buildNum int) string {
	name := strings.TrimSpace(s.ProductName)
	if name == "" {
		name = strings.TrimSpace(s.OSCaption)
	}
	if name == "" {
		return "Windows"
	}
	low := strings.ToLower(name)
	if strings.Contains(low, "server") {
		return name
	}
	family := "Windows 10"
	switch {
	case buildNum >= 22000:
		family = "Windows 11"
	case buildNum > 0 && buildNum < 10240:
		family = "Windows"
	}
	edition := name
	for _, prefix := range []string{"windows 11 ", "windows 10 ", "windows "} {
		if strings.HasPrefix(low, prefix) {
			edition = strings.TrimSpace(name[len(prefix):])
			break
		}
	}
	if edition == "" || strings.EqualFold(edition, family) {
		return family
	}
	return family + " " + edition
}

func isServerOS(s SystemInfo) bool {
	if s.ProductType != 1 && s.ProductType != 0 {
		return true
	}
	low := strings.ToLower(s.ProductName + " " + s.OSCaption)
	return strings.Contains(low, "server")
}

func atoiSafe(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}

func stateTitle(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func stateOrder(state string) int {
	switch strings.ToLower(state) {
	case "running":
		return 0
	case "stopped":
		return 1
	default:
		return 2
	}
}

func dash(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "—"
	}
	return s
}

func renderReport(data *ReportData, path string) error {
	tmpl, err := template.New("report").Parse(reportTemplateSource)
	if err != nil {
		return fmt.Errorf("parse template: %w", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return fmt.Errorf("render template: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}
