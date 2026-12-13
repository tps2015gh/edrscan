package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

//go:embed scripts/patchcheck.ps1
var patchCheckScript string

//go:embed templates/patch.html.tmpl
var patchTemplateSource string

type PatchData struct {
	Meta          PatchMeta      `json:"meta"`
	System        PatchSystem    `json:"system"`
	Installed     PatchInstalled `json:"installed"`
	Missing       PatchMissing   `json:"missing"`
	PendingReboot PendingReboot  `json:"pendingReboot"`
}

type PatchMeta struct {
	ScriptVersion string   `json:"scriptVersion"`
	CollectedAt   string   `json:"collectedAt"`
	Hostname      string   `json:"hostname"`
	User          string   `json:"user"`
	Elevated      bool     `json:"elevated"`
	PSVersion     string   `json:"psVersion"`
	Errors        []string `json:"errors"`
}

type PatchSystem struct {
	ComputerName   string `json:"computerName"`
	UserName       string `json:"userName"`
	Domain         string `json:"domain"`
	ProductName    string `json:"productName"`
	OSCaption      string `json:"osCaption"`
	OSVersion      string `json:"osVersion"`
	Build          string `json:"build"`
	UBR            string `json:"ubr"`
	DisplayVersion string `json:"displayVersion"`
	EditionID      string `json:"editionId"`
	ProductType    int    `json:"productType"`
	OSArchitecture string `json:"osArchitecture"`
	InstallDate    string `json:"installDate"`
	LastBoot       string `json:"lastBoot"`
}

type PatchInstalled struct {
	Hotfixes []HotfixInfo `json:"hotfixes"`
}

type PatchMissing struct {
	Searched       bool          `json:"searched"`
	Error          string        `json:"error"`
	Source         string        `json:"source"`
	WSUSServer     string        `json:"wsusServer"`
	Count          int           `json:"count"`
	Truncated      bool          `json:"truncated"`
	ElapsedSeconds float64       `json:"elapsedSeconds"`
	Updates        []PatchUpdate `json:"updates"`
}

type PatchUpdate struct {
	Title          string   `json:"title"`
	KB             string   `json:"kb"`
	Severity       string   `json:"severity"`
	Categories     []string `json:"categories"`
	SizeBytes      int64    `json:"sizeBytes"`
	RebootRequired bool     `json:"rebootRequired"`
	Downloaded     bool     `json:"downloaded"`
	Published      string   `json:"published"`
}

func (s PatchSystem) asSystemInfo() SystemInfo {
	return SystemInfo{
		ComputerName:   s.ComputerName,
		UserName:       s.UserName,
		Domain:         s.Domain,
		OSCaption:      s.OSCaption,
		OSVersion:      s.OSVersion,
		Build:          s.Build,
		UBR:            s.UBR,
		DisplayVersion: s.DisplayVersion,
		EditionID:      s.EditionID,
		ProductName:    s.ProductName,
		ProductType:    s.ProductType,
		OSArchitecture: s.OSArchitecture,
		InstallDate:    s.InstallDate,
		LastBoot:       s.LastBoot,
	}
}

// ---------------------------------------------------------------------------
// Patch report view
// ---------------------------------------------------------------------------

type PatchUpdateView struct {
	Title      string
	KB         string
	Severity   string
	Kind       string
	KindClass  string
	Categories string
	Size       string
	Reboot     bool
	Downloaded bool
	Published  string
}

type PatchReportData struct {
	ToolVersion    string
	GeneratedAt    string
	GeneratedAtUTC string
	Hostname       string
	UserName       string
	Domain         string
	Elevated       bool
	PSVersion      string
	Source         string
	SearchError    string
	Searched       bool
	SearchSeconds  string
	SearchClass    string

	OSName         string
	OSCaption      string
	OSVersionFull  string
	BuildFull      string
	DisplayVersion string
	OSArch         string
	InstallDate    string
	Uptime         string

	LatestID      string
	LatestDate    string
	PatchAgeDays  int
	PatchAgeKnown bool
	PatchAgeClass string
	HotfixCount   int
	Hotfixes      []HotfixView

	MissingCount     int
	SecurityCount    int
	DriverCount      int
	FeatureCount     int
	DefinitionCount  int
	OtherCount       int
	RebootCount      int
	Missing          []PatchUpdateView
	MissingTruncated bool

	PendingReboot  bool
	PendingReasons []string

	StatusClass  string
	StatusTitle  string
	StatusDetail string

	Errors []string
}

func severityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 0
	case "important":
		return 1
	case "moderate":
		return 2
	case "low":
		return 3
	case "":
		return 5
	default:
		return 4
	}
}

func severityClass(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return "bad"
	case "important":
		return "warn"
	case "moderate", "low":
		return "info"
	default:
		return "muted"
	}
}

const (
	updateSecurity   = "security"
	updateDriver     = "driver"
	updateFeature    = "feature"
	updateDefinition = "definition"
	updateOther      = "other"
)

func classifyUpdate(u PatchUpdate) string {
	cats := strings.ToLower(strings.Join(u.Categories, " "))
	title := strings.ToLower(u.Title)
	switch {
	case strings.Contains(cats, "upgrades") ||
		strings.Contains(title, "windows 11, version") ||
		strings.Contains(title, "windows 10, version"):
		return updateFeature
	case strings.Contains(cats, "drivers") || strings.Contains(title, "driver update"):
		return updateDriver
	case strings.Contains(cats, "security updates") || strings.Contains(title, "security update"):
		return updateSecurity
	case strings.Contains(cats, "definition updates") || strings.Contains(cats, "definition update"):
		return updateDefinition
	}
	sev := strings.ToLower(strings.TrimSpace(u.Severity))
	if sev != "" && sev != "unspecified" {
		return updateSecurity
	}
	return updateOther
}

func isSecurityUpdate(u PatchUpdate) bool { return classifyUpdate(u) == updateSecurity }

func updateKindLabel(kind string) (string, string) {
	switch kind {
	case updateSecurity:
		return "Security", "bad"
	case updateDriver:
		return "Driver", "info"
	case updateFeature:
		return "Feature upgrade", "warn"
	case updateDefinition:
		return "Definition", "muted"
	default:
		return "Other", "muted"
	}
}

func kindRank(kind string) int {
	switch kind {
	case updateSecurity:
		return 0
	case updateDefinition:
		return 1
	case updateOther:
		return 2
	case updateDriver:
		return 3
	default:
		return 4
	}
}

func sortedPatchUpdates(updates []PatchUpdate) []PatchUpdate {
	out := append([]PatchUpdate(nil), updates...)
	sort.SliceStable(out, func(i, j int) bool {
		ki, kj := kindRank(classifyUpdate(out[i])), kindRank(classifyUpdate(out[j]))
		if ki != kj {
			return ki < kj
		}
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title)
	})
	return out
}

func formatSize(bytes int64) string {
	if bytes <= 0 {
		return "—"
	}
	mb := float64(bytes) / (1024 * 1024)
	if mb >= 1024 {
		return fmt.Sprintf("%.1f GB", mb/1024)
	}
	return fmt.Sprintf("%.1f MB", mb)
}

func buildPatchReport(raw *PatchData, duration time.Duration) *PatchReportData {
	now := time.Now()
	host := raw.System.ComputerName
	if host == "" {
		host = raw.Meta.Hostname
	}
	buildNum := atoiSafe(raw.System.Build)
	sys := raw.System.asSystemInfo()

	buildFull := dash(raw.System.Build)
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

	latestID, latestDate, patchAge, patchKnown := latestPatchInfo(raw.Installed.Hotfixes)
	patchClass := "muted"
	if patchKnown {
		switch {
		case patchAge <= 45:
			patchClass = "ok"
		case patchAge <= 90:
			patchClass = "warn"
		default:
			patchClass = "bad"
		}
	}

	// Installed hotfixes, newest first.
	hotfixes := append([]HotfixInfo(nil), raw.Installed.Hotfixes...)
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
	hotfixViews := make([]HotfixView, 0, len(hotfixes))
	for _, h := range hotfixes {
		installed := dash(h.InstalledOn)
		if t, ok := parseAnyTime(h.InstalledOn); ok {
			installed = t.Local().Format("02 Jan 2006")
		}
		hotfixViews = append(hotfixViews, HotfixView{
			ID:          dash(h.ID),
			Description: dash(h.Description),
			InstalledOn: installed,
			InstalledBy: dash(h.InstalledBy),
		})
	}

	// Missing updates: security first, then definition/other/driver/feature.
	missing := sortedPatchUpdates(raw.Missing.Updates)

	securityCount, driverCount, featureCount, definitionCount, otherCount, rebootCount := 0, 0, 0, 0, 0, 0
	missingViews := make([]PatchUpdateView, 0, len(missing))
	for _, u := range missing {
		kind := classifyUpdate(u)
		switch kind {
		case updateSecurity:
			securityCount++
		case updateDriver:
			driverCount++
		case updateFeature:
			featureCount++
		case updateDefinition:
			definitionCount++
		default:
			otherCount++
		}
		if u.RebootRequired {
			rebootCount++
		}
		kindLabel, kindClass := updateKindLabel(kind)
		published := dash(u.Published)
		if t, ok := parseAnyTime(u.Published); ok {
			published = t.Local().Format("02 Jan 2006")
		}
		missingViews = append(missingViews, PatchUpdateView{
			Title:      dash(u.Title),
			KB:         dash(u.KB),
			Severity:   dash(u.Severity),
			Kind:       kindLabel,
			KindClass:  kindClass,
			Categories: dash(strings.Join(u.Categories, " · ")),
			Size:       formatSize(u.SizeBytes),
			Reboot:     u.RebootRequired,
			Downloaded: u.Downloaded,
			Published:  published,
		})
	}

	count := raw.Missing.Count
	if count < len(missing) {
		count = len(missing)
	}

	// Overall status.
	statusTitle, statusDetail, statusClass := "", "", "muted"
	switch {
	case !raw.Missing.Searched:
		statusTitle = "ยังไม่ได้ตรวจสอบ Windows Update"
		statusDetail = "ไม่ได้เชื่อมต่อแหล่งอัปเดต"
		statusClass = "muted"
	case raw.Missing.Error != "":
		statusTitle = "ตรวจสอบ Windows Update ไม่สำเร็จ"
		statusDetail = raw.Missing.Error
		statusClass = "warn"
	case count == 0:
		statusTitle = "ไม่พบ patch ที่ค้างอยู่"
		statusDetail = fmt.Sprintf("แหล่งอัปเดต: %s · ใช้เวลา %.1f วินาที", raw.Missing.Source, raw.Missing.ElapsedSeconds)
		statusClass = "ok"
	default:
		statusTitle = fmt.Sprintf("พบ %d patch ที่ยังไม่ได้ติดตั้ง", count)
		statusDetail = fmt.Sprintf("security %d · driver %d · feature %d · definition %d · ต้องรีบูต %d · แหล่งอัปเดต: %s",
			securityCount, driverCount, featureCount, definitionCount, rebootCount, raw.Missing.Source)
		if securityCount > 0 {
			statusClass = "bad"
		} else {
			statusClass = "warn"
		}
	}

	searchSeconds := "—"
	if raw.Missing.ElapsedSeconds > 0 {
		searchSeconds = fmt.Sprintf("%.1f วินาที", raw.Missing.ElapsedSeconds)
	}

	return &PatchReportData{
		ToolVersion:    version,
		GeneratedAt:    now.Format("02 Jan 2006 15:04:05"),
		GeneratedAtUTC: now.UTC().Format(time.RFC3339),
		Hostname:       dash(host),
		UserName:       dash(raw.System.UserName),
		Domain:         dash(raw.System.Domain),
		Elevated:       raw.Meta.Elevated,
		PSVersion:      dash(raw.Meta.PSVersion),
		Source:         dash(raw.Missing.Source),
		SearchError:    raw.Missing.Error,
		Searched:       raw.Missing.Searched,
		SearchSeconds:  searchSeconds,
		SearchClass:    statusClass,

		OSName:         osDisplayName(sys, buildNum),
		OSCaption:      dash(raw.System.OSCaption),
		OSVersionFull:  dash(raw.System.OSVersion),
		BuildFull:      buildFull,
		DisplayVersion: dash(raw.System.DisplayVersion),
		OSArch:         dash(raw.System.OSArchitecture),
		InstallDate:    installDate,
		Uptime:         uptime,

		LatestID:      latestID,
		LatestDate:    latestDate,
		PatchAgeDays:  patchAge,
		PatchAgeKnown: patchKnown,
		PatchAgeClass: patchClass,
		HotfixCount:   len(raw.Installed.Hotfixes),
		Hotfixes:      hotfixViews,

		MissingCount:     count,
		SecurityCount:    securityCount,
		DriverCount:      driverCount,
		FeatureCount:     featureCount,
		DefinitionCount:  definitionCount,
		OtherCount:       otherCount,
		RebootCount:      rebootCount,
		Missing:          missingViews,
		MissingTruncated: raw.Missing.Truncated,

		PendingReboot:  raw.PendingReboot.Any(),
		PendingReasons: raw.PendingReboot.Reasons(),

		StatusClass:  statusClass,
		StatusTitle:  statusTitle,
		StatusDetail: statusDetail,

		Errors: raw.Meta.Errors,
	}
}

func renderPatchReport(data *PatchReportData, path string) error {
	tmpl, err := template.New("patch").Parse(patchTemplateSource)
	if err != nil {
		return fmt.Errorf("parse patch template: %w", err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return fmt.Errorf("render patch template: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// ---------------------------------------------------------------------------
// Patch check orchestration
// ---------------------------------------------------------------------------

type patchResult struct {
	Data       *PatchData
	ReportPath string
	JSONPath   string
	Duration   time.Duration
}

func collectPatch(ctx context.Context) (*PatchData, error) {
	data, err := runPowerShellJSON(ctx, patchCheckScript, "patchcheck", 6*time.Minute)
	if err != nil {
		return nil, err
	}
	var raw PatchData
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("อ่าน JSON จาก patch checker ไม่สำเร็จ: %w", err)
	}
	if raw.System.ComputerName == "" {
		raw.System.ComputerName = raw.Meta.Hostname
	}
	return &raw, nil
}

func performPatchCheck(outPath, jsonPath string) (*patchResult, error) {
	start := time.Now()
	raw, err := collectPatch(context.Background())
	if err != nil {
		return nil, err
	}
	duration := time.Since(start)

	if strings.TrimSpace(outPath) == "" {
		dir, err := reportsDir()
		if err != nil {
			return nil, err
		}
		outPath = filepath.Join(dir, patchReportBaseName(raw.System.ComputerName)+".html")
	} else {
		if !strings.HasSuffix(strings.ToLower(outPath), ".html") {
			outPath += ".html"
		}
		if abs, err := filepath.Abs(outPath); err == nil {
			outPath = abs
		}
	}
	basePath := strings.TrimSuffix(outPath, filepath.Ext(outPath))

	if strings.TrimSpace(jsonPath) == "" {
		jsonPath = basePath + ".json"
	} else {
		if !strings.HasSuffix(strings.ToLower(jsonPath), ".json") {
			jsonPath += ".json"
		}
		if abs, err := filepath.Abs(jsonPath); err == nil {
			jsonPath = abs
		}
	}

	view := buildPatchReport(raw, duration)
	if err := renderPatchReport(view, outPath); err != nil {
		return nil, fmt.Errorf("เขียนรายงาน patch HTML ไม่สำเร็จ: %w", err)
	}
	if content, err := os.ReadFile(outPath); err == nil {
		_ = os.WriteFile(filepath.Join(filepath.Dir(outPath), "latest-patch.html"), content, 0o644)
	}

	jsonBytes, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("สร้างข้อมูล JSON ไม่สำเร็จ: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(jsonPath), 0o755); err != nil {
		return nil, fmt.Errorf("สร้างโฟลเดอร์สำหรับ JSON ไม่สำเร็จ: %w", err)
	}
	if err := os.WriteFile(jsonPath, jsonBytes, 0o644); err != nil {
		return nil, fmt.Errorf("เขียนไฟล์ JSON ไม่สำเร็จ: %w", err)
	}
	_ = os.WriteFile(filepath.Join(filepath.Dir(jsonPath), "latest-patch.json"), jsonBytes, 0o644)

	return &patchResult{
		Data:       raw,
		ReportPath: outPath,
		JSONPath:   jsonPath,
		Duration:   duration,
	}, nil
}

func patchReportBaseName(host string) string {
	host = sanitizeFileName(host)
	if host == "" {
		host = "host"
	}
	return fmt.Sprintf("patch-report_%s_%s", host, time.Now().Format("20060102-150405"))
}
