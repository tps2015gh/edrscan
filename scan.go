package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

//go:embed scripts/collect.ps1
var collectScript string

type scanResult struct {
	Raw        *RawData
	Products   []Product
	ReportPath string
	JSONPath   string
	Duration   time.Duration
}

func findPowerShell() (string, error) {
	for _, name := range []string{"powershell.exe", "pwsh.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	if root := os.Getenv("SystemRoot"); root != "" {
		p := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("ไม่พบ PowerShell (powershell.exe หรือ pwsh.exe) ในเครื่องนี้")
}

// runPowerShellJSON writes an embedded script to a temp folder, runs it with
// PowerShell and returns the JSON file it produced.
func runPowerShellJSON(ctx context.Context, script, label string, timeout time.Duration) ([]byte, error) {
	ps, err := findPowerShell()
	if err != nil {
		return nil, err
	}

	tmp, err := os.MkdirTemp("", "edrscan-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	scriptPath := filepath.Join(tmp, label+".ps1")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		return nil, err
	}
	jsonPath := filepath.Join(tmp, label+".json")

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, ps,
		"-NoLogo", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass",
		"-File", scriptPath, "-OutFile", jsonPath,
	)
	cmd.SysProcAttr = procAttr()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()

	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("%s ใช้เวลานานเกิน %s (timeout)", label, timeout)
	}

	data, readErr := os.ReadFile(jsonPath)
	if readErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		if msg == "" {
			msg = "ไม่พบไฟล์ผลลัพธ์จาก " + label
		}
		return nil, fmt.Errorf("%s ล้มเหลว: %s", label, truncateText(msg, 700))
	}

	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	if len(data) == 0 {
		return nil, fmt.Errorf("%s ส่งข้อมูลว่างกลับมา", label)
	}
	return data, nil
}

// collect runs the embedded read-only security collector and parses its JSON.
func collect(ctx context.Context) (*RawData, error) {
	data, err := runPowerShellJSON(ctx, collectScript, "collector", 5*time.Minute)
	if err != nil {
		return nil, err
	}

	var raw RawData
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("อ่าน JSON จาก collector ไม่สำเร็จ: %w", err)
	}
	if raw.System.ComputerName == "" {
		raw.System.ComputerName = raw.Meta.Hostname
	}
	return &raw, nil
}

func appDir() string {
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return filepath.Dir(exe)
}

func reportsDir() (string, error) {
	primary := filepath.Join(appDir(), "reports")
	if err := os.MkdirAll(primary, 0o755); err == nil {
		probe := filepath.Join(primary, ".write-test")
		if err := os.WriteFile(probe, []byte("ok"), 0o644); err == nil {
			_ = os.Remove(probe)
			return primary, nil
		}
	}
	fallback := filepath.Join(os.TempDir(), "EDR-Reports")
	if err := os.MkdirAll(fallback, 0o755); err != nil {
		return "", fmt.Errorf("สร้างโฟลเดอร์รายงานไม่สำเร็จ: %w", err)
	}
	return fallback, nil
}

func reportBaseName(host string) string {
	host = sanitizeFileName(host)
	if host == "" {
		host = "host"
	}
	return fmt.Sprintf("edr-report_%s_%s", host, time.Now().Format("20060102-150405"))
}

func sanitizeFileName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

func performScan(outPath, jsonPath string) (*scanResult, error) {
	start := time.Now()
	raw, err := collect(context.Background())
	if err != nil {
		return nil, err
	}
	products := classify(raw)
	duration := time.Since(start)

	if strings.TrimSpace(outPath) == "" {
		dir, err := reportsDir()
		if err != nil {
			return nil, err
		}
		outPath = filepath.Join(dir, reportBaseName(raw.System.ComputerName)+".html")
	} else {
		if !strings.HasSuffix(strings.ToLower(outPath), ".html") {
			outPath += ".html"
		}
		if abs, err := filepath.Abs(outPath); err == nil {
			outPath = abs
		}
	}
	basePath := strings.TrimSuffix(outPath, filepath.Ext(outPath))

	// JSON always accompanies the HTML report. Without an explicit -json path
	// it uses the same machine/date/time base name as the HTML file.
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

	data := buildReport(raw, products, duration)
	if err := renderReport(data, outPath); err != nil {
		return nil, fmt.Errorf("เขียนรายงาน HTML ไม่สำเร็จ: %w", err)
	}

	// Keep stable "latest" copies next to the report for quick access.
	if content, err := os.ReadFile(outPath); err == nil {
		_ = os.WriteFile(filepath.Join(filepath.Dir(outPath), "latest.html"), content, 0o644)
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
	_ = os.WriteFile(filepath.Join(filepath.Dir(jsonPath), "latest.json"), jsonBytes, 0o644)

	return &scanResult{
		Raw:        raw,
		Products:   products,
		ReportPath: outPath,
		JSONPath:   jsonPath,
		Duration:   duration,
	}, nil
}

func findLatestReport() (string, error) {
	dir, err := reportsDir()
	if err != nil {
		return "", err
	}
	latest := filepath.Join(dir, "latest.html")
	if _, err := os.Stat(latest); err == nil {
		return latest, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var best string
	var bestTime time.Time
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".html") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if best == "" || info.ModTime().After(bestTime) {
			best = filepath.Join(dir, e.Name())
			bestTime = info.ModTime()
		}
	}
	if best == "" {
		return "", fmt.Errorf("ยังไม่มีรายงาน — กรุณาสแกนก่อน (เมนู 1)")
	}
	return best, nil
}

func openPath(path string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("ไม่พบไฟล์: %s", path)
	}
	cmd := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", path)
	cmd.SysProcAttr = procAttr()
	if err := cmd.Start(); err != nil {
		fallback := exec.Command("explorer.exe", path)
		fallback.SysProcAttr = procAttr()
		if err2 := fallback.Start(); err2 != nil {
			return fmt.Errorf("เปิดไฟล์ไม่สำเร็จ: %w", err)
		}
	}
	return nil
}

func openQuickstart() error {
	next := filepath.Join(appDir(), "quickstart.html")
	if _, err := os.Stat(next); err != nil {
		dir, derr := reportsDir()
		if derr != nil {
			return derr
		}
		next = filepath.Join(dir, "quickstart.html")
		if werr := os.WriteFile(next, quickstartHTML, 0o644); werr != nil {
			return fmt.Errorf("เขียน quickstart.html ไม่สำเร็จ: %w", werr)
		}
	}
	return openPath(next)
}

func truncateText(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}
