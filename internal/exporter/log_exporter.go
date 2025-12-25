package exporter

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"server-monitor/internal/detector"
)

type Exporter struct {
	exportDir    string
	proxyLogPath string
}

func New(exportDir, proxyLogPath string) *Exporter {
	return &Exporter{
		exportDir:    exportDir,
		proxyLogPath: proxyLogPath,
	}
}

func (e *Exporter) Export(metrics *detector.Metrics) (string, error) {
	// Create timestamped directory
	timestamp := time.Now().Format("2006-01-02_150405")
	exportPath := filepath.Join(e.exportDir, timestamp)

	if err := os.MkdirAll(exportPath, 0755); err != nil {
		return "", fmt.Errorf("failed to create export directory: %v", err)
	}

	// Export metrics snapshot
	if err := e.exportMetrics(exportPath, metrics); err != nil {
		fmt.Printf("Warning: failed to export metrics: %v\n", err)
	}

	// Export connection states
	if err := e.exportConnections(exportPath); err != nil {
		fmt.Printf("Warning: failed to export connections: %v\n", err)
	}

	// Export TCP statistics
	if err := e.exportTCPStats(exportPath); err != nil {
		fmt.Printf("Warning: failed to export TCP stats: %v\n", err)
	}

	// Export proxy access log (last 1000 lines)
	if err := e.exportProxyLog(exportPath, "access.log", 1000); err != nil {
		fmt.Printf("Warning: failed to export access log: %v\n", err)
	}

	// Export proxy error log (last 1000 lines)
	if err := e.exportProxyLog(exportPath, "error.log", 1000); err != nil {
		fmt.Printf("Warning: failed to export error log: %v\n", err)
	}

	// Export dmesg (last 100 lines)
	if err := e.exportDmesg(exportPath); err != nil {
		fmt.Printf("Warning: failed to export dmesg: %v\n", err)
	}

	// Start tcpdump capture (2 minutes, background)
	go e.captureTcpdump(exportPath)

	return exportPath, nil
}

func (e *Exporter) exportMetrics(exportPath string, metrics *detector.Metrics) error {
	data, err := json.MarshalIndent(metrics, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(exportPath, "metrics.json"), data, 0644)
}

func (e *Exporter) exportConnections(exportPath string) error {
	// Run ss command to get connection states
	cmd := exec.Command("ss", "-tan")
	output, err := cmd.Output()
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(exportPath, "connections.txt"), output, 0644)
}

func (e *Exporter) exportTCPStats(exportPath string) error {
	// Read /proc/net/snmp
	data, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(exportPath, "tcp_stats.txt"), data, 0644)
}

func (e *Exporter) exportProxyLog(exportPath, logName string, lines int) error {
	srcPath := filepath.Join(e.proxyLogPath, logName)
	dstPath := filepath.Join(exportPath, logName)

	// Check if source exists
	if _, err := os.Stat(srcPath); os.IsNotExist(err) {
		// Try alternative names
		alternatives := []string{
			filepath.Join(e.proxyLogPath, "access.json"),
			filepath.Join(e.proxyLogPath, "default.log"),
		}
		found := false
		for _, alt := range alternatives {
			if _, err := os.Stat(alt); err == nil {
				srcPath = alt
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("log file not found: %s", srcPath)
		}
	}

	// Use tail command to get last N lines
	cmd := exec.Command("tail", "-n", fmt.Sprintf("%d", lines), srcPath)
	output, err := cmd.Output()
	if err != nil {
		// Fallback: try to read the file directly
		return copyLastLines(srcPath, dstPath, lines)
	}

	return os.WriteFile(dstPath, output, 0644)
}

func copyLastLines(src, dst string, n int) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer srcFile.Close()

	// Get file size
	info, err := srcFile.Stat()
	if err != nil {
		return err
	}

	// Estimate position (assume ~200 bytes per line)
	pos := info.Size() - int64(n*200)
	if pos < 0 {
		pos = 0
	}
	srcFile.Seek(pos, 0)

	dstFile, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer dstFile.Close()

	_, err = io.Copy(dstFile, srcFile)
	return err
}

func (e *Exporter) exportDmesg(exportPath string) error {
	cmd := exec.Command("dmesg", "--time-format=iso")
	output, err := cmd.Output()
	if err != nil {
		// Try without time format option
		cmd = exec.Command("dmesg")
		output, err = cmd.Output()
		if err != nil {
			return err
		}
	}

	// Get last 100 lines
	lines := splitLines(string(output))
	if len(lines) > 100 {
		lines = lines[len(lines)-100:]
	}

	content := ""
	for _, line := range lines {
		content += line + "\n"
	}

	return os.WriteFile(filepath.Join(exportPath, "dmesg.txt"), []byte(content), 0644)
}

func (e *Exporter) captureTcpdump(exportPath string) {
	pcapPath := filepath.Join(exportPath, "tcpdump.pcap")

	// Capture for 2 minutes
	cmd := exec.Command("timeout", "120",
		"tcpdump", "-i", "any", "-w", pcapPath,
		"port", "443", "-s", "0", "-c", "10000")

	if err := cmd.Run(); err != nil {
		fmt.Printf("tcpdump capture finished or error: %v\n", err)
	}
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

// ListExports returns all export directories
func (e *Exporter) ListExports() ([]ExportInfo, error) {
	entries, err := os.ReadDir(e.exportDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var exports []ExportInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			continue
		}

		exports = append(exports, ExportInfo{
			Name:      entry.Name(),
			Path:      filepath.Join(e.exportDir, entry.Name()),
			Timestamp: info.ModTime(),
		})
	}

	return exports, nil
}

type ExportInfo struct {
	Name      string
	Path      string
	Timestamp time.Time
}

// CleanOldExports removes exports older than the specified duration
func (e *Exporter) CleanOldExports(maxAge time.Duration) error {
	exports, err := e.ListExports()
	if err != nil {
		return err
	}

	cutoff := time.Now().Add(-maxAge)
	for _, export := range exports {
		if export.Timestamp.Before(cutoff) {
			if err := os.RemoveAll(export.Path); err != nil {
				fmt.Printf("Warning: failed to remove old export %s: %v\n", export.Path, err)
			}
		}
	}

	return nil
}
