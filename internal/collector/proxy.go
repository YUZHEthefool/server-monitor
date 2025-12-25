package collector

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type ProxyMetrics struct {
	Timestamp       time.Time
	ProxyType       string // "nginx" or "caddy"
	ProcessAlive    bool
	ListeningOn443  bool
	AccessLogPath   string
	ErrorLogPath    string
	LogLastModified time.Time
	LogStaleSeconds int
	ErrorCount      int
	RecentErrors    []string
}

type ProxyCollector struct {
	proxyType string
	logPath   string

	// Error patterns for different proxy types
	caddyErrorPatterns []string
	nginxErrorPatterns []string
}

func NewProxyCollector(proxyType, logPath string) *ProxyCollector {
	return &ProxyCollector{
		proxyType: strings.ToLower(proxyType),
		logPath:   logPath,
		caddyErrorPatterns: []string{
			"context canceled",
			"connection reset by peer",
			"unexpected EOF",
			"aborting with incomplete response",
			"failed to set read deadline",
			"use of closed network connection",
		},
		nginxErrorPatterns: []string{
			"upstream timed out",
			"connection refused",
			"no live upstreams",
			"upstream prematurely closed",
			"recv() failed",
			"connect() failed",
			"client disconnected",
		},
	}
}

func (c *ProxyCollector) Collect() *ProxyMetrics {
	metrics := &ProxyMetrics{
		Timestamp: time.Now(),
		ProxyType: c.proxyType,
	}

	// Check if process is alive
	metrics.ProcessAlive = c.checkProcessAlive()

	// Check if listening on port 443
	metrics.ListeningOn443 = c.checkListeningPort(443)

	// Check log file status
	c.checkLogStatus(metrics)

	// Scan for recent errors
	c.scanRecentErrors(metrics)

	return metrics
}

func (c *ProxyCollector) checkProcessAlive() bool {
	// First try to check via /host/proc (for containerized environments)
	// This works when /proc is mounted from host as /host/proc
	if alive := c.checkProcessViaHostProc(); alive {
		return true
	}

	// Fallback to pgrep (for non-containerized environments)
	var cmd *exec.Cmd

	switch c.proxyType {
	case "nginx":
		cmd = exec.Command("pgrep", "-x", "nginx")
	case "caddy":
		cmd = exec.Command("pgrep", "-x", "caddy")
	default:
		// Try both
		if err := exec.Command("pgrep", "-x", "nginx").Run(); err == nil {
			return true
		}
		cmd = exec.Command("pgrep", "-x", "caddy")
	}

	return cmd.Run() == nil
}

// checkProcessViaHostProc scans /host/proc to find process by name
// This is used when running in a container with host's /proc mounted
func (c *ProxyCollector) checkProcessViaHostProc() bool {
	hostProcPath := "/host/proc"

	// Check if /host/proc exists
	if _, err := os.Stat(hostProcPath); os.IsNotExist(err) {
		return false
	}

	// Read all directories in /host/proc
	entries, err := os.ReadDir(hostProcPath)
	if err != nil {
		return false
	}

	targetProcess := c.proxyType
	if targetProcess == "" {
		targetProcess = "nginx" // default
	}

	for _, entry := range entries {
		// Only check numeric directories (PIDs)
		if !entry.IsDir() {
			continue
		}
		pid := entry.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}

		// Read cmdline to check process name
		cmdlinePath := filepath.Join(hostProcPath, pid, "cmdline")
		data, err := os.ReadFile(cmdlinePath)
		if err != nil {
			continue
		}

		cmdline := string(data)
		// Check if this is our target process
		if strings.Contains(cmdline, targetProcess) {
			return true
		}
	}

	// If specific type not found, try the other one
	if targetProcess == "nginx" {
		targetProcess = "caddy"
	} else if targetProcess == "caddy" {
		targetProcess = "nginx"
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid := entry.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}

		cmdlinePath := filepath.Join(hostProcPath, pid, "cmdline")
		data, err := os.ReadFile(cmdlinePath)
		if err != nil {
			continue
		}

		if strings.Contains(string(data), targetProcess) {
			return true
		}
	}

	return false
}

func (c *ProxyCollector) checkListeningPort(port int) bool {
	// Use ss command to check if port is being listened on
	cmd := exec.Command("ss", "-tlnp")
	output, err := cmd.Output()
	if err != nil {
		return false
	}

	// Look for :443 or *:443 in the output
	return strings.Contains(string(output), ":443 ") ||
	       strings.Contains(string(output), ":443\t")
}

func (c *ProxyCollector) checkLogStatus(metrics *ProxyMetrics) {
	// Determine access log path
	accessLogPath := c.findAccessLog()
	metrics.AccessLogPath = accessLogPath

	// Determine error log path
	errorLogPath := c.findErrorLog()
	metrics.ErrorLogPath = errorLogPath

	if accessLogPath == "" {
		metrics.LogStaleSeconds = -1 // Unknown
		return
	}

	// Check last modification time
	info, err := os.Stat(accessLogPath)
	if err != nil {
		metrics.LogStaleSeconds = -1
		return
	}

	metrics.LogLastModified = info.ModTime()
	metrics.LogStaleSeconds = int(time.Since(info.ModTime()).Seconds())
}

func (c *ProxyCollector) findAccessLog() string {
	// If logPath is a file (not a directory), use it directly
	if info, err := os.Stat(c.logPath); err == nil && !info.IsDir() {
		// logPath is a file, check if it looks like an access log
		if strings.Contains(c.logPath, "access") || !strings.Contains(c.logPath, "error") {
			return c.logPath
		}
	}

	// Common access log locations
	candidates := []string{
		filepath.Join(c.logPath, "access.log"),
		filepath.Join(c.logPath, "access.json"),
		filepath.Join(c.logPath, "default.log"),
	}

	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	// Try to find any access*.log file in the log directory
	matches, _ := filepath.Glob(filepath.Join(c.logPath, "*access*.log"))
	if len(matches) > 0 {
		return matches[0]
	}

	// Fallback: any .log file that's not an error log
	matches, _ = filepath.Glob(filepath.Join(c.logPath, "*.log"))
	for _, match := range matches {
		if !strings.Contains(match, "error") {
			return match
		}
	}

	return ""
}

func (c *ProxyCollector) findErrorLog() string {
	// If logPath is a file (not a directory), check if it's an error log
	if info, err := os.Stat(c.logPath); err == nil && !info.IsDir() {
		// logPath is a file, check if it looks like an error log
		if strings.Contains(c.logPath, "error") {
			return c.logPath
		}
	}

	// Common error log locations
	candidates := []string{
		filepath.Join(c.logPath, "error.log"),
		filepath.Join(c.logPath, "errors.log"),
	}

	for _, path := range candidates {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	// Try to find any *error*.log file in the log directory
	matches, _ := filepath.Glob(filepath.Join(c.logPath, "*error*.log"))
	if len(matches) > 0 {
		return matches[0]
	}

	return ""
}

func (c *ProxyCollector) scanRecentErrors(metrics *ProxyMetrics) {
	// Scan access log for errors (Caddy logs errors to access log in JSON format)
	if metrics.AccessLogPath != "" {
		c.scanLogFile(metrics.AccessLogPath, metrics)
	}

	// Scan error log
	if metrics.ErrorLogPath != "" {
		c.scanLogFile(metrics.ErrorLogPath, metrics)
	}
}

func (c *ProxyCollector) scanLogFile(logPath string, metrics *ProxyMetrics) {
	file, err := os.Open(logPath)
	if err != nil {
		return
	}
	defer file.Close()

	// Get file size and seek to last 100KB
	info, err := file.Stat()
	if err != nil {
		return
	}

	startPos := int64(0)
	if info.Size() > 102400 {
		startPos = info.Size() - 102400
	}
	file.Seek(startPos, 0)

	// Get error patterns based on proxy type
	var patterns []string
	switch c.proxyType {
	case "caddy":
		patterns = c.caddyErrorPatterns
	case "nginx":
		patterns = c.nginxErrorPatterns
	default:
		patterns = append(c.caddyErrorPatterns, c.nginxErrorPatterns...)
	}

	// Build regex pattern
	patternStr := "(?i)(" + strings.Join(patterns, "|") + ")"
	re := regexp.MustCompile(patternStr)

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024) // 1MB buffer

	lineCount := 0
	oneMinuteAgo := time.Now().Add(-1 * time.Minute)

	for scanner.Scan() {
		line := scanner.Text()
		lineCount++

		// Skip if line doesn't contain timestamp from last minute
		// This is a simple heuristic - proper implementation would parse timestamps

		if re.MatchString(line) {
			metrics.ErrorCount++
			// Keep last 10 errors
			if len(metrics.RecentErrors) < 10 {
				// Truncate long lines
				if len(line) > 200 {
					line = line[:200] + "..."
				}
				metrics.RecentErrors = append(metrics.RecentErrors, line)
			}
		}
	}

	// Estimate if errors are from recent time window
	// If we scanned the last 100KB and found errors, they're likely recent
	_ = oneMinuteAgo // TODO: Implement proper timestamp parsing
}

// GetRecentLogLines returns the last N lines from the access log
func (c *ProxyCollector) GetRecentLogLines(n int) ([]string, error) {
	accessLogPath := c.findAccessLog()
	if accessLogPath == "" {
		return nil, nil
	}

	return readLastLines(accessLogPath, n)
}

// GetRecentErrorLines returns the last N lines from the error log
func (c *ProxyCollector) GetRecentErrorLines(n int) ([]string, error) {
	errorLogPath := c.findErrorLog()
	if errorLogPath == "" {
		return nil, nil
	}

	return readLastLines(errorLogPath, n)
}

func readLastLines(filepath string, n int) ([]string, error) {
	file, err := os.Open(filepath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	// Get file size
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	// Seek to approximate position (assume ~200 bytes per line)
	estimatedPos := info.Size() - int64(n*200)
	if estimatedPos < 0 {
		estimatedPos = 0
	}
	file.Seek(estimatedPos, 0)

	var lines []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}

	// Return last n lines
	if len(lines) > n {
		return lines[len(lines)-n:], nil
	}
	return lines, nil
}
