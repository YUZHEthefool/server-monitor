package collector

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type SystemMetrics struct {
	Timestamp      time.Time
	MemoryTotal    uint64
	MemoryFree     uint64
	MemoryUsed     uint64
	MemoryPercent  float64
	LoadAvg1       float64
	LoadAvg5       float64
	LoadAvg15      float64
	OpenFiles      int
	MaxOpenFiles   int
	FileDescPct    float64
	ConnectionsTotal int
}

type SystemCollector struct {
	procPath string
}

func NewSystemCollector() *SystemCollector {
	return &SystemCollector{
		procPath: "/proc",
	}
}

func (c *SystemCollector) SetProcPath(path string) {
	c.procPath = path
}

func (c *SystemCollector) Collect() *SystemMetrics {
	metrics := &SystemMetrics{
		Timestamp: time.Now(),
	}

	c.collectMemory(metrics)
	c.collectLoadAvg(metrics)
	c.collectFileDescriptors(metrics)
	c.collectConnections(metrics)

	return metrics
}

func (c *SystemCollector) collectMemory(metrics *SystemMetrics) {
	file, err := os.Open(c.procPath + "/meminfo")
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		value, _ := strconv.ParseUint(fields[1], 10, 64)
		value *= 1024 // Convert from KB to bytes

		switch fields[0] {
		case "MemTotal:":
			metrics.MemoryTotal = value
		case "MemFree:":
			metrics.MemoryFree = value
		case "MemAvailable:":
			// Use available memory if present (more accurate)
			if value > 0 {
				metrics.MemoryFree = value
			}
		}
	}

	if metrics.MemoryTotal > 0 {
		metrics.MemoryUsed = metrics.MemoryTotal - metrics.MemoryFree
		metrics.MemoryPercent = float64(metrics.MemoryUsed) / float64(metrics.MemoryTotal) * 100
	}
}

func (c *SystemCollector) collectLoadAvg(metrics *SystemMetrics) {
	data, err := os.ReadFile(c.procPath + "/loadavg")
	if err != nil {
		return
	}

	fields := strings.Fields(string(data))
	if len(fields) >= 3 {
		metrics.LoadAvg1, _ = strconv.ParseFloat(fields[0], 64)
		metrics.LoadAvg5, _ = strconv.ParseFloat(fields[1], 64)
		metrics.LoadAvg15, _ = strconv.ParseFloat(fields[2], 64)
	}
}

func (c *SystemCollector) collectFileDescriptors(metrics *SystemMetrics) {
	// Read system-wide file descriptor info
	data, err := os.ReadFile(c.procPath + "/sys/fs/file-nr")
	if err != nil {
		return
	}

	fields := strings.Fields(string(data))
	if len(fields) >= 3 {
		metrics.OpenFiles, _ = strconv.Atoi(fields[0])
		metrics.MaxOpenFiles, _ = strconv.Atoi(fields[2])

		if metrics.MaxOpenFiles > 0 {
			metrics.FileDescPct = float64(metrics.OpenFiles) / float64(metrics.MaxOpenFiles) * 100
		}
	}
}

func (c *SystemCollector) collectConnections(metrics *SystemMetrics) {
	// Count total TCP connections
	tcp4 := countLines(c.procPath + "/net/tcp")
	tcp6 := countLines(c.procPath + "/net/tcp6")
	metrics.ConnectionsTotal = tcp4 + tcp6 - 2 // Subtract header lines
}

func countLines(filepath string) int {
	file, err := os.Open(filepath)
	if err != nil {
		return 0
	}
	defer file.Close()

	count := 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		count++
	}
	return count
}

// NetworkMetrics for connectivity testing
type NetworkMetrics struct {
	Timestamp           time.Time
	CloudflareReachable bool
	PingLatencyMs       float64
	MTUSize             int
}

type NetworkCollector struct{}

func NewNetworkCollector() *NetworkCollector {
	return &NetworkCollector{}
}

func (c *NetworkCollector) Collect() *NetworkMetrics {
	metrics := &NetworkMetrics{
		Timestamp: time.Now(),
	}

	// Test connectivity to Cloudflare
	metrics.CloudflareReachable = c.testCloudflareConnectivity()

	return metrics
}

func (c *NetworkCollector) testCloudflareConnectivity() bool {
	// Try to connect to Cloudflare's IP (1.1.1.1)
	cmd := exec.Command("timeout", "5", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "https://1.1.1.1")
	output, err := cmd.Output()
	if err != nil {
		return false
	}

	return strings.TrimSpace(string(output)) == "200"
}
