package detector

import (
	"fmt"
	"sync"
	"time"

	"server-monitor/internal/collector"
)

type Metrics struct {
	Timestamp            time.Time
	TCPMetrics           *collector.TCPMetrics
	ProxyMetrics         *collector.ProxyMetrics
	SystemMetrics        *collector.SystemMetrics
	HandshakeSuccessRate float64
	LogStaleSeconds      int
	RetransmitRate       float64
	ErrorCount           int
}

type Anomaly struct {
	Type        string
	Severity    string // "warning", "critical"
	Description string
	Value       interface{}
	Threshold   interface{}
}

type Detector struct {
	mu sync.Mutex

	// Thresholds
	tcpSuccessThreshold float64
	logStaleSeconds     int
	alertCooldown       time.Duration

	// State for cooldown
	lastAlertTime time.Time
}

func New(tcpThreshold float64, logStaleSeconds int, cooldown time.Duration) *Detector {
	return &Detector{
		tcpSuccessThreshold: tcpThreshold,
		logStaleSeconds:     logStaleSeconds,
		alertCooldown:       cooldown,
	}
}

func (d *Detector) Detect(metrics *Metrics) []Anomaly {
	d.mu.Lock()
	defer d.mu.Unlock()

	var anomalies []Anomaly

	// Check cooldown
	if time.Since(d.lastAlertTime) < d.alertCooldown {
		return nil
	}

	// Check TCP handshake success rate
	if metrics.TCPMetrics != nil && metrics.TCPMetrics.HandshakeSuccessRate < d.tcpSuccessThreshold {
		anomalies = append(anomalies, Anomaly{
			Type:     "tcp_handshake_failure",
			Severity: d.getSeverity(metrics.TCPMetrics.HandshakeSuccessRate, d.tcpSuccessThreshold),
			Description: fmt.Sprintf("TCP 握手成功率过低: %.1f%% (阈值: %.1f%%)",
				metrics.TCPMetrics.HandshakeSuccessRate*100, d.tcpSuccessThreshold*100),
			Value:     metrics.TCPMetrics.HandshakeSuccessRate,
			Threshold: d.tcpSuccessThreshold,
		})
	}

	// Check log staleness (critical indicator from previous troubleshooting)
	if metrics.ProxyMetrics != nil && metrics.ProxyMetrics.LogStaleSeconds > d.logStaleSeconds {
		severity := "warning"
		if metrics.ProxyMetrics.LogStaleSeconds > d.logStaleSeconds*2 {
			severity = "critical"
		}
		anomalies = append(anomalies, Anomaly{
			Type:     "log_stale",
			Severity: severity,
			Description: fmt.Sprintf("%s 日志超过 %d 秒无更新 (阈值: %d 秒)",
				metrics.ProxyMetrics.ProxyType, metrics.ProxyMetrics.LogStaleSeconds, d.logStaleSeconds),
			Value:     metrics.ProxyMetrics.LogStaleSeconds,
			Threshold: d.logStaleSeconds,
		})
	}

	// Check high retransmit rate
	if metrics.TCPMetrics != nil && metrics.TCPMetrics.RetransmitRate > 100 {
		severity := "warning"
		if metrics.TCPMetrics.RetransmitRate > 500 {
			severity = "critical"
		}
		anomalies = append(anomalies, Anomaly{
			Type:     "high_retransmit",
			Severity: severity,
			Description: fmt.Sprintf("TCP 重传率过高: %.0f 次/分钟",
				metrics.TCPMetrics.RetransmitRate),
			Value:     metrics.TCPMetrics.RetransmitRate,
			Threshold: 100,
		})
	}

	// Check SYN_RECV accumulation (indicates incomplete handshakes)
	if metrics.TCPMetrics != nil && metrics.TCPMetrics.SynRecv > 50 {
		severity := "warning"
		if metrics.TCPMetrics.SynRecv > 200 {
			severity = "critical"
		}
		anomalies = append(anomalies, Anomaly{
			Type:     "syn_recv_accumulation",
			Severity: severity,
			Description: fmt.Sprintf("SYN_RECV 连接堆积: %d (可能是 SYN-ACK 包被丢弃)",
				metrics.TCPMetrics.SynRecv),
			Value:     metrics.TCPMetrics.SynRecv,
			Threshold: 50,
		})
	}

	// Check proxy process status
	if metrics.ProxyMetrics != nil && !metrics.ProxyMetrics.ProcessAlive {
		anomalies = append(anomalies, Anomaly{
			Type:        "proxy_down",
			Severity:    "critical",
			Description: fmt.Sprintf("%s 进程未运行", metrics.ProxyMetrics.ProxyType),
			Value:       false,
			Threshold:   true,
		})
	}

	// Check 443 port listening
	if metrics.ProxyMetrics != nil && !metrics.ProxyMetrics.ListeningOn443 {
		anomalies = append(anomalies, Anomaly{
			Type:        "port_not_listening",
			Severity:    "critical",
			Description: "443 端口未监听",
			Value:       false,
			Threshold:   true,
		})
	}

	// Check high error count in logs
	if metrics.ProxyMetrics != nil && metrics.ProxyMetrics.ErrorCount > 10 {
		severity := "warning"
		if metrics.ProxyMetrics.ErrorCount > 50 {
			severity = "critical"
		}
		anomalies = append(anomalies, Anomaly{
			Type:     "high_error_count",
			Severity: severity,
			Description: fmt.Sprintf("日志中检测到 %d 个错误",
				metrics.ProxyMetrics.ErrorCount),
			Value:     metrics.ProxyMetrics.ErrorCount,
			Threshold: 10,
		})
	}

	// Check system resources
	if metrics.SystemMetrics != nil {
		// High memory usage
		if metrics.SystemMetrics.MemoryPercent > 90 {
			anomalies = append(anomalies, Anomaly{
				Type:     "high_memory",
				Severity: "warning",
				Description: fmt.Sprintf("内存使用率过高: %.1f%%",
					metrics.SystemMetrics.MemoryPercent),
				Value:     metrics.SystemMetrics.MemoryPercent,
				Threshold: 90,
			})
		}

		// High file descriptor usage
		if metrics.SystemMetrics.FileDescPct > 80 {
			severity := "warning"
			if metrics.SystemMetrics.FileDescPct > 95 {
				severity = "critical"
			}
			anomalies = append(anomalies, Anomaly{
				Type:     "high_file_descriptors",
				Severity: severity,
				Description: fmt.Sprintf("文件描述符使用率过高: %.1f%% (%d/%d)",
					metrics.SystemMetrics.FileDescPct,
					metrics.SystemMetrics.OpenFiles,
					metrics.SystemMetrics.MaxOpenFiles),
				Value:     metrics.SystemMetrics.FileDescPct,
				Threshold: 80,
			})
		}
	}

	// Update last alert time if we have anomalies
	if len(anomalies) > 0 {
		d.lastAlertTime = time.Now()
	}

	return anomalies
}

func (d *Detector) getSeverity(value, threshold float64) string {
	ratio := value / threshold
	if ratio < 0.5 {
		return "critical"
	}
	return "warning"
}

// GetStatus returns the current health status
func (d *Detector) GetStatus(metrics *Metrics) string {
	anomalies := d.Detect(metrics)

	hasCritical := false
	hasWarning := false

	for _, a := range anomalies {
		if a.Severity == "critical" {
			hasCritical = true
		} else if a.Severity == "warning" {
			hasWarning = true
		}
	}

	if hasCritical {
		return "critical"
	}
	if hasWarning {
		return "warning"
	}
	return "healthy"
}
