package alerter

import (
	"fmt"
	"time"

	"server-monitor/internal/detector"
)

type Alert struct {
	ID         int64
	Timestamp  time.Time
	Anomalies  []detector.Anomaly
	Metrics    *detector.Metrics
	AIAnalysis string
	ExportPath string
}

type Alerter interface {
	Name() string
	Send(alert *Alert) error
}

// FormatAlert creates a formatted alert message
func FormatAlert(alert *Alert) string {
	msg := "🚨 服务器异常告警\n\n"

	// Add timestamp
	msg += "⏰ 时间: " + alert.Timestamp.Format("2006-01-02 15:04:05") + "\n\n"

	// Add anomalies
	msg += "📊 异常指标:\n"
	for _, a := range alert.Anomalies {
		icon := "⚠️"
		if a.Severity == "critical" {
			icon = "🔴"
		}
		msg += icon + " " + a.Description + "\n"
	}
	msg += "\n"

	// Add metrics summary if available
	if alert.Metrics != nil {
		msg += "📈 关键指标:\n"
		if alert.Metrics.TCPMetrics != nil {
			msg += "  • TCP 握手成功率: " + formatPercent(alert.Metrics.TCPMetrics.HandshakeSuccessRate*100) + "\n"
			msg += "  • TCP 重传率: " + formatFloat(alert.Metrics.TCPMetrics.RetransmitRate) + " 次/分钟\n"
			msg += "  • SYN_RECV 连接: " + formatInt(alert.Metrics.TCPMetrics.SynRecv) + "\n"
			msg += "  • ESTABLISHED 连接: " + formatInt(alert.Metrics.TCPMetrics.Established) + "\n"
		}
		if alert.Metrics.ProxyMetrics != nil {
			msg += "  • " + alert.Metrics.ProxyMetrics.ProxyType + " 日志更新: " +
				formatInt(alert.Metrics.ProxyMetrics.LogStaleSeconds) + " 秒前\n"
			msg += "  • 进程状态: " + formatBool(alert.Metrics.ProxyMetrics.ProcessAlive) + "\n"
			msg += "  • 443端口: " + formatBool(alert.Metrics.ProxyMetrics.ListeningOn443) + "\n"
		}
		msg += "\n"
	}

	// Add AI analysis if available
	if alert.AIAnalysis != "" {
		msg += "🤖 AI 分析:\n"
		// Truncate if too long
		analysis := alert.AIAnalysis
		if len(analysis) > 500 {
			analysis = analysis[:500] + "..."
		}
		msg += analysis + "\n\n"
	}

	// Add export path
	if alert.ExportPath != "" {
		msg += "📁 日志已导出: " + alert.ExportPath + "\n"
	}

	return msg
}

func formatPercent(v float64) string {
	return formatFloat(v) + "%"
}

func formatFloat(v float64) string {
	if v == float64(int(v)) {
		return formatInt(int(v))
	}
	return fmt.Sprintf("%.1f", v)
}

func formatInt(v int) string {
	return fmt.Sprintf("%d", v)
}

func formatBool(v bool) string {
	if v {
		return "✅ 正常"
	}
	return "❌ 异常"
}
