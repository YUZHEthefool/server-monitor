package alerter

import (
	"fmt"
	"os"
	"sync"
	"time"
)

type LoggerAlerter struct {
	mu       sync.Mutex
	filePath string
	file     *os.File
}

func NewLogger(filePath string) *LoggerAlerter {
	return &LoggerAlerter{
		filePath: filePath,
	}
}

func (l *LoggerAlerter) Name() string {
	return "logger"
}

func (l *LoggerAlerter) Send(alert *Alert) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Open file in append mode
	file, err := os.OpenFile(l.filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("failed to open log file: %v", err)
	}
	defer file.Close()

	// Write separator
	separator := fmt.Sprintf("\n%s\n%s\n%s\n",
		"================================================================================",
		time.Now().Format("2006-01-02 15:04:05"),
		"================================================================================")
	if _, err := file.WriteString(separator); err != nil {
		return err
	}

	// Write formatted alert
	message := FormatAlert(alert)
	if _, err := file.WriteString(message); err != nil {
		return err
	}

	// Write anomaly details
	if _, err := file.WriteString("\n详细异常信息:\n"); err != nil {
		return err
	}
	for i, a := range alert.Anomalies {
		detail := fmt.Sprintf("%d. [%s] %s - 类型: %s, 当前值: %v, 阈值: %v\n",
			i+1, a.Severity, a.Description, a.Type, a.Value, a.Threshold)
		if _, err := file.WriteString(detail); err != nil {
			return err
		}
	}

	// Write AI analysis
	if alert.AIAnalysis != "" {
		if _, err := file.WriteString("\nAI 完整分析:\n" + alert.AIAnalysis + "\n"); err != nil {
			return err
		}
	}

	// Write export path
	if alert.ExportPath != "" {
		if _, err := file.WriteString("\n日志导出路径: " + alert.ExportPath + "\n"); err != nil {
			return err
		}
	}

	return nil
}

// Close closes the log file if open
func (l *LoggerAlerter) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		return l.file.Close()
	}
	return nil
}
