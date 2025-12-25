package analyzer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"server-monitor/internal/detector"
	"server-monitor/internal/storage"
)

type AIAnalyzer struct {
	apiURL  string
	apiKey  string
	model   string
	client  *http.Client
}

func New(apiURL, apiKey, model string) *AIAnalyzer {
	return &AIAnalyzer{
		apiURL: strings.TrimSuffix(apiURL, "/"),
		apiKey: apiKey,
		model:  model,
		client: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

type ChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ChatRequest struct {
	Model       string        `json:"model"`
	Messages    []ChatMessage `json:"messages"`
	MaxTokens   int           `json:"max_tokens,omitempty"`
	Temperature float64       `json:"temperature,omitempty"`
}

type ChatResponse struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error,omitempty"`
}

func (a *AIAnalyzer) Analyze(ctx context.Context, metrics *detector.Metrics, anomalies []detector.Anomaly) (string, error) {
	prompt := a.buildPrompt(metrics, anomalies)

	request := ChatRequest{
		Model: a.model,
		Messages: []ChatMessage{
			{
				Role:    "user",
				Content: prompt,
			},
		},
		MaxTokens:   1024,
		Temperature: 0.3,
	}

	jsonBody, err := json.Marshal(request)
	if err != nil {
		return "", fmt.Errorf("failed to marshal request: %v", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", a.apiURL+"/chat/completions", bytes.NewBuffer(jsonBody))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.apiKey)

	resp, err := a.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("API returned status %d: %s", resp.StatusCode, string(body))
	}

	var chatResp ChatResponse
	if err := json.Unmarshal(body, &chatResp); err != nil {
		return "", fmt.Errorf("failed to parse response: %v", err)
	}

	if chatResp.Error != nil {
		return "", fmt.Errorf("API error: %s", chatResp.Error.Message)
	}

	if len(chatResp.Choices) == 0 {
		return "", fmt.Errorf("no response from AI")
	}

	return chatResp.Choices[0].Message.Content, nil
}

func (a *AIAnalyzer) buildPrompt(metrics *detector.Metrics, anomalies []detector.Anomaly) string {
	var sb strings.Builder

	sb.WriteString("你是一个经验丰富的服务器运维专家。以下是监控系统检测到的服务器异常，请分析可能的原因并给出排查建议。\n\n")

	// Add context about the monitoring setup
	sb.WriteString("【监控背景】\n")
	sb.WriteString("该服务器使用 Cloudflare CDN + 反向代理（Caddy/nginx）架构。\n")
	sb.WriteString("之前曾出现过 TCP 三次握手失败的问题，具体表现为：服务器发出 SYN-ACK 后，Cloudflare 收不到，导致 CF 520 错误。\n\n")

	// Add anomaly details
	sb.WriteString("【检测到的异常】\n")
	for i, a := range anomalies {
		sb.WriteString(fmt.Sprintf("%d. [%s] %s\n", i+1, a.Severity, a.Description))
	}
	sb.WriteString("\n")

	// Add metrics details
	sb.WriteString("【当前指标】\n")
	if metrics.TCPMetrics != nil {
		sb.WriteString(fmt.Sprintf("- TCP 握手成功率: %.1f%%\n", metrics.TCPMetrics.HandshakeSuccessRate*100))
		sb.WriteString(fmt.Sprintf("- TCP 重传率: %.0f 次/分钟\n", metrics.TCPMetrics.RetransmitRate))
		sb.WriteString(fmt.Sprintf("- ESTABLISHED 连接数: %d\n", metrics.TCPMetrics.Established))
		sb.WriteString(fmt.Sprintf("- SYN_RECV 连接数: %d\n", metrics.TCPMetrics.SynRecv))
		sb.WriteString(fmt.Sprintf("- TIME_WAIT 连接数: %d\n", metrics.TCPMetrics.TimeWait))
	}

	if metrics.ProxyMetrics != nil {
		sb.WriteString(fmt.Sprintf("- 反向代理类型: %s\n", metrics.ProxyMetrics.ProxyType))
		sb.WriteString(fmt.Sprintf("- 进程状态: %v\n", metrics.ProxyMetrics.ProcessAlive))
		sb.WriteString(fmt.Sprintf("- 443端口监听: %v\n", metrics.ProxyMetrics.ListeningOn443))
		sb.WriteString(fmt.Sprintf("- 日志最后更新: %d 秒前\n", metrics.ProxyMetrics.LogStaleSeconds))
		sb.WriteString(fmt.Sprintf("- 错误计数: %d\n", metrics.ProxyMetrics.ErrorCount))

		if len(metrics.ProxyMetrics.RecentErrors) > 0 {
			sb.WriteString("\n【最近错误日志】\n")
			for _, err := range metrics.ProxyMetrics.RecentErrors {
				sb.WriteString(err + "\n")
			}
		}
	}

	if metrics.SystemMetrics != nil {
		sb.WriteString(fmt.Sprintf("- 内存使用率: %.1f%%\n", metrics.SystemMetrics.MemoryPercent))
		sb.WriteString(fmt.Sprintf("- 负载平均: %.2f / %.2f / %.2f\n",
			metrics.SystemMetrics.LoadAvg1, metrics.SystemMetrics.LoadAvg5, metrics.SystemMetrics.LoadAvg15))
		sb.WriteString(fmt.Sprintf("- 文件描述符使用率: %.1f%%\n", metrics.SystemMetrics.FileDescPct))
		sb.WriteString(fmt.Sprintf("- 总连接数: %d\n", metrics.SystemMetrics.ConnectionsTotal))
	}

	sb.WriteString("\n【请分析】\n")
	sb.WriteString("1. 问题定位：根据上述指标，问题最可能出在哪个环节？\n")
	sb.WriteString("2. 根因分析：导致这些异常的可能原因是什么？\n")
	sb.WriteString("3. 排查建议：应该执行哪些命令来进一步确认问题？\n")
	sb.WriteString("4. 解决方案：有哪些可能的解决方法？\n")

	return sb.String()
}

// AnalyzeAlert analyzes an existing alert record with optional log content
func (a *AIAnalyzer) AnalyzeAlert(ctx context.Context, alert *storage.AlertRecord, logsContent string) (string, error) {
	prompt := a.buildAlertPrompt(alert, logsContent)

	request := ChatRequest{
		Model: a.model,
		Messages: []ChatMessage{
			{
				Role:    "user",
				Content: prompt,
			},
		},
		MaxTokens:   2048,
		Temperature: 0.3,
	}

	jsonBody, err := json.Marshal(request)
	if err != nil {
		return "", fmt.Errorf("failed to marshal request: %v", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", a.apiURL+"/chat/completions", bytes.NewBuffer(jsonBody))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %v", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.apiKey)

	resp, err := a.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("API returned status %d: %s", resp.StatusCode, string(body))
	}

	var chatResp ChatResponse
	if err := json.Unmarshal(body, &chatResp); err != nil {
		return "", fmt.Errorf("failed to parse response: %v", err)
	}

	if chatResp.Error != nil {
		return "", fmt.Errorf("API error: %s", chatResp.Error.Message)
	}

	if len(chatResp.Choices) == 0 {
		return "", fmt.Errorf("no response from AI")
	}

	return chatResp.Choices[0].Message.Content, nil
}

func (a *AIAnalyzer) buildAlertPrompt(alert *storage.AlertRecord, logsContent string) string {
	var sb strings.Builder

	sb.WriteString("你是一个经验丰富的服务器运维专家。以下是监控系统记录的一条告警，请分析可能的原因并给出排查建议。\n\n")

	// Add context about the monitoring setup
	sb.WriteString("【监控背景】\n")
	sb.WriteString("该服务器使用 Cloudflare CDN + 反向代理（nginx）架构，运行 newapi 服务。\n")
	sb.WriteString("之前曾出现过 TCP 三次握手失败的问题，具体表现为：服务器发出 SYN-ACK 后，Cloudflare 收不到，导致 CF 520 错误。\n\n")

	// Add alert details
	sb.WriteString("【告警信息】\n")
	sb.WriteString(fmt.Sprintf("时间: %s\n", alert.Timestamp.Format("2006-01-02 15:04:05")))
	sb.WriteString(fmt.Sprintf("级别: %s\n\n", alert.Severity))

	// Add anomalies
	sb.WriteString("【检测到的异常】\n")
	for i, anomaly := range alert.Anomalies {
		sb.WriteString(fmt.Sprintf("%d. [%s] %s\n", i+1, anomaly.Severity, anomaly.Description))
	}
	sb.WriteString("\n")

	// Add logs content if available
	if logsContent != "" {
		sb.WriteString("【相关日志】\n")
		sb.WriteString(logsContent)
		sb.WriteString("\n")
	}

	sb.WriteString("【请分析】\n")
	sb.WriteString("1. 问题定位：根据上述信息，问题最可能出在哪个环节？\n")
	sb.WriteString("2. 根因分析：导致这些异常的可能原因是什么？\n")
	sb.WriteString("3. 排查建议：应该执行哪些命令来进一步确认问题？\n")
	sb.WriteString("4. 解决方案：有哪些可能的解决方法？\n")

	return sb.String()
}
