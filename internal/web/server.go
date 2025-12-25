package web

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"server-monitor/internal/alerter"
	"server-monitor/internal/analyzer"
	"server-monitor/internal/config"
	"server-monitor/internal/storage"
)

// ConfigUpdateCallback is called when configuration is updated
type ConfigUpdateCallback func(cfg *config.Config)

//go:embed templates/*
var templatesFS embed.FS

type Server struct {
	cfg              *config.Config
	store            *storage.Storage
	server           *http.Server
	tmpl             *template.Template
	auth             *Auth
	aiAnalyzer       *analyzer.AIAnalyzer
	onConfigUpdate   ConfigUpdateCallback
}

func New(cfg *config.Config, store *storage.Storage, aiAnalyzer *analyzer.AIAnalyzer) *Server {
	// Helper to convert to float64
	toFloat := func(v interface{}) float64 {
		switch n := v.(type) {
		case float64:
			return n
		case float32:
			return float64(n)
		case int:
			return float64(n)
		case int64:
			return float64(n)
		default:
			return 0
		}
	}

	// Define template functions
	funcMap := template.FuncMap{
		"mul": func(a, b float64) float64 {
			return a * b
		},
		"printf": fmt.Sprintf,
		"le": func(a, b interface{}) bool {
			return toFloat(a) <= toFloat(b)
		},
		"ge": func(a, b interface{}) bool {
			return toFloat(a) >= toFloat(b)
		},
		"lt": func(a, b interface{}) bool {
			return toFloat(a) < toFloat(b)
		},
		"gt": func(a, b interface{}) bool {
			return toFloat(a) > toFloat(b)
		},
	}

	// Parse templates with custom functions
	tmpl, err := template.New("").Funcs(funcMap).ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		log.Printf("Warning: failed to parse templates: %v", err)
		tmpl = template.New("").Funcs(funcMap)
	}

	s := &Server{
		cfg:        cfg,
		store:      store,
		tmpl:       tmpl,
		aiAnalyzer: aiAnalyzer,
	}

	s.auth = NewAuth(cfg.WebUsername, cfg.WebPassword, store, cfg.SessionExpire)

	return s
}

// SetConfigUpdateCallback sets the callback to be called when config is updated
func (s *Server) SetConfigUpdateCallback(callback ConfigUpdateCallback) {
	s.onConfigUpdate = callback
}

// UpdateAIAnalyzer updates the AI analyzer instance
func (s *Server) UpdateAIAnalyzer(aiAnalyzer *analyzer.AIAnalyzer) {
	s.aiAnalyzer = aiAnalyzer
}

func (s *Server) Start() error {
	mux := http.NewServeMux()

	// Public routes
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/logout", s.handleLogout)

	// Protected routes
	mux.HandleFunc("/", s.auth.RequireAuth(s.handleDashboard))
	mux.HandleFunc("/alerts", s.auth.RequireAuth(s.handleAlerts))
	mux.HandleFunc("/alerts/", s.auth.RequireAuth(s.handleAlertDetail))
	mux.HandleFunc("/metrics", s.auth.RequireAuth(s.handleMetrics))
	mux.HandleFunc("/settings", s.auth.RequireAuth(s.handleSettings))
	mux.HandleFunc("/api/metrics", s.auth.RequireAuth(s.handleAPIMetrics))
	mux.HandleFunc("/api/status", s.auth.RequireAuth(s.handleAPIStatus))
	mux.HandleFunc("/api/alerts/", s.auth.RequireAuth(s.handleAPIAlertAnalyze))
	mux.HandleFunc("/api/config", s.auth.RequireAuth(s.handleAPIConfig))
	mux.HandleFunc("/api/config/test-telegram", s.auth.RequireAuth(s.handleAPITestTelegram))
	mux.HandleFunc("/api/config/test-ai", s.auth.RequireAuth(s.handleAPITestAI))

	s.server = &http.Server{
		Addr:         fmt.Sprintf(":%d", s.cfg.WebPort),
		Handler:      mux,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
	}

	log.Printf("Web server starting on port %d", s.cfg.WebPort)
	return s.server.ListenAndServe()
}

func (s *Server) Stop() error {
	if s.server != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.server.Shutdown(ctx)
	}
	return nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		s.renderTemplate(w, "login.html", map[string]interface{}{
			"Error": r.URL.Query().Get("error"),
		})
		return
	}

	if r.Method == "POST" {
		username := r.FormValue("username")
		password := r.FormValue("password")

		if s.auth.ValidateCredentials(username, password) {
			sessionID, err := s.auth.CreateSession(username)
			if err != nil {
				http.Redirect(w, r, "/login?error=session_error", http.StatusSeeOther)
				return
			}

			http.SetCookie(w, &http.Cookie{
				Name:     "session",
				Value:    sessionID,
				Path:     "/",
				HttpOnly: true,
				MaxAge:   int(s.cfg.SessionExpire.Seconds()),
			})

			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}

		http.Redirect(w, r, "/login?error=invalid_credentials", http.StatusSeeOther)
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session")
	if err == nil {
		s.auth.DeleteSession(cookie.Value)
	}

	http.SetCookie(w, &http.Cookie{
		Name:   "session",
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})

	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	metrics, _ := s.store.GetRecentMetrics(1)
	alerts, _ := s.store.GetRecentAlerts(5)

	var latestMetrics *storage.MetricsRecord
	if len(metrics) > 0 {
		latestMetrics = &metrics[0]
	}

	status := "healthy"
	if latestMetrics != nil {
		if latestMetrics.TCPHandshakeRate < 0.9 || !latestMetrics.ProxyAlive || !latestMetrics.ProxyListening {
			status = "critical"
		} else if latestMetrics.LogStaleSeconds > 30 || latestMetrics.ErrorCount > 10 {
			status = "warning"
		}
	}

	s.renderTemplate(w, "index.html", map[string]interface{}{
		"Status":        status,
		"LatestMetrics": latestMetrics,
		"RecentAlerts":  alerts,
		"ProxyType":     s.cfg.ProxyType,
	})
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	alerts, _ := s.store.GetRecentAlerts(50)

	s.renderTemplate(w, "alerts.html", map[string]interface{}{
		"Alerts": alerts,
	})
}

func (s *Server) handleAlertDetail(w http.ResponseWriter, r *http.Request) {
	// Extract alert ID from URL
	idStr := r.URL.Path[len("/alerts/"):]
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	alert, err := s.store.GetAlertByID(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	// Read exported log files if available
	var logs = make(map[string]string)
	if alert.ExportPath != "" {
		logFiles := []string{"access.log", "error.log", "connections.txt", "tcp_stats.txt", "dmesg.txt", "metrics.json"}
		for _, filename := range logFiles {
			content, err := os.ReadFile(alert.ExportPath + "/" + filename)
			if err == nil {
				// Limit content to last 100 lines or 20KB
				contentStr := string(content)
				if len(contentStr) > 20480 {
					contentStr = "... (truncated) ...\n" + contentStr[len(contentStr)-20480:]
				}
				logs[filename] = contentStr
			}
		}
	}

	s.renderTemplate(w, "alert_detail.html", map[string]interface{}{
		"Alert": alert,
		"Logs":  logs,
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	metrics, _ := s.store.GetRecentMetrics(100)

	s.renderTemplate(w, "metrics.html", map[string]interface{}{
		"Metrics": metrics,
	})
}

func (s *Server) handleAPIMetrics(w http.ResponseWriter, r *http.Request) {
	metrics, err := s.store.GetRecentMetrics(60)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"metrics": [`)
	for i, m := range metrics {
		if i > 0 {
			fmt.Fprintf(w, ",")
		}
		fmt.Fprintf(w, `{"timestamp":"%s","tcp_handshake_rate":%.3f,"tcp_retransmit_rate":%.1f,"log_stale_seconds":%d}`,
			m.Timestamp.Format(time.RFC3339), m.TCPHandshakeRate, m.TCPRetransmitRate, m.LogStaleSeconds)
	}
	fmt.Fprintf(w, `]}`)
}

func (s *Server) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	metrics, _ := s.store.GetRecentMetrics(1)

	status := "healthy"
	if len(metrics) > 0 {
		m := metrics[0]
		if m.TCPHandshakeRate < 0.9 || !m.ProxyAlive || !m.ProxyListening {
			status = "critical"
		} else if m.LogStaleSeconds > 30 || m.ErrorCount > 10 {
			status = "warning"
		}
	}

	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"status":"%s"}`, status)
}

func (s *Server) handleAPIAlertAnalyze(w http.ResponseWriter, r *http.Request) {
	// Only accept POST requests
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extract alert ID from URL: /api/alerts/{id}/analyze
	path := r.URL.Path
	// Remove prefix "/api/alerts/"
	idPart := path[len("/api/alerts/"):]
	// Remove suffix "/analyze" if present
	if len(idPart) > 8 && idPart[len(idPart)-8:] == "/analyze" {
		idPart = idPart[:len(idPart)-8]
	}

	id, err := strconv.ParseInt(idPart, 10, 64)
	if err != nil {
		http.Error(w, "Invalid alert ID", http.StatusBadRequest)
		return
	}

	// Check if AI analyzer is configured
	if s.aiAnalyzer == nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "AI 分析未配置，请设置 NEWAPI_URL 和 NEWAPI_KEY 环境变量",
		})
		return
	}

	// Get alert from storage
	alert, err := s.store.GetAlertByID(id)
	if err != nil {
		http.Error(w, "Alert not found", http.StatusNotFound)
		return
	}

	// Read exported logs for context
	var logsContent string
	if alert.ExportPath != "" {
		logFiles := []string{"metrics.json", "connections.txt", "tcp_stats.txt", "error.log"}
		for _, filename := range logFiles {
			content, err := os.ReadFile(alert.ExportPath + "/" + filename)
			if err == nil {
				// Limit each file to 5KB
				contentStr := string(content)
				if len(contentStr) > 5120 {
					contentStr = contentStr[:5120] + "\n... (truncated)"
				}
				logsContent += fmt.Sprintf("\n=== %s ===\n%s\n", filename, contentStr)
			}
		}
	}

	// Prepare context for AI analysis
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Call AI analyzer
	analysis, err := s.aiAnalyzer.AnalyzeAlert(ctx, alert, logsContent)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "AI 分析失败: " + err.Error(),
		})
		return
	}

	// Save analysis to storage
	if err := s.store.UpdateAlertAnalysis(id, analysis); err != nil {
		log.Printf("Failed to save AI analysis: %v", err)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":  true,
		"analysis": analysis,
	})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	s.renderTemplate(w, "settings.html", map[string]interface{}{
		"Config": s.cfg.GetConfigForUI(),
	})
}

func (s *Server) handleAPIConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method == "GET" {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"config":  s.cfg.GetConfigForUI(),
		})
		return
	}

	if r.Method == "POST" {
		var req map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "无效的请求数据",
			})
			return
		}

		// Build config map for database
		dbConfig := make(map[string]string)

		// AI settings
		if v, ok := req["newapi_url"].(string); ok && v != "" {
			dbConfig[config.KeyNewAPIURL] = v
		}
		if v, ok := req["newapi_key"].(string); ok && v != "" && !strings.Contains(v, "****") {
			dbConfig[config.KeyNewAPIKey] = v
		}
		if v, ok := req["ai_model"].(string); ok && v != "" {
			dbConfig[config.KeyAIModel] = v
		}

		// Telegram settings
		if v, ok := req["telegram_bot_token"].(string); ok && v != "" && !strings.Contains(v, "****") {
			dbConfig[config.KeyTelegramBotToken] = v
		}
		if v, ok := req["telegram_chat_id"].(string); ok && v != "" {
			dbConfig[config.KeyTelegramChatID] = v
		}
		if v, ok := req["telegram_enabled"].(bool); ok {
			dbConfig[config.KeyTelegramEnabled] = strconv.FormatBool(v)
		}

		// Proxy settings
		if v, ok := req["proxy_type"].(string); ok && v != "" {
			dbConfig[config.KeyProxyType] = v
		}

		// Handle proxy log paths (JSON array)
		if v, ok := req["proxy_log_paths"].([]interface{}); ok {
			var paths []config.LogPath
			for _, item := range v {
				if pathMap, ok := item.(map[string]interface{}); ok {
					name, _ := pathMap["name"].(string)
					path, _ := pathMap["path"].(string)
					if name != "" && path != "" {
						paths = append(paths, config.LogPath{Name: name, Path: path})
					}
				}
			}
			if len(paths) > 0 {
				pathsJSON, _ := json.Marshal(paths)
				dbConfig[config.KeyProxyLogPaths] = string(pathsJSON)
			}
		}

		// Monitor thresholds
		if v, ok := req["tcp_threshold"].(float64); ok {
			dbConfig[config.KeyTCPThreshold] = strconv.FormatFloat(v, 'f', 2, 64)
		}
		if v, ok := req["log_stale_seconds"].(float64); ok {
			dbConfig[config.KeyLogStaleSeconds] = strconv.Itoa(int(v))
		}
		if v, ok := req["alert_cooldown"].(float64); ok {
			dbConfig[config.KeyAlertCooldown] = fmt.Sprintf("%ds", int(v))
		}

		// Save to database
		if err := s.store.SetMultiConfig(dbConfig); err != nil {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "保存配置失败: " + err.Error(),
			})
			return
		}

		// Reload config from database
		allConfig, err := s.store.GetAllConfig()
		if err != nil {
			json.NewEncoder(w).Encode(map[string]interface{}{
				"success": false,
				"error":   "重新加载配置失败: " + err.Error(),
			})
			return
		}
		s.cfg.ApplyDBConfig(allConfig)

		// Trigger config update callback
		if s.onConfigUpdate != nil {
			s.onConfigUpdate(s.cfg)
		}

		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": true,
			"message": "配置已保存并生效",
			"config":  s.cfg.GetConfigForUI(),
		})
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleAPITestTelegram(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		BotToken string `json:"bot_token"`
		ChatID   string `json:"chat_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "无效的请求数据",
		})
		return
	}

	// Use existing config if masked values provided
	botToken := req.BotToken
	chatID := req.ChatID
	if strings.Contains(botToken, "****") {
		botToken = s.cfg.TelegramBotToken
	}
	if chatID == "" {
		chatID = s.cfg.TelegramChatID
	}

	if botToken == "" || chatID == "" {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "请提供 Bot Token 和 Chat ID",
		})
		return
	}

	// Send test message
	tg := alerter.NewTelegram(botToken, chatID)
	err := tg.SendMessage("🔔 测试消息 - Server Monitor 配置测试")
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "发送失败: " + err.Error(),
		})
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "测试消息已发送",
	})
}

func (s *Server) handleAPITestAI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		APIURL string `json:"api_url"`
		APIKey string `json:"api_key"`
		Model  string `json:"model"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "无效的请求数据",
		})
		return
	}

	// Use existing config if masked values provided
	apiURL := req.APIURL
	apiKey := req.APIKey
	model := req.Model
	if strings.Contains(apiKey, "****") {
		apiKey = s.cfg.NewAPIKey
	}
	if apiURL == "" {
		apiURL = s.cfg.NewAPIURL
	}
	if model == "" {
		model = s.cfg.AIModel
	}

	if apiURL == "" || apiKey == "" {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "请提供 API URL 和 API Key",
		})
		return
	}

	// Test AI connection with a simple request
	testReq := map[string]interface{}{
		"model": model,
		"messages": []map[string]string{
			{"role": "user", "content": "回复 OK 即可"},
		},
		"max_tokens": 10,
	}
	jsonBody, _ := json.Marshal(testReq)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(apiURL, "/")+"/chat/completions", bytes.NewBuffer(jsonBody))
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "创建请求失败: " + err.Error(),
		})
		return
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+apiKey)

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "请求失败: " + err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   fmt.Sprintf("API 返回错误 (状态码 %d): %s", resp.StatusCode, string(body)),
		})
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"success": true,
		"message": "AI 连接测试成功",
	})
}

func (s *Server) renderTemplate(w http.ResponseWriter, name string, data interface{}) {
	err := s.tmpl.ExecuteTemplate(w, name, data)
	if err != nil {
		log.Printf("Template error: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
	}
}
