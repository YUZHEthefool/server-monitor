package config

import (
	"encoding/json"
	"os"
	"strconv"
	"time"
)

// Config keys for database storage
const (
	KeyTelegramBotToken = "telegram_bot_token"
	KeyTelegramChatID   = "telegram_chat_id"
	KeyTelegramEnabled  = "telegram_enabled"
	KeyNewAPIURL        = "newapi_url"
	KeyNewAPIKey        = "newapi_key"
	KeyAIModel          = "ai_model"
	KeyProxyType        = "proxy_type"
	KeyProxyLogPaths    = "proxy_log_paths" // JSON array
	KeyTCPThreshold     = "tcp_success_threshold"
	KeyLogStaleSeconds  = "log_stale_seconds"
	KeyAlertCooldown    = "alert_cooldown"
)

// LogPath represents a named log path
type LogPath struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type Config struct {
	// Telegram
	TelegramBotToken string
	TelegramChatID   string
	TelegramEnabled  bool

	// AI
	NewAPIURL string
	NewAPIKey string
	AIModel   string

	// Proxy
	ProxyType     string    // "nginx" or "caddy"
	ProxyLogPath  string    // Primary log path (first in list)
	ProxyLogPaths []LogPath // Multiple log paths

	// Monitor
	CheckInterval       time.Duration
	TCPSuccessThreshold float64
	LogStaleSeconds     int
	AlertCooldown       time.Duration

	// Web
	WebPort       int
	WebUsername   string
	WebPassword   string
	SessionExpire time.Duration

	// Data
	DataDir string
}

// Load creates config from environment variables (used at startup)
func Load() *Config {
	cfg := &Config{
		// Telegram - defaults from env
		TelegramBotToken: getEnv("TELEGRAM_BOT_TOKEN", ""),
		TelegramChatID:   getEnv("TELEGRAM_CHAT_ID", ""),
		TelegramEnabled:  getEnv("TELEGRAM_BOT_TOKEN", "") != "" && getEnv("TELEGRAM_CHAT_ID", "") != "",

		// AI - defaults from env
		NewAPIURL: getEnv("NEWAPI_URL", ""),
		NewAPIKey: getEnv("NEWAPI_KEY", ""),
		AIModel:   getEnv("AI_MODEL", "claude-3-sonnet"),

		// Proxy - defaults from env
		ProxyType:    getEnv("PROXY_TYPE", "nginx"),
		ProxyLogPath: getEnv("PROXY_LOG_PATH", "/var/log/nginx"),

		// Monitor
		CheckInterval:       parseDuration(getEnv("CHECK_INTERVAL", "30s"), 30*time.Second),
		TCPSuccessThreshold: parseFloat(getEnv("TCP_SUCCESS_THRESHOLD", "0.9"), 0.9),
		LogStaleSeconds:     parseInt(getEnv("LOG_STALE_SECONDS", "30"), 30),
		AlertCooldown:       parseDuration(getEnv("ALERT_COOLDOWN", "300s"), 300*time.Second),

		// Web
		WebPort:       parseInt(getEnv("WEB_PORT", "8080"), 8080),
		WebUsername:   getEnv("WEB_USERNAME", "admin"),
		WebPassword:   getEnv("WEB_PASSWORD", "changeme"),
		SessionExpire: parseDuration(getEnv("SESSION_EXPIRE", "24h"), 24*time.Hour),

		// Data
		DataDir: getEnv("DATA_DIR", "/app/data"),
	}

	// Initialize ProxyLogPaths with the default path
	if cfg.ProxyLogPath != "" {
		cfg.ProxyLogPaths = []LogPath{{Name: "default", Path: cfg.ProxyLogPath}}
	}

	return cfg
}

// ApplyDBConfig applies config values from database, overriding defaults
func (c *Config) ApplyDBConfig(dbConfig map[string]string) {
	if v, ok := dbConfig[KeyTelegramBotToken]; ok && v != "" {
		c.TelegramBotToken = v
	}
	if v, ok := dbConfig[KeyTelegramChatID]; ok && v != "" {
		c.TelegramChatID = v
	}
	if v, ok := dbConfig[KeyTelegramEnabled]; ok {
		c.TelegramEnabled = v == "true" || v == "1"
	} else {
		// Default to enabled if credentials are set
		c.TelegramEnabled = c.TelegramBotToken != "" && c.TelegramChatID != ""
	}

	if v, ok := dbConfig[KeyNewAPIURL]; ok && v != "" {
		c.NewAPIURL = v
	}
	if v, ok := dbConfig[KeyNewAPIKey]; ok && v != "" {
		c.NewAPIKey = v
	}
	if v, ok := dbConfig[KeyAIModel]; ok && v != "" {
		c.AIModel = v
	}

	if v, ok := dbConfig[KeyProxyType]; ok && v != "" {
		c.ProxyType = v
	}
	if v, ok := dbConfig[KeyProxyLogPaths]; ok && v != "" {
		var paths []LogPath
		if err := json.Unmarshal([]byte(v), &paths); err == nil && len(paths) > 0 {
			c.ProxyLogPaths = paths
			c.ProxyLogPath = paths[0].Path // Primary path is the first one
		}
	}

	if v, ok := dbConfig[KeyTCPThreshold]; ok && v != "" {
		c.TCPSuccessThreshold = parseFloat(v, c.TCPSuccessThreshold)
	}
	if v, ok := dbConfig[KeyLogStaleSeconds]; ok && v != "" {
		c.LogStaleSeconds = parseInt(v, c.LogStaleSeconds)
	}
	if v, ok := dbConfig[KeyAlertCooldown]; ok && v != "" {
		c.AlertCooldown = parseDuration(v, c.AlertCooldown)
	}
}

// ToDBConfig converts dynamic config to database format
func (c *Config) ToDBConfig() map[string]string {
	dbConfig := make(map[string]string)

	dbConfig[KeyTelegramBotToken] = c.TelegramBotToken
	dbConfig[KeyTelegramChatID] = c.TelegramChatID
	dbConfig[KeyTelegramEnabled] = strconv.FormatBool(c.TelegramEnabled)

	dbConfig[KeyNewAPIURL] = c.NewAPIURL
	dbConfig[KeyNewAPIKey] = c.NewAPIKey
	dbConfig[KeyAIModel] = c.AIModel

	dbConfig[KeyProxyType] = c.ProxyType
	if len(c.ProxyLogPaths) > 0 {
		pathsJSON, _ := json.Marshal(c.ProxyLogPaths)
		dbConfig[KeyProxyLogPaths] = string(pathsJSON)
	}

	dbConfig[KeyTCPThreshold] = strconv.FormatFloat(c.TCPSuccessThreshold, 'f', 2, 64)
	dbConfig[KeyLogStaleSeconds] = strconv.Itoa(c.LogStaleSeconds)
	dbConfig[KeyAlertCooldown] = c.AlertCooldown.String()

	return dbConfig
}

// GetConfigForUI returns config suitable for display (with masked secrets)
func (c *Config) GetConfigForUI() map[string]interface{} {
	return map[string]interface{}{
		"telegram_bot_token": maskSecret(c.TelegramBotToken),
		"telegram_chat_id":   c.TelegramChatID,
		"telegram_enabled":   c.TelegramEnabled,
		"newapi_url":         c.NewAPIURL,
		"newapi_key":         maskSecret(c.NewAPIKey),
		"ai_model":           c.AIModel,
		"proxy_type":         c.ProxyType,
		"proxy_log_paths":    c.ProxyLogPaths,
		"tcp_threshold":      c.TCPSuccessThreshold,
		"log_stale_seconds":  c.LogStaleSeconds,
		"alert_cooldown":     int(c.AlertCooldown.Seconds()),
	}
}

func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func parseDuration(s string, defaultValue time.Duration) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		return defaultValue
	}
	return d
}

func parseFloat(s string, defaultValue float64) float64 {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return defaultValue
	}
	return f
}

func parseInt(s string, defaultValue int) int {
	i, err := strconv.Atoi(s)
	if err != nil {
		return defaultValue
	}
	return i
}
