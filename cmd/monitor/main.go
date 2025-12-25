package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"server-monitor/internal/alerter"
	"server-monitor/internal/analyzer"
	"server-monitor/internal/collector"
	"server-monitor/internal/config"
	"server-monitor/internal/detector"
	"server-monitor/internal/exporter"
	"server-monitor/internal/storage"
	"server-monitor/internal/web"
)

// Monitor holds all mutable components that can be hot-reloaded
type Monitor struct {
	mu              sync.RWMutex
	cfg             *config.Config
	store           *storage.Storage
	tcpCollector    *collector.TCPCollector
	proxyCollector  *collector.ProxyCollector
	systemCollector *collector.SystemCollector
	anomalyDetector *detector.Detector
	logExporter     *exporter.Exporter
	alerters        []alerter.Alerter
	aiAnalyzer      *analyzer.AIAnalyzer
	webServer       *web.Server
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	log.Println("Starting Server Monitor...")

	// Load configuration from environment
	cfg := config.Load()

	// Initialize storage
	store, err := storage.New(cfg.DataDir + "/monitor.db")
	if err != nil {
		log.Fatalf("Failed to initialize storage: %v", err)
	}
	defer store.Close()

	// Load config from database and apply (overrides env defaults)
	dbConfig, err := store.GetAllConfig()
	if err != nil {
		log.Printf("Warning: failed to load config from database: %v", err)
	} else {
		cfg.ApplyDBConfig(dbConfig)
		log.Println("Configuration loaded from database")
	}

	// Create monitor instance
	m := &Monitor{
		cfg:   cfg,
		store: store,
	}

	// Initialize all components
	m.initComponents()

	// Start web server
	m.webServer = web.New(cfg, store, m.aiAnalyzer)
	m.webServer.SetConfigUpdateCallback(m.onConfigUpdate)
	go func() {
		if err := m.webServer.Start(); err != nil {
			log.Printf("Web server error: %v", err)
		}
	}()

	// Setup graceful shutdown
	_, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Main monitoring loop
	ticker := time.NewTicker(cfg.CheckInterval)
	defer ticker.Stop()

	log.Printf("Monitor started. Check interval: %v", cfg.CheckInterval)

	for {
		select {
		case <-ticker.C:
			m.runCheck()

		case sig := <-sigCh:
			log.Printf("Received signal %v, shutting down...", sig)
			cancel()
			m.webServer.Stop()
			return
		}
	}
}

// initComponents initializes or reinitializes all monitoring components
func (m *Monitor) initComponents() {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Initialize collectors
	m.tcpCollector = collector.NewTCPCollector()
	m.proxyCollector = collector.NewProxyCollector(m.cfg.ProxyType, m.cfg.ProxyLogPath)
	m.systemCollector = collector.NewSystemCollector()

	// Initialize alerters
	m.alerters = []alerter.Alerter{
		alerter.NewLogger(m.cfg.DataDir + "/alerts.log"),
	}
	if m.cfg.TelegramEnabled && m.cfg.TelegramBotToken != "" && m.cfg.TelegramChatID != "" {
		m.alerters = append(m.alerters, alerter.NewTelegram(m.cfg.TelegramBotToken, m.cfg.TelegramChatID))
		log.Println("Telegram alerter enabled")
	}

	// Initialize AI analyzer
	if m.cfg.NewAPIURL != "" && m.cfg.NewAPIKey != "" {
		m.aiAnalyzer = analyzer.New(m.cfg.NewAPIURL, m.cfg.NewAPIKey, m.cfg.AIModel)
		log.Println("AI analyzer enabled")
	} else {
		m.aiAnalyzer = nil
	}

	// Initialize log exporter
	m.logExporter = exporter.New(m.cfg.DataDir+"/exports", m.cfg.ProxyLogPath)

	// Initialize anomaly detector
	m.anomalyDetector = detector.New(
		m.cfg.TCPSuccessThreshold,
		m.cfg.LogStaleSeconds,
		m.cfg.AlertCooldown,
	)
}

// onConfigUpdate is called when configuration is updated via web UI
func (m *Monitor) onConfigUpdate(cfg *config.Config) {
	log.Println("Configuration updated, reinitializing components...")
	m.initComponents()

	// Update web server's AI analyzer
	if m.webServer != nil {
		m.webServer.UpdateAIAnalyzer(m.aiAnalyzer)
	}

	log.Println("Components reinitialized successfully")
}

// runCheck performs a single monitoring check
func (m *Monitor) runCheck() {
	m.mu.RLock()
	tcpCollector := m.tcpCollector
	proxyCollector := m.proxyCollector
	systemCollector := m.systemCollector
	anomalyDetector := m.anomalyDetector
	logExporter := m.logExporter
	alerters := m.alerters
	m.mu.RUnlock()

	// Collect metrics
	tcpMetrics := tcpCollector.Collect()
	proxyMetrics := proxyCollector.Collect()
	systemMetrics := systemCollector.Collect()

	// Create combined metrics
	metrics := &detector.Metrics{
		Timestamp:            time.Now(),
		TCPMetrics:           tcpMetrics,
		ProxyMetrics:         proxyMetrics,
		SystemMetrics:        systemMetrics,
		HandshakeSuccessRate: tcpMetrics.HandshakeSuccessRate,
		LogStaleSeconds:      proxyMetrics.LogStaleSeconds,
		RetransmitRate:       tcpMetrics.RetransmitRate,
		ErrorCount:           proxyMetrics.ErrorCount,
	}

	// Save metrics to storage
	if err := m.store.SaveMetrics(metrics); err != nil {
		log.Printf("Failed to save metrics: %v", err)
	}

	// Check for anomalies
	anomalies := anomalyDetector.Detect(metrics)
	if len(anomalies) == 0 {
		return
	}

	log.Printf("Detected %d anomalies", len(anomalies))

	// Export logs
	exportPath, err := logExporter.Export(metrics)
	if err != nil {
		log.Printf("Failed to export logs: %v", err)
	}

	// Create alert (AI analysis is now manual via web interface)
	alert := &alerter.Alert{
		Timestamp:  time.Now(),
		Anomalies:  anomalies,
		Metrics:    metrics,
		ExportPath: exportPath,
	}

	// Save alert to storage
	if err := m.store.SaveAlert(alert); err != nil {
		log.Printf("Failed to save alert: %v", err)
	}

	// Send alerts
	for _, a := range alerters {
		if err := a.Send(alert); err != nil {
			log.Printf("Failed to send alert via %s: %v", a.Name(), err)
		}
	}
}
