package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"server-monitor/internal/alerter"
	"server-monitor/internal/detector"
)

type Storage struct {
	db *sql.DB
}

func New(dbPath string) (*Storage, error) {
	// Ensure directory exists
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create data directory: %v", err)
	}

	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %v", err)
	}

	s := &Storage{db: db}
	if err := s.init(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize database: %v", err)
	}

	return s, nil
}

func (s *Storage) init() error {
	// Create tables
	queries := []string{
		`CREATE TABLE IF NOT EXISTS metrics (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
			tcp_handshake_rate REAL,
			tcp_retransmit_rate REAL,
			tcp_established INTEGER,
			tcp_syn_recv INTEGER,
			proxy_alive INTEGER,
			proxy_listening INTEGER,
			log_stale_seconds INTEGER,
			error_count INTEGER,
			memory_percent REAL,
			file_desc_percent REAL,
			raw_data TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS alerts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
			severity TEXT,
			anomalies TEXT,
			ai_analysis TEXT,
			export_path TEXT,
			raw_data TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			username TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			expires_at DATETIME
		)`,
		`CREATE INDEX IF NOT EXISTS idx_metrics_timestamp ON metrics(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)`,
		`CREATE TABLE IF NOT EXISTS config (
			key TEXT PRIMARY KEY,
			value TEXT,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
	}

	for _, query := range queries {
		if _, err := s.db.Exec(query); err != nil {
			return err
		}
	}

	return nil
}

func (s *Storage) Close() error {
	return s.db.Close()
}

func (s *Storage) SaveMetrics(metrics *detector.Metrics) error {
	rawData, _ := json.Marshal(metrics)

	var tcpHandshakeRate, tcpRetransmitRate float64
	var tcpEstablished, tcpSynRecv int
	if metrics.TCPMetrics != nil {
		tcpHandshakeRate = metrics.TCPMetrics.HandshakeSuccessRate
		tcpRetransmitRate = metrics.TCPMetrics.RetransmitRate
		tcpEstablished = metrics.TCPMetrics.Established
		tcpSynRecv = metrics.TCPMetrics.SynRecv
	}

	var proxyAlive, proxyListening int
	var logStaleSeconds, errorCount int
	if metrics.ProxyMetrics != nil {
		if metrics.ProxyMetrics.ProcessAlive {
			proxyAlive = 1
		}
		if metrics.ProxyMetrics.ListeningOn443 {
			proxyListening = 1
		}
		logStaleSeconds = metrics.ProxyMetrics.LogStaleSeconds
		errorCount = metrics.ProxyMetrics.ErrorCount
	}

	var memoryPercent, fileDescPercent float64
	if metrics.SystemMetrics != nil {
		memoryPercent = metrics.SystemMetrics.MemoryPercent
		fileDescPercent = metrics.SystemMetrics.FileDescPct
	}

	_, err := s.db.Exec(`
		INSERT INTO metrics (
			timestamp, tcp_handshake_rate, tcp_retransmit_rate,
			tcp_established, tcp_syn_recv, proxy_alive, proxy_listening,
			log_stale_seconds, error_count, memory_percent, file_desc_percent, raw_data
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		metrics.Timestamp,
		tcpHandshakeRate, tcpRetransmitRate,
		tcpEstablished, tcpSynRecv,
		proxyAlive, proxyListening,
		logStaleSeconds, errorCount,
		memoryPercent, fileDescPercent,
		string(rawData),
	)
	return err
}

func (s *Storage) SaveAlert(alert *alerter.Alert) error {
	anomaliesJSON, _ := json.Marshal(alert.Anomalies)
	rawData, _ := json.Marshal(alert)

	severity := "warning"
	for _, a := range alert.Anomalies {
		if a.Severity == "critical" {
			severity = "critical"
			break
		}
	}

	result, err := s.db.Exec(`
		INSERT INTO alerts (timestamp, severity, anomalies, ai_analysis, export_path, raw_data)
		VALUES (?, ?, ?, ?, ?, ?)
	`,
		alert.Timestamp,
		severity,
		string(anomaliesJSON),
		alert.AIAnalysis,
		alert.ExportPath,
		string(rawData),
	)
	if err != nil {
		return err
	}

	id, _ := result.LastInsertId()
	alert.ID = id
	return nil
}

type MetricsRecord struct {
	ID               int64
	Timestamp        time.Time
	TCPHandshakeRate float64
	TCPRetransmitRate float64
	TCPEstablished   int
	TCPSynRecv       int
	ProxyAlive       bool
	ProxyListening   bool
	LogStaleSeconds  int
	ErrorCount       int
	MemoryPercent    float64
	FileDescPercent  float64
}

func (s *Storage) GetRecentMetrics(limit int) ([]MetricsRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, timestamp, tcp_handshake_rate, tcp_retransmit_rate,
			tcp_established, tcp_syn_recv, proxy_alive, proxy_listening,
			log_stale_seconds, error_count, memory_percent, file_desc_percent
		FROM metrics
		ORDER BY timestamp DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []MetricsRecord
	for rows.Next() {
		var r MetricsRecord
		var proxyAlive, proxyListening int
		err := rows.Scan(
			&r.ID, &r.Timestamp,
			&r.TCPHandshakeRate, &r.TCPRetransmitRate,
			&r.TCPEstablished, &r.TCPSynRecv,
			&proxyAlive, &proxyListening,
			&r.LogStaleSeconds, &r.ErrorCount,
			&r.MemoryPercent, &r.FileDescPercent,
		)
		if err != nil {
			continue
		}
		r.ProxyAlive = proxyAlive == 1
		r.ProxyListening = proxyListening == 1
		records = append(records, r)
	}

	return records, nil
}

type AlertRecord struct {
	ID         int64
	Timestamp  time.Time
	Severity   string
	Anomalies  []detector.Anomaly
	AIAnalysis string
	ExportPath string
}

func (s *Storage) GetRecentAlerts(limit int) ([]AlertRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, timestamp, severity, anomalies, ai_analysis, export_path
		FROM alerts
		ORDER BY timestamp DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []AlertRecord
	for rows.Next() {
		var r AlertRecord
		var anomaliesJSON string
		err := rows.Scan(&r.ID, &r.Timestamp, &r.Severity, &anomaliesJSON, &r.AIAnalysis, &r.ExportPath)
		if err != nil {
			continue
		}
		json.Unmarshal([]byte(anomaliesJSON), &r.Anomalies)
		records = append(records, r)
	}

	return records, nil
}

func (s *Storage) GetAlertByID(id int64) (*AlertRecord, error) {
	var r AlertRecord
	var anomaliesJSON string
	err := s.db.QueryRow(`
		SELECT id, timestamp, severity, anomalies, ai_analysis, export_path
		FROM alerts WHERE id = ?
	`, id).Scan(&r.ID, &r.Timestamp, &r.Severity, &anomaliesJSON, &r.AIAnalysis, &r.ExportPath)
	if err != nil {
		return nil, err
	}
	json.Unmarshal([]byte(anomaliesJSON), &r.Anomalies)
	return &r, nil
}

func (s *Storage) UpdateAlertAnalysis(id int64, analysis string) error {
	_, err := s.db.Exec(`UPDATE alerts SET ai_analysis = ? WHERE id = ?`, analysis, id)
	return err
}

// Session management
func (s *Storage) CreateSession(sessionID, username string, expiresAt time.Time) error {
	_, err := s.db.Exec(`
		INSERT INTO sessions (id, username, expires_at) VALUES (?, ?, ?)
	`, sessionID, username, expiresAt)
	return err
}

func (s *Storage) GetSession(sessionID string) (string, time.Time, error) {
	var username string
	var expiresAt time.Time
	err := s.db.QueryRow(`
		SELECT username, expires_at FROM sessions WHERE id = ?
	`, sessionID).Scan(&username, &expiresAt)
	return username, expiresAt, err
}

func (s *Storage) DeleteSession(sessionID string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE id = ?`, sessionID)
	return err
}

func (s *Storage) CleanExpiredSessions() error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, time.Now())
	return err
}

// CleanOldData removes data older than the specified duration
func (s *Storage) CleanOldData(metricsAge, alertsAge time.Duration) error {
	metricsCutoff := time.Now().Add(-metricsAge)
	if _, err := s.db.Exec(`DELETE FROM metrics WHERE timestamp < ?`, metricsCutoff); err != nil {
		return err
	}

	alertsCutoff := time.Now().Add(-alertsAge)
	if _, err := s.db.Exec(`DELETE FROM alerts WHERE timestamp < ?`, alertsCutoff); err != nil {
		return err
	}

	return nil
}

// Config management
func (s *Storage) GetConfig(key string) (string, error) {
	var value string
	err := s.db.QueryRow(`SELECT value FROM config WHERE key = ?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return value, err
}

func (s *Storage) SetConfig(key, value string) error {
	_, err := s.db.Exec(`
		INSERT INTO config (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
	`, key, value)
	return err
}

func (s *Storage) GetAllConfig() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM config`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	config := make(map[string]string)
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			continue
		}
		config[key] = value
	}
	return config, nil
}

func (s *Storage) SetMultiConfig(configs map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare(`
		INSERT INTO config (key, value, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for key, value := range configs {
		if _, err := stmt.Exec(key, value); err != nil {
			return err
		}
	}

	return tx.Commit()
}
