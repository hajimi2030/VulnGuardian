package database

import (
	"database/sql"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"go.uber.org/zap"
)

type DB struct {
	db     *sql.DB
	logger *zap.Logger
}

func NewDB(path string, logger *zap.Logger) (*DB, error) {
	if path == ":memory:" {
		path = ""
	}

	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败: %w", err)
	}

	if path != "" {
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	}
	db.SetConnMaxLifetime(time.Hour)

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("数据库连接失败: %w", err)
	}

	d := &DB{db: db, logger: logger}
	d.initTables()
	return d, nil
}

func (d *DB) initTables() {
	d.db.Exec(`
		CREATE TABLE IF NOT EXISTS cve_intel (
			id TEXT PRIMARY KEY,
			cve_id TEXT,
			source TEXT,
			severity TEXT,
			description TEXT,
			published_at TEXT,
			fetched_at TEXT
		);
		CREATE TABLE IF NOT EXISTS assets (
			id TEXT PRIMARY KEY,
			ip TEXT,
			hostname TEXT,
			asset_type TEXT,
			tags TEXT,
			affected_cves TEXT
		);
		CREATE TABLE IF NOT EXISTS tickets (
			id TEXT PRIMARY KEY,
			cve_id TEXT,
			asset_id TEXT,
			status TEXT,
			priority TEXT,
			assigned_to TEXT,
			created_at TEXT,
			resolved_at TEXT
		);
	`)
}

func (d *DB) Close() error {
	return d.db.Close()
}

func (d *DB) InsertCVE(cve *CVE) error {
	_, err := d.db.Exec(`
		INSERT INTO cve_intel (id, cve_id, source, severity, description, published_at, fetched_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, cve.ID, cve.CVEID, cve.Source, cve.Severity, cve.Description, cve.PublishedAt, cve.FetchedAt)
	return err
}

func (d *DB) InsertAsset(asset *Asset) error {
	_, err := d.db.Exec(`
		INSERT INTO assets (id, ip, hostname, asset_type, tags, affected_cves)
		VALUES (?, ?, ?, ?, ?, ?)
	`, asset.ID, asset.IP, asset.Hostname, asset.AssetType, asset.Tags, asset.AffectedCVEs)
	return err
}

func (d *DB) InsertTicket(ticket *Ticket) error {
	_, err := d.db.Exec(`
		INSERT INTO tickets (id, cve_id, asset_id, status, priority, assigned_to, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, ticket.ID, ticket.CVEID, ticket.AssetID, ticket.Status, ticket.Priority, ticket.AssignedTo, ticket.CreatedAt)
	return err
}

func (d *DB) UpdateTicketStatus(id, status string) error {
	_, err := d.db.Exec(`UPDATE tickets SET status = ?, resolved_at = ? WHERE id = ?`, status, time.Now().Format(time.RFC3339), id)
	return err
}

func (d *DB) Query(query string, args ...interface{}) (*sql.Rows, error) {
	return d.db.Query(query, args...)
}

type CVE struct {
	ID          string
	CVEID       string
	Source      string
	Severity    string
	Description string
	PublishedAt string
	FetchedAt   string
}

type Asset struct {
	ID          string
	IP          string
	Hostname    string
	AssetType   string
	Tags        string
	AffectedCVEs string
}

type Ticket struct {
	ID          string
	CVEID       string
	AssetID     string
	Status      string
	Priority    string
	AssignedTo  string
	CreatedAt   string
	ResolvedAt  string
}
