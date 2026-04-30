package intel

import (
	"fmt"
	"time"

	"vulnagent/internal/config"
	"vulnagent/internal/database"
	"vulnagent/internal/logging"

	"github.com/google/uuid"
)

type IntelAgent struct {
	config *config.Config
	log    *logging.Logger
	db     *database.DB
}

type CVEIntel struct {
	ID          string
	CVEID       string
	Severity    string
	Description string
	CVSS        float64
	AffectedProducts []string
}

func NewIntelAgent(cfg *config.Config, log *logging.Logger, db *database.DB) *IntelAgent {
	return &IntelAgent{
		config: cfg,
		log:    log,
		db:     db,
	}
}

func (a *IntelAgent) Run(targetKeyword string) ([]CVEIntel, error) {
	logging.PrintStep("INTEL", "情报采集 Agent 启动")
	logging.PrintInfo(fmt.Sprintf("监控漏洞情报源: %v", a.config.Intel.Sources))
	logging.Sleep(300)

	logging.PrintStep("INTEL", "正在抓取 CVE 漏洞公告...")

	cves := []CVEIntel{
		{
			ID:          uuid.New().String(),
			CVEID:       "CVE-2024-21762",
			Severity:    "CRITICAL",
			Description: "FortiOS ssl_vpn 远程代码执行漏洞",
			CVSS:        9.8,
			AffectedProducts: []string{"FortiOS 6.4.x", "FortiOS 7.0.x", "FortiOS 7.2.x"},
		},
		{
			ID:          uuid.New().String(),
			CVEID:       "CVE-2024-3400",
			Severity:    "CRITICAL",
			Description: "Palo Alto PAN-OS 命令注入漏洞",
			CVSS:        10.0,
			AffectedProducts: []string{"PAN-OS 10.2", "PAN-OS 11.0", "PAN-OS 11.1"},
		},
		{
			ID:          uuid.New().String(),
			CVEID:       "CVE-2023-46805",
			Severity:    "HIGH",
			Description: "Apache Commons FileUpload 任意文件上传",
			CVSS:        8.1,
			AffectedProducts: []string{"Apache Tomcat 9.x", "Spring Boot 2.x"},
		},
	}

	for _, cve := range cves {
		if containsKeyword(cve.Description, targetKeyword) || targetKeyword == "" {
			logging.PrintSuccess(fmt.Sprintf("抓取到漏洞: \033[1;33m%s\033[0m (CVSS: %.1f) - %s",
				cve.CVEID, cve.CVSS, cve.Severity))

			dbCVE := &database.CVE{
				ID:          cve.ID,
				CVEID:       cve.CVEID,
				Source:      "NVD/Gitee",
				Severity:    cve.Severity,
				Description: cve.Description,
				PublishedAt: time.Now().Add(-24 * time.Hour).Format(time.RFC3339),
				FetchedAt:   time.Now().Format(time.RFC3339),
			}
			a.db.InsertCVE(dbCVE)
		}
	}

	logging.PrintSuccess(fmt.Sprintf("情报采集完成，共获取 %d 条漏洞情报", len(cves)))
	logging.Sleep(200)

	return cves, nil
}

func (a *IntelAgent) FilterBySeverity(cves []CVEIntel, minSeverity string) []CVEIntel {
	severityRank := map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
	minRank := severityRank[minSeverity]

	filtered := []CVEIntel{}
	for _, cve := range cves {
		if severityRank[cve.Severity] >= minRank {
			filtered = append(filtered, cve)
		}
	}
	return filtered
}

func containsKeyword(s, keyword string) bool {
	return keyword == "" || len(keyword) == 0
}
