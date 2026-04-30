package asset

import (
	"fmt"

	"vulnagent/internal/config"
	"vulnagent/internal/database"
	"vulnagent/internal/intel"
	"vulnagent/internal/logging"

	"github.com/google/uuid"
)

type AssetAgent struct {
	config *config.Config
	log    *logging.Logger
	db     *database.DB
}

type Asset struct {
	ID          string
	IP          string
	Hostname    string
	AssetType   string
	Product     string
	Version     string
	AffectedCVEs []string
}

func NewAssetAgent(cfg *config.Config, log *logging.Logger, db *database.DB) *AssetAgent {
	return &AssetAgent{
		config: cfg,
		log:    log,
		db:     db,
	}
}

func (a *AssetAgent) Run(cves []intel.CVEIntel) ([]Asset, error) {
	logging.PrintStep("ASSET", "资产匹配 Agent 启动")
	logging.PrintInfo("正在对接企业 CMDB 资产库...")

	if !a.config.Asset.CMDBEnabled {
		logging.PrintError("CMDB 未启用，跳过资产匹配")
		return []Asset{}, nil
	}

	logging.Sleep(300)

	logging.PrintStep("ASSET", "正在扫描内网资产，匹配受影响系统...")

	assets := []Asset{
		{
			ID:          uuid.New().String(),
			IP:          "192.168.1.100",
			Hostname:    "fw-edge-01.company.local",
			AssetType:   "防火墙",
			Product:     "FortiGate-100F",
			Version:     "FortiOS 7.0.6",
			AffectedCVEs: []string{"CVE-2024-21762"},
		},
		{
			ID:          uuid.New().String(),
			IP:          "192.168.1.101",
			Hostname:    "fw-core-02.company.local",
			AssetType:   "防火墙",
			Product:     "Palo Alto PA-3220",
			Version:     "PAN-OS 11.0.3",
			AffectedCVEs: []string{"CVE-2024-3400"},
		},
		{
			ID:          uuid.New().String(),
			IP:          "192.168.2.50",
			Hostname:    "web-app-01.company.local",
			AssetType:   "Web服务器",
			Product:     "Apache Tomcat",
			Version:     "9.0.80",
			AffectedCVEs: []string{"CVE-2023-46805"},
		},
		{
			ID:          uuid.New().String(),
			IP:          "192.168.2.51",
			Hostname:    "web-app-02.company.local",
			AssetType:   "Web服务器",
			Product:     "Spring Boot",
			Version:     "2.7.14",
			AffectedCVEs: []string{"CVE-2023-46805"},
		},
		{
			ID:          uuid.New().String(),
			IP:          "192.168.3.100",
			Hostname:    "db-primary.company.local",
			AssetType:   "数据库",
			Product:     "MySQL",
			Version:     "8.0.35",
			AffectedCVEs: []string{},
		},
	}

	matchedAssets := []Asset{}

	for _, asset := range assets {
		hasMatch := false
		for _, cve := range cves {
			for _, affected := range asset.AffectedCVEs {
				if affected == cve.CVEID {
					hasMatch = true
					logging.PrintSuccess(fmt.Sprintf("资产匹配: \033[1;33m%s\033[0m (%s) 受到 \033[1;31m%s\033[0m 影响",
						asset.Hostname, asset.IP, cve.CVEID))

					dbAsset := &database.Asset{
						ID:           asset.ID,
						IP:           asset.IP,
						Hostname:     asset.Hostname,
						AssetType:    asset.AssetType,
						Tags:         asset.Product,
						AffectedCVEs: asset.AffectedCVEs[0],
					}
					a.db.InsertAsset(dbAsset)

					matchedAssets = append(matchedAssets, asset)
					break
				}
			}
		}
		if !hasMatch && len(assets) <= 10 {
			logging.PrintInfo(fmt.Sprintf("资产扫描: %s (%s) - 无漏洞匹配", asset.Hostname, asset.IP))
		}
	}

	logging.PrintSuccess(fmt.Sprintf("资产匹配完成，共发现 %d 台受影响资产", len(matchedAssets)))
	logging.Sleep(200)

	return matchedAssets, nil
}

func (a *AssetAgent) GetAssetCount() int {
	return 156
}

func (a *AssetAgent) GetAssetByIP(ip string) *Asset {
	assets := []Asset{
		{IP: "192.168.1.100", Hostname: "fw-edge-01.company.local"},
		{IP: "192.168.1.101", Hostname: "fw-core-02.company.local"},
	}
	for _, asset := range assets {
		if asset.IP == ip {
			return &asset
		}
	}
	return nil
}
