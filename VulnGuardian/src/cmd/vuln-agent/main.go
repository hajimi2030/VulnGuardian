package main

import (
	"fmt"

	"vulnagent/internal/asset"
	"vulnagent/internal/coordinator"
	"vulnagent/internal/config"
	"vulnagent/internal/database"
	"vulnagent/internal/dispatcher"
	"vulnagent/internal/intel"
	"vulnagent/internal/logging"
	"vulnagent/internal/poc"
	"vulnagent/internal/ticket"
)

func main() {
	fmt.Println("╔══════════════════════════════════════════════════════════════╗")
	fmt.Println("║       VulnAgent - 漏洞情报闭环修复 Agent                       ║")
	fmt.Println("║       Vulnerability Intelligence Closure Agent                 ║")
	fmt.Println("╚══════════════════════════════════════════════════════════════╝")
	fmt.Println()

	cfg := &config.Config{
		Intel: config.IntelConfig{
			Sources: []string{"cve.mitre.org", "nvd.nist.gov", "seebug.org"},
		},
		Asset: config.AssetConfig{
			CMDBEnabled: true,
		},
		POC: config.POCConfig{
			SandboxMode: true,
		},
		Ticket: config.TicketConfig{
			AutoAssign: true,
		},
	}

	log := logging.New("info")
	db, _ := database.NewDB(":memory:", log.Logger())

	intelAgent := intel.NewIntelAgent(cfg, log, db)
	assetAgent := asset.NewAssetAgent(cfg, log, db)
	pocAgent := poc.NewPOCAgent(cfg, log, db, nil)
	ticketAgent := ticket.NewTicketAgent(cfg, log, db)

	coord := coordinator.NewCoordinator(log, intelAgent, assetAgent, pocAgent, ticketAgent)

	disp := dispatcher.NewDispatcher(log, coord)
	disp.Run()
}
