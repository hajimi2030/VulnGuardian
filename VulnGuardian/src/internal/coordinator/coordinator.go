package coordinator

import (
	"vulnagent/internal/asset"
	"vulnagent/internal/intel"
	"vulnagent/internal/logging"
	"vulnagent/internal/poc"
	"vulnagent/internal/ticket"
)

type Coordinator struct {
	log         *logging.Logger
	intelAgent  *intel.IntelAgent
	assetAgent  *asset.AssetAgent
	pocAgent    *poc.POCAgent
	ticketAgent *ticket.TicketAgent
}

func NewCoordinator(
	log *logging.Logger,
	intelAgent *intel.IntelAgent,
	assetAgent *asset.AssetAgent,
	pocAgent *poc.POCAgent,
	ticketAgent *ticket.TicketAgent,
) *Coordinator {
	return &Coordinator{
		log:         log,
		intelAgent:  intelAgent,
		assetAgent:  assetAgent,
		pocAgent:    pocAgent,
		ticketAgent: ticketAgent,
	}
}

func (c *Coordinator) RunWorkflow(targetKeyword string) {
	logging.PrintHeader("多 Agent 协作工作流启动")

	logging.Sleep(500)

	cves, _ := c.intelAgent.Run(targetKeyword)

	filtered := c.intelAgent.FilterBySeverity(cves, "HIGH")

	assets, _ := c.assetAgent.Run(filtered)

	pocResults := []poc.POCResult{}
	cveAssets := make(map[string][]string)

	for _, asset := range assets {
		for _, cveID := range asset.AffectedCVEs {
			cveAssets[cveID] = append(cveAssets[cveID], asset.IP)
		}
	}

	if len(cveAssets) > 0 {
		pocResults, _ = c.pocAgent.BatchVerify(cveAssets)
	}

	tickets, _ := c.ticketAgent.Run(pocResults)

	logging.PrintHeader("工作流执行完成")
	logging.PrintResult("获取漏洞情报", string(rune(len(cves)))+" 条")
	logging.PrintResult("匹配受影响资产", string(rune(len(assets)))+" 台")
	logging.PrintResult("生成工单", string(rune(len(tickets)))+" 张")
}
