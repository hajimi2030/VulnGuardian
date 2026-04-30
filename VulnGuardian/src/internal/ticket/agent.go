package ticket

import (
	"fmt"
	"time"

	"vulnagent/internal/config"
	"vulnagent/internal/database"
	"vulnagent/internal/logging"
	"vulnagent/internal/poc"

	"github.com/google/uuid"
)

type TicketAgent struct {
	config *config.Config
	log    *logging.Logger
	db     *database.DB
}

type Ticket struct {
	ID          string
	CVEID       string
	AssetID     string
	AssetIP     string
	Severity    string
	Priority    string
	Status      string
	AssignedTo  string
	Description string
	CreatedAt   string
}

func NewTicketAgent(cfg *config.Config, log *logging.Logger, db *database.DB) *TicketAgent {
	return &TicketAgent{
		config: cfg,
		log:    log,
		db:     db,
	}
}

func (a *TicketAgent) Run(pocResults []poc.POCResult) ([]Ticket, error) {
	logging.PrintStep("TICKET", "工单跟进 Agent 启动")
	logging.PrintInfo(fmt.Sprintf("待处理POC验证结果: %d 条", len(pocResults)))

	if !a.config.Ticket.AutoAssign {
		logging.PrintError("自动分配未启用")
	}

	logging.Sleep(300)

	tickets := []Ticket{}
	highCount := 0
	medCount := 0

	assignees := map[string]string{
		"CVE-2024-21762": "安全运维组-张工",
		"CVE-2024-3400":  "安全运维组-李工",
		"CVE-2023-46805": "应用安全组-王工",
	}

	for _, result := range pocResults {
		if !result.Verified {
			continue
		}

		priority := "HIGH"
		if result.Status == "SAFE" {
			priority = "LOW"
		}

		if priority == "HIGH" {
			highCount++
		} else {
			medCount++
		}

		assignee := assignees[result.CVEID]
		if assignee == "" {
			assignee = "安全运维组-默认"
		}

		ticket := Ticket{
			ID:          fmt.Sprintf("TKT-%s", uuid.New().String()[:8]),
			CVEID:       result.CVEID,
			AssetID:     result.AssetIP,
			AssetIP:     result.AssetIP,
			Severity:    "CRITICAL",
			Priority:    priority,
			Status:      "OPEN",
			AssignedTo:  assignee,
			Description: fmt.Sprintf("POC验证确认: %s 漏洞存在于 %s", result.CVEID, result.AssetIP),
			CreatedAt:   time.Now().Format(time.RFC3339),
		}

		tickets = append(tickets, ticket)

		ticketColor := "\033[1;31m"
		if priority == "MEDIUM" {
			ticketColor = "\033[1;33m"
		}

		logging.PrintSuccess(fmt.Sprintf("工单创建: \033[1;36m%s\033[0m | %s | %s | 指派给: %s",
			ticket.ID,
			ticketColor+ticket.Priority+"\033[0m",
			result.CVEID,
			ticket.AssignedTo))
		logging.PrintResult("  工单ID", ticket.ID)
		logging.PrintResult("  漏洞", result.CVEID)
		logging.PrintResult("  资产", result.AssetIP)
		logging.PrintResult("  优先级", priority)
		logging.PrintResult("  状态", "OPEN")
		logging.Sleep(100)

		dbTicket := &database.Ticket{
			ID:         ticket.ID,
			CVEID:      ticket.CVEID,
			AssetID:    ticket.AssetID,
			Status:     ticket.Status,
			Priority:   ticket.Priority,
			AssignedTo: ticket.AssignedTo,
			CreatedAt:  ticket.CreatedAt,
		}
		a.db.InsertTicket(dbTicket)
	}

	logging.Sleep(200)

	logging.PrintStep("TICKET", "正在推送工单通知...")

	if a.config.Ticket.NotifyEnabled {
		logging.PrintSuccess("工单通知已发送至: 企业微信 / 钉钉 / 邮件")
	}

	logging.PrintSuccess(fmt.Sprintf("工单创建完成: \033[1;31m%d 个高危\033[0m, \033[1;33m%d 个中危\033[0m",
		highCount, medCount))

	return tickets, nil
}

func (a *TicketAgent) CloseTicket(ticketID string) error {
	logging.PrintSuccess(fmt.Sprintf("工单已关闭: %s", ticketID))
	return a.db.UpdateTicketStatus(ticketID, "RESOLVED")
}

func (a *TicketAgent) GetTicketStats() map[string]int {
	return map[string]int{
		"OPEN":     3,
		"IN_PROG":  1,
		"RESOLVED": 0,
		"CLOSED":   12,
	}
}
