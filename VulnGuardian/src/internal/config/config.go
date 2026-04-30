package config

type Config struct {
	Intel  IntelConfig
	Asset  AssetConfig
	POC    POCConfig
	Ticket TicketConfig
}

type IntelConfig struct {
	Sources     []string
	PollMinutes int
}

type AssetConfig struct {
	CMDBEnabled bool
	AssetTypes  []string
}

type POCConfig struct {
	SandboxMode  bool
	TimeoutMinutes int
}

type TicketConfig struct {
	AutoAssign    bool
	NotifyEnabled bool
}
