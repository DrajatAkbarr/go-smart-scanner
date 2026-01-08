package models

type ScanReport struct {
	Target      string       `json:"target"`
	ScanTime    string       `json:"scan_time"`
	WAFDetected bool         `json:"waf_detected"`
	OpenPorts   []PortResult `json:"open_ports"`
	Vulns       []string     `json:"vulnerabilities"`
	HiddenDirs  []string     `json:"hidden_directories"`
	RobotsIntel []string     `json:"robots_intelligence"`
}

type PortResult struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Banner  string `json:"banner"`
}
