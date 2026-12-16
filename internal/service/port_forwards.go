package service

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hygkui/v5vpn-rea-client/internal/config"
	"github.com/hygkui/v5vpn-rea-client/internal/proxy"
)

const portForwardsFile = "port-forwards.json"

func portForwardsPath() string {
	dir := config.UserDataDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, portForwardsFile)
}

func loadPortForwardRules() []proxy.PortForwardRule {
	p := portForwardsPath()
	if p == "" {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var rules []proxy.PortForwardRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil
	}
	return rules
}

func savePortForwardRules(rules []proxy.PortForwardRule) error {
	p := portForwardsPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0o600)
}

// GetPortForwards returns all configured port-forward rules with live status.
func (s *VPNService) GetPortForwards() []proxy.PortForwardStatus {
	rules := loadPortForwardRules()
	s.mu.Lock()
	pm := s.ProxyMgr
	s.mu.Unlock()
	if pm != nil {
		return pm.PortForwardStatuses(rules)
	}
	out := make([]proxy.PortForwardStatus, 0, len(rules))
	for _, r := range rules {
		out = append(out, proxy.PortForwardStatus{
			PortForwardRule: r,
			ListenAddr:      fmt.Sprintf("127.0.0.1:%d", r.LocalPort),
			Status:          "Stopped",
		})
	}
	return out
}

// SavePortForwards validates, persists, and immediately applies port-forward rules.
func (s *VPNService) SavePortForwards(rules []proxy.PortForwardRule) ([]proxy.PortForwardStatus, error) {
	seenPorts := make(map[int]string)
	cleaned := make([]proxy.PortForwardRule, 0, len(rules))
	for i, r := range rules {
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			r.ID = fmt.Sprintf("pf-%d-%d", r.LocalPort, i+1)
		}
		r.Name = strings.TrimSpace(r.Name)
		r.RemoteHost = strings.TrimSpace(r.RemoteHost)
		if r.LocalPort <= 0 || r.LocalPort > 65535 {
			return nil, fmt.Errorf("本地端口无效: %d", r.LocalPort)
		}
		if r.RemoteHost == "" {
			return nil, fmt.Errorf("目标地址不能为空")
		}
		if r.RemotePort <= 0 || r.RemotePort > 65535 {
			return nil, fmt.Errorf("目标端口无效: %d", r.RemotePort)
		}
		if r.Name == "" {
			r.Name = fmt.Sprintf("%s:%d", r.RemoteHost, r.RemotePort)
		}
		if r.Enabled {
			if prev, dup := seenPorts[r.LocalPort]; dup {
				return nil, fmt.Errorf("本地端口 %d 重复（与 %s 冲突）", r.LocalPort, prev)
			}
			seenPorts[r.LocalPort] = r.Name
		}
		cleaned = append(cleaned, r)
	}

	if err := savePortForwardRules(cleaned); err != nil {
		return nil, fmt.Errorf("保存端口转发配置失败: %w", err)
	}

	s.mu.Lock()
	pm := s.ProxyMgr
	s.mu.Unlock()
	if pm != nil {
		return pm.ApplyPortForwards(cleaned), nil
	}
	return s.GetPortForwards(), nil
}

func (s *VPNService) syncPortForwards() {
	rules := loadPortForwardRules()
	if len(rules) == 0 {
		return
	}
	s.mu.Lock()
	pm := s.ProxyMgr
	s.mu.Unlock()
	if pm != nil {
		pm.ApplyPortForwards(rules)
	}
}
