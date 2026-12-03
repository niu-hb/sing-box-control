package server

import (
	"errors"
	"regexp"
	"strings"

	"sing-box-control/internal/core"
)

var routePattern = regexp.MustCompile(`^(/[a-zA-Z0-9][a-zA-Z0-9_-]*)+/$`)

func route(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return strings.TrimSuffix(value, "/") + "/"
}

func normalizeRoutes(t *core.Transport) error {
	t.PanelPath = route(t.PanelPath, core.DefaultPanelPath)
	t.SubscriptionPath = route(t.SubscriptionPath, core.DefaultSubscriptionPath)
	for _, value := range []string{t.PanelPath, t.SubscriptionPath} {
		if len(value) > 120 || !routePattern.MatchString(value) {
			return errors.New("入口路径须以 / 开头，路径段使用字母、数字、短横线或下划线")
		}
		for _, reserved := range []string{"/api/", "/rulesets/", "/assets/", "/subscription/"} {
			if strings.HasPrefix(value, reserved) {
				return errors.New("入口路径与系统保留路径冲突")
			}
		}
	}
	if strings.HasPrefix(t.PanelPath, t.SubscriptionPath) || strings.HasPrefix(t.SubscriptionPath, t.PanelPath) {
		return errors.New("面板与订阅路径不能相同或相互嵌套")
	}
	return nil
}

func (s *Server) paths() (string, string) {
	if s.access == nil {
		return core.DefaultPanelPath, core.DefaultSubscriptionPath
	}
	t := s.access.Current()
	return t.PanelPath, t.SubscriptionPath
}

func (s *Server) panelPath() string {
	panel, _ := s.paths()
	return panel
}
