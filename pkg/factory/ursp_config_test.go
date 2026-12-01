package factory

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func validURSPConfig() *URSPConfig {
	ssc := uint8(1)
	return &URSPConfig{
		Enabled: true,
		PlmnID:  PLMNConfig{MCC: "001", MNC: "01"},
		Rules: []URSPRuleConfig{{
			TrafficDescriptor: URSPTrafficDescriptorConfig{MatchAll: true},
			RouteSelectionDescriptors: []RouteSelectionDescriptorConfig{{
				SSCMode: &ssc,
			}},
		}},
	}
}

func TestURSPConfigValidate(t *testing.T) {
	require.NoError(t, validURSPConfig().Validate())
}

func TestURSPConfigRejectsDuplicateRulePrecedence(t *testing.T) {
	cfg := validURSPConfig()
	cfg.Rules = append(cfg.Rules, cfg.Rules[0])
	require.ErrorContains(t, cfg.Validate(), "duplicate URSP rule precedence")
}

func TestURSPConfigRejectsUnsupportedTrafficDescriptor(t *testing.T) {
	cfg := validURSPConfig()
	cfg.Rules[0].TrafficDescriptor.MatchAll = false
	require.ErrorContains(t, cfg.Validate(), "no supported traffic descriptor")
}

func TestURSPConfigRejectsInvalidComponents(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*URSPConfig)
		want   string
	}{
		{"PLMN", func(c *URSPConfig) { c.PlmnID.MNC = "1" }, "MNC"},
		{"SD", func(c *URSPConfig) {
			c.Rules[0].RouteSelectionDescriptors[0].SNSSAI = &SNSSAIConfig{SST: 1, SD: "xyz"}
		}, "six hexadecimal digits"},
		{"DNN", func(c *URSPConfig) { c.Rules[0].RouteSelectionDescriptors[0].DNN = "bad_label" }, "invalid DNN"},
		{"PDU type", func(c *URSPConfig) {
			c.Rules[0].RouteSelectionDescriptors[0].PduSessionType = "bogus"
		}, "unsupported PDU session type"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validURSPConfig()
			test.mutate(cfg)
			require.ErrorContains(t, cfg.Validate(), test.want)
		})
	}
}
