package factory

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func validURSPConfig() *URSPConfig {
	ssc := uint8(1)
	return &URSPConfig{
		Source:  "local",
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

func TestURSPConfigDefaultsToSubscriberUDR(t *testing.T) {
	cfg := validURSPConfig()
	cfg.Source, cfg.Rules, cfg.UPSC = "", nil, 0
	require.NoError(t, cfg.Validate())
	require.False(t, cfg.UsesLocalRules())
	cfg.UPSC = 1
	require.ErrorContains(t, cfg.Validate(), "must be stored in UDR")
	cfg.UPSC = 0
	cfg.Source = "udr"
	cfg.Rules = validURSPConfig().Rules
	require.ErrorContains(t, cfg.Validate(), "must be stored in UDR")
	cfg.Rules = nil
	require.Equal(t, DefaultURSPRefreshInterval, cfg.RefreshIntervalDuration())
	cfg.RefreshInterval = -time.Second
	require.ErrorContains(t, cfg.Validate(), "refreshInterval")
}

func TestURSPConfigLegacyRules(t *testing.T) {
	cfg := validURSPConfig()
	cfg.Source = ""
	require.NoError(t, cfg.Validate())
	require.True(t, cfg.UsesLocalRules())
	cfg.UPSC = 1
	require.NoError(t, cfg.Validate())
	cfg.Rules[0].TrafficDescriptor.MatchAll = false
	require.ErrorContains(t, cfg.Validate(), "no supported traffic descriptor component")
}

func TestURSPConfigRejectsDuplicateRulePrecedence(t *testing.T) {
	cfg := validURSPConfig()
	cfg.Rules = append(cfg.Rules, cfg.Rules[0])
	require.ErrorContains(t, cfg.Validate(), "duplicate URSP rule precedence")
}

func TestURSPConfigRejectsUnsupportedTrafficDescriptor(t *testing.T) {
	cfg := validURSPConfig()
	cfg.Rules[0].TrafficDescriptor.MatchAll = false
	require.ErrorContains(t, cfg.Validate(), "no supported traffic descriptor component")
}

func TestURSPConfigAcceptsIPPortRulesAndMatchAllFallback(t *testing.T) {
	cfg := validURSPConfig()
	udpPort := uint16(4000)
	cfg.Rules = []URSPRuleConfig{
		{
			Precedence: 10,
			TrafficDescriptor: URSPTrafficDescriptorConfig{
				DestinationIPv4: "198.51.100.20/32",
				Protocol:        "UDP",
				DestinationPort: &udpPort,
			},
			RouteSelectionDescriptors: []RouteSelectionDescriptorConfig{{DNN: "lowlatency"}},
		},
		{
			Precedence: 20,
			TrafficDescriptor: URSPTrafficDescriptorConfig{
				DestinationIPv4:      "198.51.100.0/24",
				Protocol:             "TCP",
				DestinationPortRange: &PortRangeConfig{Low: 5000, High: 5999},
			},
			RouteSelectionDescriptors: []RouteSelectionDescriptorConfig{{DNN: "video"}},
		},
		{
			Precedence:                255,
			TrafficDescriptor:         URSPTrafficDescriptorConfig{MatchAll: true},
			RouteSelectionDescriptors: []RouteSelectionDescriptorConfig{{DNN: "video"}},
		},
	}
	require.NoError(t, cfg.Validate())
}

func TestURSPConfigRejectsInvalidTrafficDescriptors(t *testing.T) {
	port := uint16(4000)
	tests := []struct {
		name string
		td   URSPTrafficDescriptorConfig
		want string
	}{
		{"invalid IPv4", URSPTrafficDescriptorConfig{DestinationIPv4: "999.1.1.1/32"}, "invalid destination IPv4"},
		{"IPv6", URSPTrafficDescriptorConfig{DestinationIPv4: "2001:db8::/64"}, "invalid destination IPv4"},
		{"host bits", URSPTrafficDescriptorConfig{DestinationIPv4: "198.51.100.20/24"}, "host bits"},
		{"unsupported protocol", URSPTrafficDescriptorConfig{Protocol: "SCTP"}, "unsupported protocol"},
		{"match all components", URSPTrafficDescriptorConfig{MatchAll: true, Protocol: "UDP"}, "match-all cannot be combined"},
		{"port and range", URSPTrafficDescriptorConfig{DestinationPort: &port, DestinationPortRange: &PortRangeConfig{Low: 1, High: 2}}, "mutually exclusive"},
		{"zero port", URSPTrafficDescriptorConfig{DestinationPort: new(uint16)}, "between 1 and 65535"},
		{"reversed range", URSPTrafficDescriptorConfig{DestinationPortRange: &PortRangeConfig{Low: 5000, High: 4000}}, "low limit"},
		{"single-value range", URSPTrafficDescriptorConfig{DestinationPortRange: &PortRangeConfig{Low: 5000, High: 5000}}, "low limit"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validURSPConfig()
			cfg.Rules[0].TrafficDescriptor = test.td
			require.ErrorContains(t, cfg.Validate(), test.want)
		})
	}
}

func TestURSPConfigRejectsMatchAllBeforeSpecificRule(t *testing.T) {
	cfg := validURSPConfig()
	cfg.Rules[0].Precedence = 10
	cfg.Rules = append(cfg.Rules, URSPRuleConfig{
		Precedence:                20,
		TrafficDescriptor:         URSPTrafficDescriptorConfig{Protocol: "TCP"},
		RouteSelectionDescriptors: []RouteSelectionDescriptorConfig{{DNN: "video"}},
	})
	require.ErrorContains(t, cfg.Validate(), "must be lower priority")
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

func TestURSPFallbackValidation(t *testing.T) {
	cfg := validURSPConfig()
	cfg.Fallback = &URSPFallback{UPSC: 1, Rules: cfg.Rules}
	require.ErrorContains(t, cfg.Validate(), "requires UDR mode")
	cfg.Source, cfg.Rules = "", nil
	require.NoError(t, cfg.Validate())
	require.False(t, cfg.UsesLocalRules())
	cfg.Fallback.Rules = nil
	require.ErrorContains(t, cfg.Validate(), "invalid URSP fallback")
}
