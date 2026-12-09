package factory

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TS 24.526 V17.8.0 Table 5.2.1: "For "IPv4 remote address type", the traffic
// descriptor component value field shall be encoded as a sequence of a four
// octet IPv4 address field and a four octet IPv4 address mask field."
func TestURSPConfigRejectsIPv4MappedIPv6DestinationPrefix(t *testing.T) {
	for _, prefix := range []string{"::ffff:10.100.210.0/120", "::ffff:10.100.210.10/128", "::FFFF:192.0.2.0/120"} {
		t.Run(prefix, func(t *testing.T) {
			cfg := validURSPConfig()
			cfg.Rules[0].Precedence = 255
			cfg.Rules = append([]URSPRuleConfig{{
				Precedence:                10,
				TrafficDescriptor:         URSPTrafficDescriptorConfig{DestinationIPv4: prefix},
				RouteSelectionDescriptors: []RouteSelectionDescriptorConfig{{DNN: "mec"}},
			}}, cfg.Rules...)
			require.ErrorContains(t, cfg.Validate(), "must be written as a.b.c.d/n")
		})
	}
}

func TestURSPConfigAcceptsDottedQuadDestinationPrefix(t *testing.T) {
	for _, prefix := range []string{"10.100.210.0/24", "10.100.210.10/32", "0.0.0.0/0"} {
		t.Run(prefix, func(t *testing.T) {
			cfg := validURSPConfig()
			cfg.Rules[0].Precedence = 255
			cfg.Rules = append([]URSPRuleConfig{{
				Precedence:                10,
				TrafficDescriptor:         URSPTrafficDescriptorConfig{DestinationIPv4: prefix},
				RouteSelectionDescriptors: []RouteSelectionDescriptorConfig{{DNN: "mec"}},
			}}, cfg.Rules...)
			require.NoError(t, cfg.Validate())
		})
	}
}
