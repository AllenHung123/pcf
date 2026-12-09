package uepolicy

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/pcf/pkg/factory"
)

// TS 24.526 V17.8.0 Table 5.2.1 "UE policy part contents including a URSP
// rule", traffic descriptor component type identifier:
//
//	0 0 0 0 0 0 0 1 Match-all type
//	0 0 0 1 0 0 0 0 IPv4 remote address type
//	0 0 1 1 0 0 0 0 Protocol identifier/next header type
//	0 1 0 1 0 0 0 0 Single remote port type
//	0 1 0 1 0 0 0 1 Remote port range type
//	All other values are spare. If received they shall be interpreted as unknown.
//
// "For "IPv4 remote address type", the traffic descriptor component value
// field shall be encoded as a sequence of a four octet IPv4 address field and
// a four octet IPv4 address mask field."
func TestIPv4RemoteAddressTypeIsTable521Value(t *testing.T) {
	td, err := encodeTrafficDescriptor(factory.URSPTrafficDescriptorConfig{DestinationIPv4: "10.100.210.10/32"})
	require.NoError(t, err)
	require.Len(t, td, 9)
	require.Equal(t, byte(0x10), td[0], "IPv4 remote address type is 00010000 (0x10), not 0x20")
	require.Equal(t, []byte{10, 100, 210, 10}, td[1:5], "IPv4 address field first")
	require.Equal(t, []byte{0xff, 0xff, 0xff, 0xff}, td[5:9], "then the IPv4 address mask field")

	// The same bytes inside a complete MANAGE UE POLICY COMMAND.
	cfg := testConfig()
	cfg.Rules = []factory.URSPRuleConfig{
		{
			Precedence:                10,
			TrafficDescriptor:         factory.URSPTrafficDescriptorConfig{DestinationIPv4: "10.100.210.0/24"},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{Precedence: 10, DNN: "mec"}},
		},
		{
			Precedence:                255,
			TrafficDescriptor:         factory.URSPTrafficDescriptorConfig{MatchAll: true},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{Precedence: 10, DNN: "internet"}},
		},
	}
	command, err := EncodeManageCommand(0x80, cfg)
	require.NoError(t, err)
	require.True(t, bytes.Contains(command, []byte{0x10, 10, 100, 210, 0, 0xff, 0xff, 0xff, 0x00}))
	require.False(t, bytes.Contains(command, []byte{0x20, 10, 100, 210, 0}), "spare type 0x20 must not be sent")
}

func TestTrafficDescriptorComponentTypesFollowTable521(t *testing.T) {
	port := uint16(8080)
	for _, tc := range []struct {
		name string
		td   factory.URSPTrafficDescriptorConfig
		want []byte
	}{
		{"match-all", factory.URSPTrafficDescriptorConfig{MatchAll: true}, []byte{0x01}},
		{
			"IPv4 remote address",
			factory.URSPTrafficDescriptorConfig{DestinationIPv4: "192.0.2.0/24"},
			[]byte{0x10, 192, 0, 2, 0, 255, 255, 255, 0},
		},
		{"protocol identifier", factory.URSPTrafficDescriptorConfig{Protocol: "UDP"}, []byte{0x30, 17}},
		{"single remote port", factory.URSPTrafficDescriptorConfig{DestinationPort: &port}, []byte{0x50, 0x1f, 0x90}},
		{"remote port range", factory.URSPTrafficDescriptorConfig{
			DestinationPortRange: &factory.PortRangeConfig{Low: 5000, High: 5010},
		}, []byte{0x51, 0x13, 0x88, 0x13, 0x92}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := encodeTrafficDescriptor(tc.td)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
