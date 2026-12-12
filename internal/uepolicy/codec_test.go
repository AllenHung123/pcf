package uepolicy

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/pcf/pkg/factory"
)

func uint8Ptr(value uint8) *uint8 { return &value }

func testConfig() factory.URSPConfig {
	return factory.URSPConfig{
		Source:  "local",
		Enabled: true,
		PlmnID:  factory.PLMNConfig{MCC: "001", MNC: "01"},
		UPSC:    1,
		Rules: []factory.URSPRuleConfig{{
			Precedence:        10,
			TrafficDescriptor: factory.URSPTrafficDescriptorConfig{MatchAll: true},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{
				Precedence:     20,
				SSCMode:        uint8Ptr(1),
				DNN:            "internet",
				PduSessionType: "IPV4",
			}},
		}},
	}
}

func TestEncodeManageCommand(t *testing.T) {
	got, err := EncodeManageCommand(0x2a, testConfig())
	require.NoError(t, err)

	// Independently derived from TS 24.501 D.5/D.6 and TS 24.526 5.2.
	want, err := hex.DecodeString(
		"2a01" +
			"0028" +
			"0026" + "00f110" +
			"0021" + "0001" +
			"001d" + "01" +
			"001a" + "0a" + "0001" + "01" + "0014" +
			"0012" + "14" + "000f" + "0101" + "0409" + "08696e7465726e6574" + "0801",
	)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestEncodeManageCommandThreeDigitMNCAndSNSSAI(t *testing.T) {
	cfg := testConfig()
	cfg.PlmnID = factory.PLMNConfig{MCC: "310", MNC: "260"}
	cfg.Rules[0].RouteSelectionDescriptors[0].SNSSAI = &factory.SNSSAIConfig{SST: 1, SD: "010203"}

	got, err := EncodeManageCommand(1, cfg)
	require.NoError(t, err)
	// The PLMN follows the sublist length and uses TS 24.501 BCD order.
	require.Equal(t, []byte{0x13, 0x00, 0x62}, got[6:9])
	require.True(t, bytes.Contains(got, []byte{rsdComponentSNSSAI, 4, 1, 1, 2, 3}))
}

func TestEncodeManageCommandRejectsReservedPTI(t *testing.T) {
	_, err := EncodeManageCommand(0, testConfig())
	require.EqualError(t, err, "PTI 0 is reserved")
}

func TestEncodeIPPortTrafficDescriptorsAndPrecedenceOrdering(t *testing.T) {
	udpPort := uint16(4000)
	tcpPort := uint16(5201)
	rules := []factory.URSPRuleConfig{
		{
			Precedence:                255,
			TrafficDescriptor:         factory.URSPTrafficDescriptorConfig{MatchAll: true},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{Precedence: 10, DNN: "video"}},
		},
		{
			Precedence: 20,
			TrafficDescriptor: factory.URSPTrafficDescriptorConfig{
				DestinationIPv4: "198.51.100.10/32", Protocol: "TCP", DestinationPort: &tcpPort,
			},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{Precedence: 10, DNN: "video"}},
		},
		{
			Precedence: 10,
			TrafficDescriptor: factory.URSPTrafficDescriptorConfig{
				DestinationIPv4: "198.51.100.20/32", Protocol: "UDP", DestinationPort: &udpPort,
			},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{Precedence: 10, DNN: "lowlatency"}},
		},
	}

	got, err := EncodeURSPRules(rules)
	require.NoError(t, err)

	// TS 24.526 V17.8.0 Table 5.2.1: IPv4 remote address (0x10), protocol
	// (0x30), and single remote port (0x50), with the mask and port in network
	// byte order.
	wantFirstRule, err := hex.DecodeString(
		"0025" + "0a" + "000e" +
			"10c6336414ffffffff" + "3011" + "500fa0" +
			"0012" + "0010" + "0a" + "000d" + "040b0a6c6f776c6174656e6379",
	)
	require.NoError(t, err)
	require.True(t, bytes.HasPrefix(got, wantFirstRule), "rules must be encoded from highest to lowest precedence")

	firstLen := int(got[0])<<8 | int(got[1])
	second := got[2+firstLen:]
	require.Equal(t, byte(20), second[2])
	secondLen := int(second[0])<<8 | int(second[1])
	third := second[2+secondLen:]
	require.Equal(t, byte(255), third[2])
	require.True(t, bytes.Contains(got, []byte{trafficDescriptorProtocol, 6}))
	require.True(t, bytes.Contains(got, []byte{trafficDescriptorSingleRemotePort, 0x14, 0x51}))
}

func TestEncodeDestinationPortRange(t *testing.T) {
	rules := []factory.URSPRuleConfig{{
		Precedence: 1,
		TrafficDescriptor: factory.URSPTrafficDescriptorConfig{
			DestinationIPv4:      "203.0.113.0/24",
			Protocol:             "UDP",
			DestinationPortRange: &factory.PortRangeConfig{Low: 4000, High: 4010},
		},
		RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{DNN: "video"}},
	}}
	got, err := EncodeURSPRules(rules)
	require.NoError(t, err)
	require.True(t, bytes.Contains(got, []byte{trafficDescriptorIPv4Remote, 203, 0, 113, 0, 255, 255, 255, 0}))
	require.True(t, bytes.Contains(got, []byte{trafficDescriptorRemotePortRange, 0x0f, 0xa0, 0x0f, 0xaa}))
}

func TestEncodeRSDPrecedenceOrdering(t *testing.T) {
	rules := []factory.URSPRuleConfig{{
		TrafficDescriptor: factory.URSPTrafficDescriptorConfig{MatchAll: true},
		RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{
			{Precedence: 20, DNN: "video"},
			{Precedence: 10, DNN: "lowlatency"},
		},
	}}
	got, err := EncodeURSPRules(rules)
	require.NoError(t, err)
	// Rule header is 2-byte rule length, precedence, 2-byte TD length,
	// one-byte match-all, and 2-byte RSD list length. The first RSD starts next.
	require.Equal(t, byte(10), got[10])
}

func TestDecodeComplete(t *testing.T) {
	rsp, err := DecodeResponse([]byte{0x2a, MessageTypeManageComplete})
	require.NoError(t, err)
	require.Equal(t, byte(0x2a), rsp.PTI)
	require.Empty(t, rsp.Results)
}

func TestDecodeRejectResults(t *testing.T) {
	rsp, err := DecodeResponse([]byte{
		0x2a, MessageTypeManageReject,
		0x00, 0x09,
		0x01, 0x00, 0xf1, 0x10,
		0x00, 0x01, 0x00, 0x02, 0x6f,
	})
	require.NoError(t, err)
	require.Equal(t, []ManagementResult{{
		PLMN:                   factory.PLMNConfig{MCC: "001", MNC: "01"},
		UPSC:                   1,
		FailedInstructionOrder: 2,
		Cause:                  0x6f,
	}}, rsp.Results)
}

func TestDecodeResponseRejectsLengthMismatch(t *testing.T) {
	_, err := DecodeResponse([]byte{1, MessageTypeManageReject, 0, 9, 1})
	require.ErrorContains(t, err, "management result length")
}

func TestDecodeRejectReservedPTIEmptyAndDuplicateResults(t *testing.T) {
	valid := []byte{1, 3, 0, 9, 1, 0, 0xf1, 0x10, 0, 1, 0, 1, 0x6f}
	for n := 0; n < len(valid); n++ {
		_, err := DecodeResponse(valid[:n])
		require.Error(t, err, "truncation at %d", n)
	}
	for _, pti := range []byte{0, 255} {
		_, err := DecodeResponse([]byte{pti, 2})
		require.Error(t, err)
		_, err = EncodeManageCommand(pti, testConfig())
		require.Error(t, err)
	}
	_, err := DecodeResponse([]byte{1, 3, 0, 0})
	require.Error(t, err)
	duplicate := append(append([]byte(nil), valid...), valid[8:]...)
	duplicate[3] = 14
	duplicate[4] = 2
	_, err = DecodeResponse(duplicate)
	require.ErrorContains(t, err, "duplicate")
	valid[len(valid)-1] = 0x01
	response, err := DecodeResponse(valid)
	require.NoError(t, err)
	require.Equal(t, byte(0x6f), response.Results[0].Cause, "D.6.3 normalizes unknown causes")
}

func FuzzDecodeResponse(f *testing.F) {
	f.Add([]byte{1, 2})
	f.Add([]byte{1, 3, 0, 9, 1, 0, 0xf1, 0x10, 0, 1, 0, 1, 0x6f})
	f.Fuzz(func(t *testing.T, data []byte) {
		response, err := DecodeResponse(data)
		if err == nil {
			require.NotZero(t, response.PTI)
			require.NotEqual(t, byte(255), response.PTI)
			if response.Type == MessageTypeManageReject {
				require.NotEmpty(t, response.Results)
			}
		}
	})
}
