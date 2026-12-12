// Package uepolicy implements the Release 17 UE policy binary formats used by
// PCF. It supports URSP policy sections from UDR and an explicit local demo
// subset exposed by the configuration package.
package uepolicy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/pkg/factory"
)

// EncodeUDRManageCommand wraps the UE policy section contents stored by UDR
// in the TS 24.501 management list. The UPSI is five octets: PLMN and UPSC.
// Only sections for the configured home PLMN are delivered in this scope.
func EncodeUDRManageCommand(
	pti byte, plmn factory.PLMNConfig, set *models.Udr_DR_UePolicySet,
) ([]byte, []uint16, error) {
	return encodeUDRManageCommand(pti, plmn, set, nil, false)
}

// EncodeUDRDeltaCommand adds/updates the sections missing from the UE and
// removes UE-reported UPSIs absent from the desired UDR set for this PLMN.
// A nil command means that no management instruction is required.
func EncodeUDRDeltaCommand(
	pti byte, plmn factory.PLMNConfig, set *models.Udr_DR_UePolicySet, held map[string]bool,
) ([]byte, []uint16, error) {
	return encodeUDRManageCommand(pti, plmn, set, held, true)
}

func UPSIBelongsToPLMN(key string, plmn factory.PLMNConfig) (bool, error) {
	identifier, err := base64.StdEncoding.Strict().DecodeString(key)
	if err != nil || len(identifier) != 5 {
		return false, fmt.Errorf("invalid UPSI %q", key)
	}
	encodedPLMN, err := encodePLMN(plmn)
	if err != nil {
		return false, err
	}
	return bytes.Equal(identifier[:3], encodedPLMN), nil
}

func encodeUDRManageCommand(
	pti byte, plmn factory.PLMNConfig, set *models.Udr_DR_UePolicySet, held map[string]bool, known bool,
) ([]byte, []uint16, error) {
	if pti < 0x80 || pti > 0xfe {
		return nil, nil, fmt.Errorf("invalid PCF PTI %d", pti)
	}
	if set == nil || (!known && len(set.UePolicySections) == 0) {
		return nil, nil, fmt.Errorf("UDR UE policy set has no sections")
	}
	encodedPLMN, err := encodePLMN(plmn)
	if err != nil {
		return nil, nil, err
	}
	var keys []string
	for key := range set.UePolicySections {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var instructions []byte
	var upscs []uint16
	seen := make(map[uint16]bool)
	desired := make(map[string]bool)
	for _, key := range keys {
		section := set.UePolicySections[key]
		if section.Upsi != key {
			return nil, nil, fmt.Errorf("UDR UE policy section UPSI differs from map key")
		}
		upsi, err := base64.StdEncoding.Strict().DecodeString(key)
		if err != nil || len(upsi) != 5 {
			return nil, nil, fmt.Errorf("invalid UDR UPSI %q", key)
		}
		if !bytes.Equal(upsi[:3], encodedPLMN) {
			continue
		}
		desired[key] = true
		upsc := binary.BigEndian.Uint16(upsi[3:])
		if seen[upsc] {
			return nil, nil, fmt.Errorf("duplicate UDR UPSC %d", upsc)
		}
		seen[upsc] = true
		contents, err := base64.StdEncoding.Strict().DecodeString(section.UePolicySectionInfo)
		if err != nil || len(contents) == 0 {
			return nil, nil, fmt.Errorf("invalid UDR section contents for UPSC %d", upsc)
		}
		// This implementation provisions URSP only. Reject other policy part
		// types instead of silently forwarding an unsupported policy.
		for remaining := contents; len(remaining) != 0; {
			if len(remaining) < 4 {
				return nil, nil, fmt.Errorf("truncated UDR section for UPSC %d", upsc)
			}
			n := int(binary.BigEndian.Uint16(remaining[:2]))
			if n < 2 || n+2 > len(remaining) || remaining[2] != policyPartTypeURSP {
				return nil, nil, fmt.Errorf("unsupported or malformed UDR policy part for UPSC %d", upsc)
			}
			remaining = remaining[n+2:]
		}
		if known && held[key] {
			continue
		}
		instruction, err := length16(append(append([]byte{}, upsi[3:]...), contents...))
		if err != nil {
			return nil, nil, err
		}
		instructions = append(instructions, instruction...)
		upscs = append(upscs, upsc)
	}
	if known {
		var obsolete []string
		for key := range held {
			if !desired[key] {
				obsolete = append(obsolete, key)
			}
		}
		sort.Strings(obsolete)
		for _, key := range obsolete {
			upsi, err := base64.StdEncoding.Strict().DecodeString(key)
			if err != nil || len(upsi) != 5 {
				return nil, nil, fmt.Errorf("invalid UE-reported UPSI %q", key)
			}
			if !bytes.Equal(upsi[:3], encodedPLMN) {
				continue
			}
			upsc := binary.BigEndian.Uint16(upsi[3:])
			instruction, err := length16(upsi[3:]) // no contents means delete
			if err != nil {
				return nil, nil, err
			}
			instructions = append(instructions, instruction...)
			upscs = append(upscs, upsc)
		}
	}
	if len(upscs) == 0 {
		if known {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("UDR UE policy set has no sections for configured PLMN")
	}
	sublist, err := length16(append(encodedPLMN, instructions...))
	if err != nil {
		return nil, nil, err
	}
	list, err := length16(sublist)
	if err != nil {
		return nil, nil, err
	}
	if len(list)+2 > 65535 {
		return nil, nil, fmt.Errorf("MANAGE UE POLICY COMMAND exceeds 65535 octets")
	}
	return append([]byte{pti, MessageTypeManageCommand}, list...), upscs, nil
}

const (
	MessageTypeManageCommand  byte = 0x01
	MessageTypeManageComplete byte = 0x02
	MessageTypeManageReject   byte = 0x03

	// Traffic descriptor component type identifiers, TS 24.526 V17.8.0
	// Table 5.2.1: 00000001 match-all, 00010000 IPv4 remote address,
	// 00110000 protocol identifier/next header, 01010000 single remote port,
	// 01010001 remote port range. 0x20 is spare in that list and a UE shall
	// interpret it as unknown.
	trafficDescriptorMatchAll         byte = 0x01
	trafficDescriptorIPv4Remote       byte = 0x10
	trafficDescriptorProtocol         byte = 0x30
	trafficDescriptorSingleRemotePort byte = 0x50
	trafficDescriptorRemotePortRange  byte = 0x51
	rsdComponentSSCMode               byte = 0x01
	rsdComponentSNSSAI                byte = 0x02
	rsdComponentDNN                   byte = 0x04
	rsdComponentPDUSession            byte = 0x08
	policyPartTypeURSP                byte = 0x01
)

type ManagementResult struct {
	PLMN                   factory.PLMNConfig
	UPSC                   uint16
	FailedInstructionOrder uint16
	Cause                  byte
}

type Response struct {
	PTI     byte
	Type    byte
	Results []ManagementResult
}

// EncodeManageCommand produces a MANAGE UE POLICY COMMAND payload suitable
// for the UPDP binary N1 part. PTI is allocated by the transaction manager;
// this codec never chooses or reuses one itself.
func EncodeManageCommand(pti byte, cfg factory.URSPConfig) ([]byte, error) {
	if pti == 0 || pti == 255 {
		return nil, fmt.Errorf("PTI %d is reserved", pti)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	part, err := encodeURSPPart(cfg.Rules)
	if err != nil {
		return nil, err
	}
	instructionBody := make([]byte, 2, 2+len(part))
	binary.BigEndian.PutUint16(instructionBody, cfg.UPSC)
	instructionBody = append(instructionBody, part...)
	instruction, err := length16(instructionBody)
	if err != nil {
		return nil, fmt.Errorf("instruction: %w", err)
	}
	plmn, err := encodePLMN(cfg.PlmnID)
	if err != nil {
		return nil, err
	}
	sublist, err := length16(append(plmn, instruction...))
	if err != nil {
		return nil, fmt.Errorf("management sublist: %w", err)
	}
	list, err := length16(sublist)
	if err != nil {
		return nil, fmt.Errorf("management list: %w", err)
	}
	if len(list)+2 > 65535 {
		return nil, fmt.Errorf("MANAGE UE POLICY COMMAND exceeds 65535 octets")
	}
	return append([]byte{pti, MessageTypeManageCommand}, list...), nil
}

func encodeURSPPart(rules []factory.URSPRuleConfig) ([]byte, error) {
	ursp, err := EncodeURSPRules(rules)
	if err != nil {
		return nil, err
	}
	part, err := length16(append([]byte{policyPartTypeURSP}, ursp...))
	if err != nil {
		return nil, fmt.Errorf("UE policy part: %w", err)
	}
	return part, nil
}

// FallbackPolicySet lets predefined rules use the same delta and delivery logic as UDR policies.
func FallbackPolicySet(plmn factory.PLMNConfig, f factory.URSPFallback) (*models.Udr_DR_UePolicySet, error) {
	id, err := encodePLMN(plmn)
	if err != nil {
		return nil, err
	}
	part, err := encodeURSPPart(f.Rules)
	if err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint16(id, f.UPSC))
	return &models.Udr_DR_UePolicySet{
		UePolicySections: map[string]models.Udr_DR_UePolicySection{
			key: {Upsi: key, UePolicySectionInfo: base64.StdEncoding.EncodeToString(part)},
		},
	}, nil
}

// EncodeURSPRules encodes TS 24.526 section 5.2 URSP rule contents (without
// the UE policy part length and type fields).
func EncodeURSPRules(rules []factory.URSPRuleConfig) ([]byte, error) {
	orderedRules := append([]factory.URSPRuleConfig(nil), rules...)
	sort.SliceStable(orderedRules, func(i, j int) bool {
		return orderedRules[i].Precedence < orderedRules[j].Precedence
	})
	var out []byte
	for i, rule := range orderedRules {
		td, err := encodeTrafficDescriptor(rule.TrafficDescriptor)
		if err != nil {
			return nil, fmt.Errorf("rule %d traffic descriptor: %w", i, err)
		}

		orderedRSDs := append([]factory.RouteSelectionDescriptorConfig(nil), rule.RouteSelectionDescriptors...)
		sort.SliceStable(orderedRSDs, func(i, j int) bool {
			return orderedRSDs[i].Precedence < orderedRSDs[j].Precedence
		})
		var rsdList []byte
		for j, rsd := range orderedRSDs {
			encoded, err := encodeRSD(rsd)
			if err != nil {
				return nil, fmt.Errorf("rule %d RSD %d: %w", i, j, err)
			}
			rsdList = append(rsdList, encoded...)
		}
		if len(rsdList) == 0 {
			return nil, fmt.Errorf("rule %d has no route selection descriptor", i)
		}

		body := []byte{rule.Precedence}
		body = append(body, uint16Bytes(len(td))...)
		body = append(body, td...)
		body = append(body, uint16Bytes(len(rsdList))...)
		body = append(body, rsdList...)
		encodedRule, err := length16(body)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		out = append(out, encodedRule...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one URSP rule is required")
	}
	return out, nil
}

func encodeTrafficDescriptor(td factory.URSPTrafficDescriptorConfig) ([]byte, error) {
	if td.MatchAll {
		if td.DestinationIPv4 != "" || td.Protocol != "" || td.DestinationPort != nil || td.DestinationPortRange != nil {
			return nil, fmt.Errorf("match-all cannot be combined with IP, protocol, or port components")
		}
		return []byte{trafficDescriptorMatchAll}, nil
	}
	if td.DestinationPort != nil && td.DestinationPortRange != nil {
		return nil, fmt.Errorf("destinationPort and destinationPortRange are mutually exclusive")
	}

	var out []byte
	if td.DestinationIPv4 != "" {
		ip, network, err := net.ParseCIDR(td.DestinationIPv4)
		if err != nil || ip.To4() == nil || len(network.Mask) != net.IPv4len {
			// The mask must be four octets (TS 24.526 Table 5.2.1); an
			// IPv4-mapped IPv6 prefix would otherwise emit a 16 octet mask.
			return nil, fmt.Errorf("invalid destination IPv4 prefix %q", td.DestinationIPv4)
		}
		if !ip.Equal(network.IP) {
			return nil, fmt.Errorf("destination IPv4 prefix %q has host bits set", td.DestinationIPv4)
		}
		out = append(out, trafficDescriptorIPv4Remote)
		out = append(out, ip.To4()...)
		out = append(out, network.Mask...)
	}
	if td.Protocol != "" {
		var protocol byte
		switch strings.ToUpper(td.Protocol) {
		case "TCP":
			protocol = 6
		case "UDP":
			protocol = 17
		default:
			return nil, fmt.Errorf("unsupported protocol %q", td.Protocol)
		}
		out = append(out, trafficDescriptorProtocol, protocol)
	}
	if td.DestinationPort != nil {
		if *td.DestinationPort == 0 {
			return nil, fmt.Errorf("destination port must be between 1 and 65535")
		}
		out = append(out, trafficDescriptorSingleRemotePort)
		out = append(out, uint16Bytes(int(*td.DestinationPort))...)
	}
	if td.DestinationPortRange != nil {
		portRange := td.DestinationPortRange
		if portRange.Low == 0 || portRange.Low >= portRange.High {
			return nil, fmt.Errorf("invalid destination port range %d-%d", portRange.Low, portRange.High)
		}
		out = append(out, trafficDescriptorRemotePortRange)
		out = append(out, uint16Bytes(int(portRange.Low))...)
		out = append(out, uint16Bytes(int(portRange.High))...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no supported traffic descriptor component is configured")
	}
	return out, nil
}

func encodeRSD(rsd factory.RouteSelectionDescriptorConfig) ([]byte, error) {
	var contents []byte
	if rsd.SSCMode != nil {
		if *rsd.SSCMode < 1 || *rsd.SSCMode > 3 {
			return nil, fmt.Errorf("invalid SSC mode %d", *rsd.SSCMode)
		}
		contents = append(contents, rsdComponentSSCMode, *rsd.SSCMode)
	}
	if rsd.SNSSAI != nil {
		value := []byte{rsd.SNSSAI.SST}
		if rsd.SNSSAI.SD != "" {
			sd, err := hex.DecodeString(rsd.SNSSAI.SD)
			if err != nil || len(sd) != 3 {
				return nil, fmt.Errorf("invalid S-NSSAI SD %q", rsd.SNSSAI.SD)
			}
			value = append(value, sd...)
		}
		contents = append(contents, rsdComponentSNSSAI, byte(len(value)))
		contents = append(contents, value...)
	}
	if rsd.DNN != "" {
		dnn, err := encodeDNN(rsd.DNN)
		if err != nil {
			return nil, err
		}
		contents = append(contents, rsdComponentDNN, byte(len(dnn)))
		contents = append(contents, dnn...)
	}
	if rsd.PduSessionType != "" {
		value, err := pduSessionTypeValue(rsd.PduSessionType)
		if err != nil {
			return nil, err
		}
		contents = append(contents, rsdComponentPDUSession, value)
	}
	if len(contents) == 0 {
		return nil, fmt.Errorf("route selection descriptor has no components")
	}
	body := []byte{rsd.Precedence}
	body = append(body, uint16Bytes(len(contents))...)
	body = append(body, contents...)
	return length16(body)
}

func encodeDNN(dnn string) ([]byte, error) {
	if len(dnn) > 100 {
		return nil, fmt.Errorf("DNN exceeds 100 octets")
	}
	var out []byte
	for _, label := range strings.Split(dnn, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNN label in %q", dnn)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	if len(out) > 255 {
		return nil, fmt.Errorf("encoded DNN exceeds 255 octets")
	}
	return out, nil
}

func pduSessionTypeValue(value string) (byte, error) {
	switch strings.ToUpper(value) {
	case "IPV4":
		return 1, nil
	case "IPV6":
		return 2, nil
	case "IPV4V6":
		return 3, nil
	case "UNSTRUCTURED":
		return 4, nil
	case "ETHERNET":
		return 5, nil
	default:
		return 0, fmt.Errorf("unsupported PDU session type %q", value)
	}
}

func encodePLMN(plmn factory.PLMNConfig) ([]byte, error) {
	if len(plmn.MCC) != 3 || (len(plmn.MNC) != 2 && len(plmn.MNC) != 3) {
		return nil, fmt.Errorf("invalid PLMN %s-%s", plmn.MCC, plmn.MNC)
	}
	digit := func(s string, i int) (byte, error) {
		v, err := strconv.ParseUint(s[i:i+1], 10, 4)
		return byte(v), err
	}
	mcc1, e1 := digit(plmn.MCC, 0)
	mcc2, e2 := digit(plmn.MCC, 1)
	mcc3, e3 := digit(plmn.MCC, 2)
	mnc1, e4 := digit(plmn.MNC, 0)
	mnc2, e5 := digit(plmn.MNC, 1)
	mnc3 := byte(0x0f)
	var e6 error
	if len(plmn.MNC) == 3 {
		mnc3, e6 = digit(plmn.MNC, 2)
	}
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil {
		return nil, fmt.Errorf("PLMN must contain decimal digits")
	}
	return []byte{mcc2<<4 | mcc1, mnc3<<4 | mcc3, mnc2<<4 | mnc1}, nil
}

// DecodeResponse decodes MANAGE UE POLICY COMPLETE or REJECT. Results list
// only failed instructions; instructions absent from a reject are successful.
func DecodeResponse(data []byte) (*Response, error) {
	if len(data) < 2 || len(data) > 65535 {
		return nil, fmt.Errorf("invalid UE policy response length %d", len(data))
	}
	if data[0] == 0 || data[0] == 255 {
		return nil, fmt.Errorf("reserved PTI %d", data[0])
	}
	rsp := &Response{PTI: data[0], Type: data[1]}
	switch rsp.Type {
	case MessageTypeManageComplete:
		if len(data) != 2 {
			return nil, fmt.Errorf("MANAGE UE POLICY COMPLETE has trailing data")
		}
		return rsp, nil
	case MessageTypeManageReject:
		results, err := decodeResults(data[2:])
		if err != nil {
			return nil, err
		}
		rsp.Results = results
		return rsp, nil
	default:
		return nil, fmt.Errorf("unexpected UE policy message type 0x%02x", rsp.Type)
	}
}

func decodeResults(data []byte) ([]ManagementResult, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("missing management result length")
	}
	length := int(binary.BigEndian.Uint16(data[:2]))
	if length < 9 || length > 65531 || length != len(data)-2 {
		return nil, fmt.Errorf("management result length is %d, payload has %d", length, len(data)-2)
	}
	data = data[2:]
	var results []ManagementResult
	seen := make(map[string]bool)
	for len(data) > 0 {
		if len(data) < 4 {
			return nil, fmt.Errorf("truncated management subresult")
		}
		count := int(data[0])
		plmn, err := decodePLMN(data[1:4])
		if err != nil {
			return nil, err
		}
		data = data[4:]
		if count == 0 || len(data) < count*5 {
			return nil, fmt.Errorf("invalid management result count %d", count)
		}
		for i := 0; i < count; i++ {
			order := binary.BigEndian.Uint16(data[2:4])
			if order == 0 {
				return nil, fmt.Errorf("failed instruction order must be nonzero")
			}
			key := fmt.Sprintf("%s/%s/%d", plmn.MCC, plmn.MNC, order)
			if seen[key] {
				return nil, fmt.Errorf("duplicate failed instruction result")
			}
			seen[key] = true
			results = append(results, ManagementResult{
				PLMN:                   plmn,
				UPSC:                   binary.BigEndian.Uint16(data[:2]),
				FailedInstructionOrder: binary.BigEndian.Uint16(data[2:4]),
				Cause:                  0x6f, // D.6.3: all other values are treated as unspecified protocol error.
			})
			data = data[5:]
		}
	}
	return results, nil
}

func decodePLMN(data []byte) (factory.PLMNConfig, error) {
	if len(data) != 3 {
		return factory.PLMNConfig{}, fmt.Errorf("PLMN requires three octets")
	}
	nibbles := []byte{data[0] & 0x0f, data[0] >> 4, data[1] & 0x0f, data[2] & 0x0f, data[2] >> 4, data[1] >> 4}
	for i, n := range nibbles {
		if n > 9 && !(i == 5 && n == 0x0f) {
			return factory.PLMNConfig{}, fmt.Errorf("invalid BCD PLMN")
		}
	}
	plmn := factory.PLMNConfig{
		MCC: fmt.Sprintf("%d%d%d", nibbles[0], nibbles[1], nibbles[2]),
		MNC: fmt.Sprintf("%d%d", nibbles[3], nibbles[4]),
	}
	if nibbles[5] != 0x0f {
		plmn.MNC += fmt.Sprintf("%d", nibbles[5])
	}
	return plmn, nil
}

func length16(body []byte) ([]byte, error) {
	if len(body) > 65535 {
		return nil, fmt.Errorf("content length %d exceeds 65535 octets", len(body))
	}
	return append(uint16Bytes(len(body)), body...), nil
}

func uint16Bytes(length int) []byte {
	return []byte{byte(length >> 8), byte(length)}
}

type CommandInstruction struct {
	UPSI   string
	PLMN   factory.PLMNConfig
	UPSC   uint16
	Order  uint16
	Delete bool
}

// CommandInstructions reads the immutable command snapshot used for result
// correlation and UDR UPSI writeback. This URSP subset emits one PLMN sublist.
func CommandInstructions(command []byte) ([]CommandInstruction, error) {
	if len(command) < 13 || command[1] != MessageTypeManageCommand ||
		int(binary.BigEndian.Uint16(command[2:4])) != len(command)-4 ||
		int(binary.BigEndian.Uint16(command[4:6])) != len(command)-6 {
		return nil, fmt.Errorf("malformed UE policy command")
	}
	plmn, err := decodePLMN(command[6:9])
	if err != nil {
		return nil, err
	}
	var instructions []CommandInstruction
	for remaining := command[9:]; len(remaining) != 0; {
		if len(remaining) < 4 {
			return nil, fmt.Errorf("truncated management instruction")
		}
		n := int(binary.BigEndian.Uint16(remaining[:2]))
		if n < 2 || n+2 > len(remaining) {
			return nil, fmt.Errorf("invalid management instruction length")
		}
		upsc := binary.BigEndian.Uint16(remaining[2:4])
		upsi := append(append([]byte{}, command[6:9]...), remaining[2:4]...)
		instructions = append(instructions, CommandInstruction{
			UPSI: base64.StdEncoding.EncodeToString(upsi), PLMN: plmn,
			UPSC: upsc, Order: uint16(len(instructions) + 1), Delete: n == 2,
		})
		remaining = remaining[2+n:]
	}
	if len(instructions) == 0 {
		return nil, fmt.Errorf("empty management list")
	}
	return instructions, nil
}

// ValidateReject correlates every failed instruction with the transmitted
// command. D.6.2 figure D.6.2.4 numbers instructions starting at one.
func ValidateReject(response *Response, command []byte) error {
	if response == nil || response.Type != MessageTypeManageReject || len(response.Results) == 0 {
		return fmt.Errorf("missing reject results")
	}
	if len(command) < 13 || command[0] != response.PTI {
		return fmt.Errorf("reject does not identify the transmitted command")
	}
	instructions, err := CommandInstructions(command)
	if err != nil {
		return err
	}
	for _, result := range response.Results {
		order := int(result.FailedInstructionOrder)
		if order < 1 || order > len(instructions) {
			return fmt.Errorf("reject instruction order is out of range")
		}
		instruction := instructions[order-1]
		if result.PLMN != instruction.PLMN || result.UPSC != instruction.UPSC {
			return fmt.Errorf("reject PLMN, UPSC or failed instruction order does not match command")
		}
	}
	return nil
}
