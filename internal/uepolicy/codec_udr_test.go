package uepolicy

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func TestEncodeUDRManageCommandUsesSubscriberSection(t *testing.T) {
	local := testConfig()
	want, err := EncodeManageCommand(0x80, local)
	require.NoError(t, err)
	identifier := append(append([]byte{}, want[6:9]...), want[11:13]...)
	upsi := base64.StdEncoding.EncodeToString(identifier)
	set := &models.Udr_DR_UePolicySet{UePolicySections: map[string]models.Udr_DR_UePolicySection{
		upsi: {Upsi: upsi, UePolicySectionInfo: base64.StdEncoding.EncodeToString(want[13:])},
	}}
	got, codes, err := EncodeUDRManageCommand(0x80, local.PlmnID, set)
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Equal(t, []uint16{local.UPSC}, codes)

	set.UePolicySections[upsi] = models.Udr_DR_UePolicySection{Upsi: upsi, UePolicySectionInfo: "%%%"}
	_, _, err = EncodeUDRManageCommand(0x80, local.PlmnID, set)
	require.ErrorContains(t, err, "invalid UDR section contents")
}

func TestEncodeUDRDeltaAddsAndDeletesSections(t *testing.T) {
	local := testConfig()
	command, err := EncodeManageCommand(0x80, local)
	require.NoError(t, err)
	upsi1 := base64.StdEncoding.EncodeToString(append(append([]byte{}, command[6:9]...), 0, 1))
	upsi2 := base64.StdEncoding.EncodeToString(append(append([]byte{}, command[6:9]...), 0, 2))
	set := &models.Udr_DR_UePolicySet{UePolicySections: map[string]models.Udr_DR_UePolicySection{
		upsi1: {Upsi: upsi1, UePolicySectionInfo: base64.StdEncoding.EncodeToString(command[13:])},
	}}
	got, codes, err := EncodeUDRDeltaCommand(0x80, local.PlmnID, set, map[string]bool{upsi2: true})
	require.NoError(t, err)
	require.Equal(t, []uint16{1, 2}, codes)
	instructions, err := CommandInstructions(got)
	require.NoError(t, err)
	require.Equal(t, []bool{false, true}, []bool{instructions[0].Delete, instructions[1].Delete})
	require.Equal(t, []string{upsi1, upsi2}, []string{instructions[0].UPSI, instructions[1].UPSI})
	require.NoError(t, ValidateReject(&Response{
		PTI: 0x80, Type: MessageTypeManageReject,
		Results: []ManagementResult{{PLMN: local.PlmnID, UPSC: 2, FailedInstructionOrder: 2}},
	}, got))
	require.Error(t, ValidateReject(&Response{
		PTI: 0x80, Type: MessageTypeManageReject,
		Results: []ManagementResult{{PLMN: local.PlmnID, UPSC: 1, FailedInstructionOrder: 2}},
	}, got))
	_, _, err = EncodeUDRDeltaCommand(0x80, local.PlmnID, set, map[string]bool{upsi1: true, upsi2: true})
	require.NoError(t, err)
	noCommand, _, err := EncodeUDRDeltaCommand(0x80, local.PlmnID, set, map[string]bool{upsi1: true})
	require.NoError(t, err)
	require.Nil(t, noCommand)
	set.UePolicySections = nil
	deleteOnly, codes, err := EncodeUDRDeltaCommand(0x80, local.PlmnID, set, map[string]bool{upsi1: true})
	require.NoError(t, err)
	require.Equal(t, []uint16{1}, codes)
	instructions, err = CommandInstructions(deleteOnly)
	require.NoError(t, err)
	require.True(t, instructions[0].Delete)
}
