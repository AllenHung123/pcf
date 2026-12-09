package context

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

// TS 24.501 V17.15.0 D.1.2: "When the UE initiates a procedure, the UE shall
// use a PTI value in range between 01H and 77H. When the PCF initiates a
// procedure, the PCF shall use a PTI value in range between 80H and FEH."
func TestUEPolicyPCFInitiatedPTIStaysIn80HToFEH(t *testing.T) {
	ctx := &PCFContext{}
	a := ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: "imsi-pti"}, "0")
	seen := make(map[byte]bool)
	previous := byte(0)
	for {
		tx, err := a.BeginTransaction([]uint16{1}, func(pti byte) ([]byte, error) { return []byte{pti, 1}, nil })
		if err != nil {
			require.ErrorIs(t, err, ErrNoUEPolicyPTI)
			break
		}
		require.GreaterOrEqual(t, tx.PTI, byte(0x80), "PCF PTI below 80H")
		require.LessOrEqual(t, tx.PTI, byte(0xFE), "PCF PTI above FEH")
		require.Equal(t, tx.PTI, tx.Command[0], "the command carries the allocated PTI")
		require.False(t, seen[tx.PTI], "PTI %#x reused in one association", tx.PTI)
		if previous != 0 {
			require.Equal(t, previous+1, tx.PTI, "allocation is sequential")
		}
		seen[tx.PTI] = true
		previous = tx.PTI
		require.True(t, a.FinishTransaction(tx.PTI, UEPolicyTransactionComplete, nil, "", 0))
	}
	require.Len(t, seen, 0xFE-0x80+1, "all 127 PCF PTI values are usable once")
}

func TestUEPolicyPTIAllocationWrapsWithinRangeAndSkipsUsedValues(t *testing.T) {
	ctx := &PCFContext{}
	a := ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: "imsi-wrap"}, "0")
	// Pretend 80H and FEH were used, and that the cursor sits at the top of
	// the range: the next value must wrap to 81H, never to 00H, FFH or 01H-7FH.
	a.mu.Lock()
	a.usedPTI[0x80] = true
	a.usedPTI[0xFE] = true
	a.nextPTI = 0xFE
	a.mu.Unlock()
	tx, err := a.BeginTransaction(nil, func(pti byte) ([]byte, error) { return []byte{pti}, nil })
	require.NoError(t, err)
	require.Equal(t, byte(0x81), tx.PTI)
}

func TestUEPolicyRecreatedAssociationStartsAt80H(t *testing.T) {
	ctx := &PCFContext{}
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: "imsi-recreate"}
	a := ctx.NewUEPolicyAssociation(req, "0")
	tx, err := a.BeginTransaction(nil, func(pti byte) ([]byte, error) { return []byte{pti}, nil })
	require.NoError(t, err)
	require.Equal(t, byte(0x80), tx.PTI)
	require.True(t, ctx.DeleteUEPolicyAssociation(a.ID))
	b := ctx.NewUEPolicyAssociation(req, "0")
	tx, err = b.BeginTransaction(nil, func(pti byte) ([]byte, error) { return []byte{pti}, nil })
	require.NoError(t, err)
	require.Equal(t, byte(0x80), tx.PTI)
	require.NotEqual(t, a.ID, b.ID)
}
