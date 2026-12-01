package context

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

func testUEPolicyAssociation() *UEPolicyAssociation {
	ctx := &PCFContext{}
	return ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi: "imsi-001010000000001",
	}, "0")
}

func TestUEPolicyTransactionRetriesFourTimesThenAborts(t *testing.T) {
	association := testUEPolicyAssociation()
	transaction, err := association.BeginTransaction([]uint16{1}, func(pti byte) ([]byte, error) {
		return []byte{pti, 1, 2, 3}, nil
	})
	require.NoError(t, err)
	require.NotZero(t, transaction.PTI)

	for expiry := 1; expiry <= 4; expiry++ {
		command, retransmit, aborted := association.ExpireT3501(transaction.PTI, time.Second)
		require.True(t, retransmit)
		require.False(t, aborted)
		require.Equal(t, transaction.Command, command)
	}
	command, retransmit, aborted := association.ExpireT3501(transaction.PTI, time.Second)
	require.Nil(t, command)
	require.False(t, retransmit)
	require.True(t, aborted)
	active, last := association.TransactionSnapshot()
	require.Nil(t, active)
	require.Equal(t, UEPolicyTransactionTimedOut, last.Status)
	require.Equal(t, uint8(4), last.RetryCount)
}

func TestUEPolicyTransactionResponseCorrelation(t *testing.T) {
	association := testUEPolicyAssociation()
	transaction, err := association.BeginTransaction([]uint16{9}, func(pti byte) ([]byte, error) {
		return []byte{pti}, nil
	})
	require.NoError(t, err)
	require.False(t, association.FinishTransaction(transaction.PTI+1, UEPolicyTransactionComplete, nil, "", time.Second))
	require.True(t, association.FinishTransaction(transaction.PTI, UEPolicyTransactionRejected,
		[]UEPolicyInstructionResult{{UPSC: 9, FailedInstructionOrder: 1, Cause: 0x6f}}, "", time.Second))
	require.False(t, association.FinishTransaction(transaction.PTI, UEPolicyTransactionComplete, nil, "", time.Second),
		"a duplicate response must not complete a later transaction")
	_, last := association.TransactionSnapshot()
	require.Equal(t, UEPolicyTransactionRejected, last.Status)
	require.Len(t, last.FailedResults, 1)
}

func TestUEPolicyTransactionDoesNotOverwriteActiveCommand(t *testing.T) {
	association := testUEPolicyAssociation()
	_, err := association.BeginTransaction(nil, func(pti byte) ([]byte, error) { return []byte{pti}, nil })
	require.NoError(t, err)
	_, err = association.BeginTransaction(nil, func(pti byte) ([]byte, error) { return []byte{pti}, nil })
	require.ErrorContains(t, err, "already in progress")
}
