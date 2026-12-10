package processor

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// ursp/transaction-robustness adds a retry for a temporary 409 without
// retryAfter; ursp/ue-policy-metrics counts scheduled retries as retry_after.
func TestUEPolicyMetricsCountDefaultIntervalRetryAsRetryAfter(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	m := newUEPolicyMetrics(t, p)
	amf.reject.Store(true)
	amf.noErrInfo.Store(true)
	p.StartUEPolicyDelivery(a.ID)
	require.Equal(t, 1.0, m.delivery("failed"))
	require.Equal(t, 1.0, m.retry("retry_after"))
	for i := 0; i < 4; i++ {
		clock.last(t).callback()
	}
	require.EqualValues(t, 5, amf.transfers.Load())
	require.Equal(t, 5.0, m.delivery("failed"))
	require.Equal(t, 4.0, m.retry("retry_after"), "the fifth attempt schedules no retry")
	require.Zero(t, m.retry("awaiting_connectivity"))
}

// PCF-initiated PTIs (80H-FEH) reach the metrics path unchanged.
func TestUEPolicyCompleteWithPCFRangePTIIsCounted(t *testing.T) {
	p, a, _, _ := deliveryFixture(t)
	m := newUEPolicyMetrics(t, p)
	p.StartUEPolicyDelivery(a.ID)
	tx, _ := a.TransactionSnapshot()
	require.Equal(t, byte(0x80), tx.PTI)
	require.Equal(t, byte(0x80), tx.Command[0])
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{tx.PTI, 2}))
	require.Equal(t, 1.0, m.delivery("complete"))
}
