package processor

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/uepolicy"
	"github.com/free5gc/pcf/pkg/factory"
)

// TS 29.518 V17.18.0 5.2.2.3.1.2: the AMF answers N1N2MessageTransfer with
// 409 TEMPORARY_REJECT_REGISTRATION_ONGOING during a registration; 6.1.6.2.32:
// errInfo.retryAfter "may be included". Without it (and without a negotiated
// CON_STATE_CH) the PCF retries after a local interval, at most five attempts.
func TestUEPolicyTemporaryRejectWithoutRetryAfterRetriesAtDefaultInterval(t *testing.T) {
	for _, tc := range []struct {
		name      string
		noErrInfo bool
	}{{"errInfo without retryAfter", false}, {"no errInfo", true}} {
		t.Run(tc.name, func(t *testing.T) {
			p, a, amf, clock := deliveryFixture(t)
			amf.reject.Store(true)
			amf.noErrInfo.Store(tc.noErrInfo)
			p.StartUEPolicyDelivery(a.ID)
			require.EqualValues(t, 1, amf.transfers.Load())
			require.Equal(t, 1, clock.count())
			require.Equal(t, factory.DefaultTemporaryRejectRetry, clock.last(t).delay)
			pending, attempts, detail := a.DeliveryState()
			require.True(t, pending)
			require.EqualValues(t, 1, attempts)
			require.Contains(t, detail, "TEMPORARY_REJECT_REGISTRATION_ONGOING")

			// The pending local timer cannot be bypassed by another start.
			p.StartUEPolicyDelivery(a.ID)
			require.EqualValues(t, 1, amf.transfers.Load())

			for i := 2; i <= 5; i++ {
				clock.last(t).callback()
				require.EqualValues(t, i, amf.transfers.Load())
			}
			require.Equal(t, 4, clock.count(), "the fifth attempt schedules no further retry")
			clock.last(t).callback() // a stale callback is consumed only once
			p.StartUEPolicyDelivery(a.ID)
			require.EqualValues(t, 5, amf.transfers.Load(), "the five-attempt cap is kept")
			require.EqualValues(t, 1, amf.subscriptions.Load(), "the N1 subscription is reused")
		})
	}
}

func TestUEPolicyTemporaryRejectRetryDeliversAfterRegistration(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	amf.reject.Store(true)
	p.StartUEPolicyDelivery(a.ID)
	first, _ := a.TransactionSnapshot()
	require.Nil(t, first, "the rejected transaction is finished")
	_, failed := a.TransactionSnapshot()
	require.Equal(t, pcf_context.UEPolicyTransactionFailed, failed.Status)

	amf.reject.Store(false) // registration finished
	clock.last(t).callback()
	require.EqualValues(t, 2, amf.transfers.Load())
	active, _ := a.TransactionSnapshot()
	require.NotNil(t, active)
	require.NotEqual(t, failed.PTI, active.PTI, "a retry is a new procedure with a new PTI")
	require.Equal(t, time.Minute, clock.last(t).delay, "T3501 runs for the accepted transfer")

	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{active.PTI, uepolicy.MessageTypeManageComplete}))
	_, last := a.TransactionSnapshot()
	require.Equal(t, pcf_context.UEPolicyTransactionComplete, last.Status)
	pending, attempts, detail := a.DeliveryState()
	require.False(t, pending)
	require.EqualValues(t, 2, attempts)
	require.Empty(t, detail)
}

func TestUEPolicyTemporaryRejectRetryIntervalIsConfigurable(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	p.uePolicyConfig().TemporaryRejectRetry = 1500 * time.Millisecond
	amf.reject.Store(true)
	p.StartUEPolicyDelivery(a.ID)
	require.Equal(t, 1500*time.Millisecond, clock.last(t).delay)
}

func TestUEPolicyAMFRetryAfterStillWinsOverDefaultInterval(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	amf.reject.Store(true)
	amf.retrySeconds.Store(7)
	p.StartUEPolicyDelivery(a.ID)
	require.Equal(t, 7*time.Second, clock.last(t).delay)
}
