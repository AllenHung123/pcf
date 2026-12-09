package context

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/free5gc/openapi/models"
	"github.com/stretchr/testify/require"
)

type controlledPolicyTimer struct {
	fire    func()
	stopped atomic.Bool
}

func (t *controlledPolicyTimer) Stop() bool { return !t.stopped.Swap(true) }

func beginPolicyTest(t *testing.T, a *UEPolicyAssociation) *UEPolicyTransaction {
	t.Helper()
	tx, err := a.BeginTransaction([]uint16{1}, func(pti byte) ([]byte, error) { return []byte{pti, 1}, nil })
	require.NoError(t, err)
	return tx
}

func TestUEPolicyTerminalTransitionInvalidatesCapturedRetransmission(t *testing.T) {
	for _, status := range []UEPolicyTransactionStatus{UEPolicyTransactionComplete, UEPolicyTransactionRejected, UEPolicyTransactionFailed} {
		t.Run(string(status), func(t *testing.T) {
			a := testUEPolicyAssociation()
			tx := beginPolicyTest(t, a)
			command, retry, _ := a.ExpireT3501(tx.PTI, time.Second)
			require.True(t, retry)
			require.Equal(t, tx.Command, command)
			require.True(t, a.FinishTransaction(tx.PTI, status, nil, "", time.Second))
			require.False(t, a.Dispatch(tx.PTI, func() { t.Error("stale command dispatched") }))
			require.False(t, a.ArmT3501(tx.PTI, time.Second, func() { t.Error("stale timer") }))
		})
	}
}

func TestUEPolicyDeleteInvalidatesCapturedRetransmission(t *testing.T) {
	ctx := &PCFContext{}
	a := ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: "imsi-1"}, "0")
	tx := beginPolicyTest(t, a)
	_, retry, _ := a.ExpireT3501(tx.PTI, time.Second)
	require.True(t, retry)
	require.True(t, ctx.DeleteUEPolicyAssociation(a.ID))
	require.False(t, a.Dispatch(tx.PTI, func() { t.Error("deleted command dispatched") }))
	_, err := a.BeginTransaction(nil, func(pti byte) ([]byte, error) { return []byte{pti}, nil })
	require.ErrorContains(t, err, "deleted")
}

func TestUEPolicyTerminalTransitionsSerializeWithDispatchedTransfer(t *testing.T) {
	for _, terminal := range []string{"complete", "reject", "delete"} {
		t.Run(terminal, func(t *testing.T) {
			a := testUEPolicyAssociation()
			tx := beginPolicyTest(t, a)
			entered, release, sent, finished := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
			go func() { a.Dispatch(tx.PTI, func() { close(entered); <-release }); close(sent) }()
			<-entered
			go func() {
				switch terminal {
				case "delete":
					a.StopDelivery()
				case "complete":
					a.FinishTransaction(tx.PTI, UEPolicyTransactionComplete, nil, "", 0)
				case "reject":
					a.FinishTransaction(tx.PTI, UEPolicyTransactionRejected, nil, "", 0)
				}
				close(finished)
			}()
			close(release)
			<-sent
			<-finished
			require.False(t, a.Dispatch(tx.PTI, func() { t.Error("post-terminal dispatch") }))
			active, _ := a.TransactionSnapshot()
			require.Nil(t, active)
		})
	}
}

func TestUEPolicyTimerGenerationsIgnoreQueuedCallbacks(t *testing.T) {
	a := testUEPolicyAssociation()
	var timers []*controlledPolicyTimer
	a.SetTimerFactory(func(_ time.Duration, fire func()) UEPolicyTimer {
		timer := &controlledPolicyTimer{fire: fire}
		timers = append(timers, timer)
		return timer
	})
	tx := beginPolicyTest(t, a)
	calls := 0
	expire := func() { calls++; a.ExpireT3501(tx.PTI, time.Second) }
	require.True(t, a.ArmT3501(tx.PTI, time.Second, expire))
	require.True(t, a.ArmT3501(tx.PTI, time.Second, expire))
	require.True(t, timers[0].stopped.Load())
	timers[0].fire() // already queued when Stop was called
	require.Zero(t, calls)
	timers[1].fire()
	timers[1].fire()
	require.Equal(t, 1, calls)
	require.True(t, a.FinishTransaction(tx.PTI, UEPolicyTransactionComplete, nil, "", 0))
	newer := beginPolicyTest(t, a)
	require.Greater(t, newer.Generation, tx.Generation)
	timers[1].fire()
	active, _ := a.TransactionSnapshot()
	require.Equal(t, newer.PTI, active.PTI)
}

func TestUEPolicyPTINeverReusedWithinAssociation(t *testing.T) {
	ctx := &PCFContext{}
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: "imsi-1"}
	a := ctx.NewUEPolicyAssociation(req, "0")
	old := beginPolicyTest(t, a)
	require.Equal(t, UEPolicyPTIFirst, old.PTI)
	require.True(t, a.FinishTransaction(old.PTI, UEPolicyTransactionComplete, nil, "", 0))
	for i := int(UEPolicyPTIFirst) + 1; i <= int(UEPolicyPTILast); i++ {
		tx := beginPolicyTest(t, a)
		require.Equal(t, byte(i), tx.PTI)
		require.False(t, a.FinishTransaction(old.PTI, UEPolicyTransactionComplete, nil, "", 0))
		require.True(t, a.FinishTransaction(tx.PTI, UEPolicyTransactionComplete, nil, "", 0))
	}
	_, err := a.BeginTransaction(nil, func(pti byte) ([]byte, error) { return []byte{pti}, nil })
	require.ErrorContains(t, err, "no PTI")

	oldID := a.ID
	require.True(t, ctx.DeleteUEPolicyAssociation(oldID))
	a = ctx.NewUEPolicyAssociation(req, "0")
	newer := beginPolicyTest(t, a)
	require.Equal(t, old.PTI, newer.PTI)
	require.NotEqual(t, oldID, a.ID, "new callback resource isolates late replies")
}

func TestStopUEPolicyDeliveryCancelsLiveAndCleanupTimers(t *testing.T) {
	ctx := &PCFContext{}
	var timers []*controlledPolicyTimer
	newAssociation := func(supi string) *UEPolicyAssociation {
		a := ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: supi}, "0")
		a.SetTimerFactory(func(_ time.Duration, callback func()) UEPolicyTimer {
			timer := &controlledPolicyTimer{fire: callback}
			timers = append(timers, timer)
			return timer
		})
		tx := beginPolicyTest(t, a)
		require.True(t, a.ArmT3501(tx.PTI, time.Hour, func() {}))
		return a
	}
	live := newAssociation("imsi-live")
	cleanup := newAssociation("imsi-cleanup")
	ctx.RetireUEPolicyAssociation(cleanup)

	ctx.StopUEPolicyDelivery()
	for _, timer := range timers {
		require.True(t, timer.stopped.Load())
	}
	for _, association := range []*UEPolicyAssociation{live, cleanup} {
		require.True(t, association.IsDeleted())
		active, last := association.TransactionSnapshot()
		require.Nil(t, active)
		require.Equal(t, UEPolicyTransactionFailed, last.Status)
	}
}
