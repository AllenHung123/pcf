package context

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
)

// A transfer that is already in flight (here: a T3501 retransmission, which
// runs without the association's delivery lock) can take up to the 10 s Namf
// timeout. Deleting that association must wait for it, but must not hold the
// context-wide lock meanwhile: Create of another SUPI has to proceed.
func TestUEPolicyDeleteDoesNotHoldContextLockDuringInFlightTransfer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		delete func(*PCFContext, *UEPolicyAssociation)
	}{
		{"Retire", func(c *PCFContext, a *UEPolicyAssociation) { c.RetireUEPolicyAssociation(a) }},
		{"Delete", func(c *PCFContext, a *UEPolicyAssociation) { c.DeleteUEPolicyAssociation(a.ID) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := &PCFContext{}
			a := ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: "imsi-slow-amf"}, "0")
			tx := beginPolicyTest(t, a)

			entered, release, dispatched := make(chan struct{}), make(chan struct{}), make(chan struct{})
			go func() {
				a.Dispatch(tx.PTI, func() { close(entered); <-release })
				close(dispatched)
			}()
			<-entered

			deleted := make(chan struct{})
			go func() { tc.delete(ctx, a); close(deleted) }()
			// The association leaves the live pool and is marked deleted
			// without waiting for the AMF.
			require.Eventually(t, func() bool {
				_, live := ctx.GetUEPolicyAssociation(a.ID)
				return !live && a.IsDeleted()
			}, 2*time.Second, 5*time.Millisecond, "the delete waited for the AMF before leaving the live pool")

			created := make(chan *UEPolicyAssociation, 1)
			go func() {
				created <- ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: "imsi-other"}, "0")
			}()
			select {
			case other := <-created:
				require.NotNil(t, other)
				require.NotEqual(t, a.ID, other.ID)
			case <-time.After(2 * time.Second):
				close(release)
				t.Fatal("Create of another SUPI blocked behind a Delete waiting for the AMF")
			}
			select {
			case <-deleted:
				t.Fatal("the delete returned before the in-flight transfer finished")
			default:
			}

			close(release)
			<-dispatched
			select {
			case <-deleted:
			case <-time.After(2 * time.Second):
				t.Fatal("the delete did not finish after the transfer returned")
			}
			active, last := a.TransactionSnapshot()
			require.Nil(t, active)
			require.Equal(t, UEPolicyTransactionFailed, last.Status)
			require.False(t, a.Dispatch(tx.PTI, func() { t.Error("dispatch after delete") }))
		})
	}
}

// Same SUPI: while its old association is being deleted, a Create does not
// get the retiring association back.
func TestUEPolicyCreateDuringDeleteDoesNotReturnRetiringAssociation(t *testing.T) {
	ctx := &PCFContext{}
	req := models.Pcf_UEPolCtrl_PolicyAssociationRequest{Supi: "imsi-same"}
	a := ctx.NewUEPolicyAssociation(req, "0")
	tx := beginPolicyTest(t, a)
	entered, release := make(chan struct{}), make(chan struct{})
	go a.Dispatch(tx.PTI, func() { close(entered); <-release })
	<-entered
	go ctx.RetireUEPolicyAssociation(a)
	require.Eventually(t, a.IsDeleted, 2*time.Second, 5*time.Millisecond)
	b := ctx.NewUEPolicyAssociation(req, "0")
	require.NotEqual(t, a.ID, b.ID)
	require.False(t, b.IsDeleted())
	close(release)
}
