package processor

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/pcf/internal/uepolicy"
)

// An N1N2MessageSubscribe whose outcome is unknown (5xx, no subscription ID)
// used to make every later Delete of that association answer 502 and every
// Create of the SUPI answer 503, until the PCF restarted.
func TestUEPolicyUnknownSubscriptionOutcomeHasAnExit(t *testing.T) {
	p, a, amf, _ := deliveryFixture(t)
	amf.subscribeFail.Store(true)
	p.StartUEPolicyDelivery(a.ID)
	require.EqualValues(t, 1, amf.subscriptions.Load())
	require.Zero(t, amf.transfers.Load())
	require.True(t, a.SubscriptionUncertain())
	amfURI, subscriptionID, _, _ := a.AMFSubscription()
	require.NotEmpty(t, amfURI, "the AMF URI is kept for the Delete warning")
	require.Empty(t, subscriptionID)

	// TS 29.525 4.2.5: the PCF deletes the association (204). There is no
	// subscription ID to unsubscribe, so the AMF is not called.
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
	require.Zero(t, amf.unsubscribes.Load())
	_, live := p.Context().GetUEPolicyAssociation(a.ID)
	require.False(t, live)
	_, pending := p.Context().UEPolicyCleanup(a.ID)
	require.False(t, pending, "no compensation is left behind")
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID), "Delete stays idempotent")

	// A late notification for the unknown subscription is acknowledged and ignored.
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{0x80, uepolicy.MessageTypeManageComplete}))

	// The SUPI can start over: a new association, subscription and delivery.
	amf.subscribeFail.Store(false)
	fresh, _, problem := p.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.NotEqual(t, a.ID, fresh.ID)
	t.Cleanup(func() { _ = p.DeleteUEPolicyAssociation(fresh.ID) })
	p.StartUEPolicyDelivery(fresh.ID)
	require.EqualValues(t, 2, amf.subscriptions.Load())
	require.EqualValues(t, 1, amf.transfers.Load())
	active, _ := fresh.TransactionSnapshot()
	require.NotNil(t, active)
	require.NoError(t, p.HandleUEPolicyN1Response(fresh.ID, "sub-1",
		[]byte{active.PTI, uepolicy.MessageTypeManageComplete}))
	require.Nil(t, p.DeleteUEPolicyAssociation(fresh.ID))
	require.EqualValues(t, 1, amf.unsubscribes.Load(), "the known subscription is unsubscribed")
}

// A live association whose subscription outcome was unknown re-subscribes on
// the next delivery; once an ID is known the unknown flag is cleared and
// Delete unsubscribes normally.
func TestUEPolicyUnknownSubscriptionOutcomeIsResolvedByALaterSubscription(t *testing.T) {
	p, a, amf, _ := deliveryFixture(t)
	amf.subscribeFail.Store(true)
	p.StartUEPolicyDelivery(a.ID)
	require.True(t, a.SubscriptionUncertain())

	amf.subscribeFail.Store(false)
	a.QueueDelivery(true) // e.g. a UE policy request from the AMF
	p.StartUEPolicyDelivery(a.ID)
	require.EqualValues(t, 2, amf.subscriptions.Load())
	require.EqualValues(t, 1, amf.transfers.Load())
	require.False(t, a.SubscriptionUncertain())
	amfURI, subscriptionID, _, _ := a.AMFSubscription()
	require.NotEmpty(t, amfURI)
	require.Equal(t, "sub-1", subscriptionID)
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
	require.EqualValues(t, 1, amf.unsubscribes.Load())
}

// When the AMF keeps failing the unsubscribe of a known subscription, Delete
// still answers 502 so that the AMF retries it, but the SUPI is not locked
// out: Create builds a new association next to the pending compensation.
func TestUEPolicyPendingUnsubscribeDoesNotBlockCreate(t *testing.T) {
	p, a, amf, _ := deliveryFixture(t)
	p.StartUEPolicyDelivery(a.ID)
	amf.deleteStatus.Store(500)
	problem := p.DeleteUEPolicyAssociation(a.ID)
	require.NotNil(t, problem)
	require.EqualValues(t, 502, problem.Status)

	fresh, _, createProblem := p.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, createProblem)
	require.NotEqual(t, a.ID, fresh.ID)
	t.Cleanup(func() { _ = p.DeleteUEPolicyAssociation(fresh.ID) })
	same, _, createProblem := p.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, createProblem)
	require.Same(t, fresh, same, "the live association is reused, not the retired one")

	amf.deleteStatus.Store(204)
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID), "the AMF's Delete retry completes the compensation")
	_, pending := p.Context().UEPolicyCleanup(a.ID)
	require.False(t, pending)
	_, live := p.Context().GetUEPolicyAssociation(fresh.ID)
	require.True(t, live, "compensating the old association leaves the new one alone")
}
