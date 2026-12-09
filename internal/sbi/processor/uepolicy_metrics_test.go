package processor

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/metrics/business"
	"github.com/free5gc/util/metrics/utils"
)

type uePolicyMetricReader struct {
	t        *testing.T
	registry *prometheus.Registry
}

// newUEPolicyMetrics installs fresh UE policy collectors (all series at 0)
// and returns a reader for them.
func newUEPolicyMetrics(t *testing.T, p *Processor) *uePolicyMetricReader {
	t.Helper()
	utils.EnableBusinessMetrics()
	registry := prometheus.NewRegistry()
	for _, collector := range business.GetUEPolicyMetrics("free5gc", p.Context().CountUEPolicyAssociations) {
		require.NoError(t, registry.Register(collector))
	}
	return &uePolicyMetricReader{t: t, registry: registry}
}

func (r *uePolicyMetricReader) value(name, label, labelValue string) float64 {
	r.t.Helper()
	families, err := r.registry.Gather()
	require.NoError(r.t, err)
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			if label == "" {
				return metric.GetGauge().GetValue()
			}
			for _, pair := range metric.GetLabel() {
				if pair.GetName() == label && pair.GetValue() == labelValue {
					return metric.GetCounter().GetValue()
				}
			}
		}
	}
	r.t.Fatalf("series %s{%s=%q} not found", name, label, labelValue)
	return 0
}

func (r *uePolicyMetricReader) delivery(result string) float64 {
	return r.value("free5gc_pcf_business_ue_policy_delivery_total", "result", result)
}

func (r *uePolicyMetricReader) retry(reason string) float64 {
	return r.value("free5gc_pcf_business_ue_policy_retry_total", "reason", reason)
}

func (r *uePolicyMetricReader) associations() float64 {
	return r.value("free5gc_pcf_business_ue_policy_associations", "", "")
}

func TestUEPolicyMetricsCountCompleteOnce(t *testing.T) {
	p, a, _, _ := deliveryFixture(t)
	m := newUEPolicyMetrics(t, p)
	require.Equal(t, 1.0, m.associations())
	p.StartUEPolicyDelivery(a.ID)
	tx, _ := a.TransactionSnapshot()
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{tx.PTI, 2}))
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{tx.PTI, 2}), "duplicate COMPLETE")
	require.Equal(t, 1.0, m.delivery("complete"))
	for _, result := range []string{"rejected", "failed", "timed_out"} {
		require.Zero(t, m.delivery(result), result)
	}
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
	require.Zero(t, m.associations(), "the gauge follows the association store")
}

func TestUEPolicyMetricsCountReject(t *testing.T) {
	p, a, _, _ := deliveryFixture(t)
	m := newUEPolicyMetrics(t, p)
	p.StartUEPolicyDelivery(a.ID)
	tx, _ := a.TransactionSnapshot()
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", rejectFor(tx.PTI)))
	require.Equal(t, 1.0, m.delivery("rejected"))
	require.Zero(t, m.delivery("complete"))
}

func TestUEPolicyMetricsCountT3501RetransmissionsAndTimeout(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	m := newUEPolicyMetrics(t, p)
	p.StartUEPolicyDelivery(a.ID)
	for i := 1; i <= 4; i++ {
		clock.last(t).callback()
		require.Equal(t, float64(i), m.retry("t3501_expiry"))
		require.Zero(t, m.delivery("timed_out"))
	}
	clock.last(t).callback() // fifth expiry
	require.EqualValues(t, 5, amf.transfers.Load())
	require.Equal(t, 4.0, m.retry("t3501_expiry"))
	require.Equal(t, 1.0, m.delivery("timed_out"))
}

func TestUEPolicyMetricsCountAMFRetryAfterAndFailedTransfers(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	m := newUEPolicyMetrics(t, p)
	amf.reject.Store(true)
	amf.retrySeconds.Store(7)
	p.StartUEPolicyDelivery(a.ID)
	require.Equal(t, 1.0, m.delivery("failed"))
	require.Equal(t, 1.0, m.retry("retry_after"))
	for i := 0; i < 4; i++ {
		clock.last(t).callback()
	}
	require.EqualValues(t, 5, amf.transfers.Load())
	require.Equal(t, 5.0, m.delivery("failed"), "every rejected transfer ends its transaction")
	require.Equal(t, 4.0, m.retry("retry_after"), "the fifth attempt schedules no retry")
	require.Zero(t, m.retry("awaiting_connectivity"))
}

func TestUEPolicyMetricsCountTransferFailureNotification(t *testing.T) {
	p, a, amf, _ := deliveryFixture(t)
	m := newUEPolicyMetrics(t, p)
	p.StartUEPolicyDelivery(a.ID)
	tx, _ := a.TransactionSnapshot()
	// The fixture AMF answers 200 N1_N2_TRANSFER_INITIATED and the openapi client
	// reads Location only from a 202, so no transfer URI is recorded. Record the
	// one an AMF still paging the UE (202 ATTEMPTING_TO_REACH_UE) would return.
	uri := amf.server.URL + "/messages/1"
	require.True(t, a.SetTransferURI(tx.PTI, uri))
	p.HandleUEPolicyTransferFailure(a.ID, tx.Generation, models.Amf_Comm_N1N2MsgTxfrFailureNotification{
		N1n2MsgDataUri: uri, Cause: "UE_NOT_RESPONDING",
	})
	active, _ := a.TransactionSnapshot()
	require.Nil(t, active, "the notification ends the transaction")
	require.Equal(t, 1.0, m.delivery("failed"))
	require.Zero(t, m.retry("awaiting_connectivity"), "no CON_STATE_CH was negotiated")
}

func TestUEPolicyMetricsStayZeroWhenNothingIsDelivered(t *testing.T) {
	p, a, amf, _ := deliveryFixture(t)
	m := newUEPolicyMetrics(t, p)
	// A serving PLMN other than ursp.plmnId: the PCF does not deliver.
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
	request := validUEPolicyRequest()
	request.ServingPlmn = &models.PlmnIdNid{Mcc: "208", Mnc: "93"}
	other, _, problem := p.CreateUEPolicyAssociation(request)
	require.Nil(t, problem)
	t.Cleanup(func() { _ = p.DeleteUEPolicyAssociation(other.ID) })
	p.StartUEPolicyDelivery(other.ID)
	require.Zero(t, amf.transfers.Load())
	_, _, detail := other.DeliveryState()
	require.Contains(t, detail, "PLMN")
	for _, result := range business.Results {
		require.Zero(t, m.delivery(result), result)
	}
	for _, reason := range business.Reasons {
		require.Zero(t, m.retry(reason), reason)
	}
}
