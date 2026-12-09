package business

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/util/metrics/utils"
)

// gathered returns name{label=value} -> value for every sample in the registry.
func gathered(t *testing.T, registry *prometheus.Registry) map[string]float64 {
	t.Helper()
	families, err := registry.Gather()
	require.NoError(t, err)
	out := make(map[string]float64)
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			key := family.GetName()
			for _, label := range metric.GetLabel() {
				key += "{" + label.GetName() + "=" + label.GetValue() + "}"
			}
			switch {
			case metric.GetCounter() != nil:
				out[key] = metric.GetCounter().GetValue()
			case metric.GetGauge() != nil:
				out[key] = metric.GetGauge().GetValue()
			}
		}
	}
	return out
}

func newTestRegistry(t *testing.T, count func() int) *prometheus.Registry {
	t.Helper()
	utils.EnableBusinessMetrics()
	registry := prometheus.NewRegistry()
	for _, collector := range GetUEPolicyMetrics("free5gc", count) {
		require.NoError(t, registry.Register(collector))
	}
	return registry
}

func TestUEPolicyMetricNamesAndPrecreatedZeroSeries(t *testing.T) {
	registry := newTestRegistry(t, func() int { return 0 })
	got := gathered(t, registry)

	require.Contains(t, got, "free5gc_pcf_business_ue_policy_associations")
	require.Zero(t, got["free5gc_pcf_business_ue_policy_associations"])
	for _, result := range []string{"complete", "rejected", "failed", "timed_out"} {
		key := "free5gc_pcf_business_ue_policy_delivery_total{result=" + result + "}"
		require.Contains(t, got, key, "every result series must exist before the first event")
		require.Zero(t, got[key])
	}
	for _, reason := range []string{"t3501_expiry", "retry_after", "awaiting_connectivity"} {
		key := "free5gc_pcf_business_ue_policy_retry_total{reason=" + reason + "}"
		require.Contains(t, got, key, "every reason series must exist before the first event")
		require.Zero(t, got[key])
	}
	require.Len(t, got, 1+4+3, "no other series")
}

func TestUEPolicyCountersIncrementOnlyKnownLabels(t *testing.T) {
	registry := newTestRegistry(t, nil)

	IncUEPolicyDelivery(RESULT_COMPLETE)
	IncUEPolicyDelivery(RESULT_COMPLETE)
	IncUEPolicyDelivery(ResultOf("REJECTED"))
	IncUEPolicyDelivery(ResultOf("TIMED_OUT"))
	IncUEPolicyDelivery(ResultOf("PENDING")) // not a terminal result: ignored
	IncUEPolicyDelivery("bogus")
	IncUEPolicyRetry(REASON_T3501_EXPIRY)
	IncUEPolicyRetry(REASON_RETRY_AFTER)
	IncUEPolicyRetry(REASON_RETRY_AFTER)
	IncUEPolicyRetry("bogus")

	got := gathered(t, registry)
	require.Equal(t, 2.0, got["free5gc_pcf_business_ue_policy_delivery_total{result=complete}"])
	require.Equal(t, 1.0, got["free5gc_pcf_business_ue_policy_delivery_total{result=rejected}"])
	require.Equal(t, 0.0, got["free5gc_pcf_business_ue_policy_delivery_total{result=failed}"])
	require.Equal(t, 1.0, got["free5gc_pcf_business_ue_policy_delivery_total{result=timed_out}"])
	require.Equal(t, 1.0, got["free5gc_pcf_business_ue_policy_retry_total{reason=t3501_expiry}"])
	require.Equal(t, 2.0, got["free5gc_pcf_business_ue_policy_retry_total{reason=retry_after}"])
	require.Equal(t, 0.0, got["free5gc_pcf_business_ue_policy_retry_total{reason=awaiting_connectivity}"])
	require.Len(t, got, 1+4+3, "unknown label values must not create series")
}

func TestUEPolicyAssociationGaugeIsEvaluatedAtScrape(t *testing.T) {
	count := 0
	registry := newTestRegistry(t, func() int { return count })
	require.Zero(t, gathered(t, registry)["free5gc_pcf_business_ue_policy_associations"])
	count = 3
	require.Equal(t, 3.0, gathered(t, registry)["free5gc_pcf_business_ue_policy_associations"])
	count = 1
	require.Equal(t, 1.0, gathered(t, registry)["free5gc_pcf_business_ue_policy_associations"])
}

func TestUEPolicyNamespaceComesFromConfiguration(t *testing.T) {
	utils.EnableBusinessMetrics()
	registry := prometheus.NewRegistry()
	for _, collector := range GetUEPolicyMetrics("lab", func() int { return 0 }) {
		require.NoError(t, registry.Register(collector))
	}
	got := gathered(t, registry)
	require.Contains(t, got, "lab_pcf_business_ue_policy_associations")
	require.Contains(t, got, "lab_pcf_business_ue_policy_delivery_total{result=complete}")
}
