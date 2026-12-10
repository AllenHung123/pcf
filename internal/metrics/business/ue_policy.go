// Package business holds PCF business metrics. It follows the AMF pattern
// (free5gc/amf internal/metrics/business): the namespace comes from the
// configuration (default "free5gc") and the subsystem is "pcf_business".
//
// Custom collectors are registered by free5gc/util metrics on the raw
// registry, so these series carry no nf_type label:
//
//	free5gc_pcf_business_ue_policy_associations                gauge
//	free5gc_pcf_business_ue_policy_delivery_total{result=...}  counter
//	free5gc_pcf_business_ue_policy_retry_total{reason=...}     counter
package business

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/free5gc/util/metrics/utils"
)

const (
	SUBSYSTEM_NAME                            = "pcf_business"
	UE_POLICY_METRICS utils.MetricTypeEnabled = "ue-policy"

	UE_POLICY_ASSOC_GAUGE_NAME      = "ue_policy_associations"
	UE_POLICY_ASSOC_GAUGE_DESC      = "Current number of Npcf_UEPolicyControl associations held by the PCF"
	UE_POLICY_DELIVERY_COUNTER_NAME = "ue_policy_delivery_total"
	UE_POLICY_DELIVERY_COUNTER_DESC = "Finished UE policy delivery (TS 24.501 Annex D) transactions by result"
	UE_POLICY_RETRY_COUNTER_NAME    = "ue_policy_retry_total"
	UE_POLICY_RETRY_COUNTER_DESC    = "UE policy delivery retransmissions and deferred retries by reason"

	RESULT_LABEL = "result"
	REASON_LABEL = "reason"

	// result: why a transaction ended.
	RESULT_COMPLETE  = "complete"  // MANAGE UE POLICY COMPLETE received
	RESULT_REJECTED  = "rejected"  // MANAGE UE POLICY COMMAND REJECT received
	RESULT_FAILED    = "failed"    // Namf N1N2MessageTransfer failed or was not accepted
	RESULT_TIMED_OUT = "timed_out" // fifth T3501 expiry (TS 24.501 D.2.1.5)

	// reason: why the PCF sends (or waits to send) the policy again.
	REASON_T3501_EXPIRY          = "t3501_expiry"          // retransmission on T3501 expiry one to four
	REASON_RETRY_AFTER           = "retry_after"           // retry scheduled after an AMF temporary rejection
	REASON_AWAITING_CONNECTIVITY = "awaiting_connectivity" // waiting for a CON_STATE_CH CONNECTED report
)

// Results and Reasons are every legal label value. Both counters are created
// with each of them at zero, so the first event is visible to increase() and
// rate() and an idle PCF reports 0 instead of no series.
var (
	Results = []string{RESULT_COMPLETE, RESULT_REJECTED, RESULT_FAILED, RESULT_TIMED_OUT}
	Reasons = []string{REASON_T3501_EXPIRY, REASON_RETRY_AFTER, REASON_AWAITING_CONNECTIVITY}
)

var (
	uePolicyDeliveryCounter atomic.Pointer[prometheus.CounterVec]
	uePolicyRetryCounter    atomic.Pointer[prometheus.CounterVec]
)

// GetUEPolicyMetrics builds the UE policy collectors. countAssociations is
// evaluated at scrape time, so the gauge cannot drift from the association
// store (there is no Inc/Dec bookkeeping on the Create and Delete paths).
func GetUEPolicyMetrics(namespace string, countAssociations func() int) []prometheus.Collector {
	associations := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: namespace,
		Subsystem: SUBSYSTEM_NAME,
		Name:      UE_POLICY_ASSOC_GAUGE_NAME,
		Help:      UE_POLICY_ASSOC_GAUGE_DESC,
	}, func() float64 {
		if countAssociations == nil {
			return 0
		}
		return float64(countAssociations())
	})

	delivery := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: SUBSYSTEM_NAME,
		Name:      UE_POLICY_DELIVERY_COUNTER_NAME,
		Help:      UE_POLICY_DELIVERY_COUNTER_DESC,
	}, []string{RESULT_LABEL})
	retry := prometheus.NewCounterVec(prometheus.CounterOpts{
		Namespace: namespace,
		Subsystem: SUBSYSTEM_NAME,
		Name:      UE_POLICY_RETRY_COUNTER_NAME,
		Help:      UE_POLICY_RETRY_COUNTER_DESC,
	}, []string{REASON_LABEL})
	for _, result := range Results {
		delivery.WithLabelValues(result)
	}
	for _, reason := range Reasons {
		retry.WithLabelValues(reason)
	}
	uePolicyDeliveryCounter.Store(delivery)
	uePolicyRetryCounter.Store(retry)

	return []prometheus.Collector{associations, delivery, retry}
}

// ResultOf maps a pcf_context.UEPolicyTransactionStatus ("COMPLETE",
// "REJECTED", "FAILED", "TIMED_OUT") to its result label value. Any other
// status returns "" and is not counted.
func ResultOf(status string) string {
	switch status {
	case "COMPLETE":
		return RESULT_COMPLETE
	case "REJECTED":
		return RESULT_REJECTED
	case "FAILED":
		return RESULT_FAILED
	case "TIMED_OUT":
		return RESULT_TIMED_OUT
	default:
		return ""
	}
}

// IncUEPolicyDelivery counts one finished transaction. Unknown label values
// are ignored so that a caller can never create an unexpected series.
func IncUEPolicyDelivery(result string) {
	counter := uePolicyDeliveryCounter.Load()
	if !utils.IsBusinessMetricsEnabled() || counter == nil || !contains(Results, result) {
		return
	}
	counter.WithLabelValues(result).Inc()
}

// IncUEPolicyRetry counts one retransmission or deferred retry.
func IncUEPolicyRetry(reason string) {
	counter := uePolicyRetryCounter.Load()
	if !utils.IsBusinessMetricsEnabled() || counter == nil || !contains(Reasons, reason) {
		return
	}
	counter.WithLabelValues(reason).Inc()
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
