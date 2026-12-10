package processor

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/metrics/business"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/internal/uepolicy"
	"github.com/free5gc/pcf/pkg/factory"
)

func (p *Processor) CreateUEPolicyAssociation(
	request models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) (*pcf_context.UEPolicyAssociation, *models.Pcf_UEPolCtrl_PolicyAssociation, *models.ProblemDetails) {
	if problem := validateUEPolicyAssociationRequest(request); problem != nil {
		return nil, nil, problem
	}

	requestFeatures, err := openapi.NewSupportedFeature(request.SuppFeat)
	if err != nil {
		return nil, nil, uePolicyProblem(http.StatusBadRequest, "INVALID_SUPPORTED_FEATURES", err.Error())
	}
	supported := p.Context().PcfSuppFeats[models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL]
	negotiated := supported.NegotiateWith(requestFeatures).String()
	if negotiated == "" {
		negotiated = "0"
	}

	association := p.Context().NewUEPolicyAssociation(request, negotiated)
	if association.IsDeleted() {
		// Only reachable when a Delete retires this association concurrently.
		return nil, nil, uePolicyProblem(http.StatusServiceUnavailable, "AMF_CLEANUP_PENDING",
			"the UE policy association of this SUPI is being deleted; retry the Create")
	}
	if !association.MatchesRequest(request) {
		return nil, nil, uePolicyProblem(http.StatusConflict, "ASSOCIATION_EXISTS",
			"a different UE policy association already exists for this SUPI")
	}
	if config := p.uePolicyConfig(); config != nil && config.Enabled {
		features, _ := openapi.NewSupportedFeature(negotiated)
		if features.GetFeature(3) {
			association.RequestConnectivityUpdates()
		}
	}

	response := association.PolicyAssociation()
	// In a non-roaming association the UE policy is delivered through Namf
	// Communication, never through this response's uePolicy field.
	response.UePolicy = ""
	return association, &response, nil
}

func (p *Processor) ReadUEPolicyAssociation(
	id string,
) (*models.Pcf_UEPolCtrl_PolicyAssociation, *models.ProblemDetails) {
	association, ok := p.Context().GetUEPolicyAssociation(id)
	if !ok {
		return nil, uePolicyProblem(http.StatusNotFound, "CONTEXT_NOT_FOUND", "UE policy association not found")
	}
	response := association.PolicyAssociation()
	response.UePolicy = ""
	return &response, nil
}

func (p *Processor) UpdateUEPolicyAssociation(
	id string,
	update models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest,
) (*models.Pcf_UEPolCtrl_PolicyUpdate, *models.ProblemDetails) {
	association, ok := p.Context().GetUEPolicyAssociation(id)
	if !ok {
		return nil, uePolicyProblem(http.StatusNotFound, "CONTEXT_NOT_FOUND", "UE policy association not found")
	}
	if update.NotificationUri != "" {
		if err := validateHTTPURI(update.NotificationUri); err != nil {
			return nil, uePolicyProblem(http.StatusBadRequest, "INVALID_NOTIFICATION_URI", err.Error())
		}
	}
	if !association.IsRoaming() && (update.UePolDelResult != "" || update.UePolTransFailNotif != nil) {
		return nil, uePolicyProblem(http.StatusBadRequest, "INVALID_UPDATE",
			"non-roaming AMF updates must not carry UE policy delivery results")
	}
	// Relocation of a live AMF subscription needs a separate migration flow.
	_, subscriptionID, _, servingNFID := association.AMFSubscription()
	if subscriptionID != "" && update.ServingNfId != "" && update.ServingNfId != servingNFID {
		return nil, uePolicyProblem(http.StatusConflict, "AMF_RELOCATION_UNSUPPORTED", "delete the old association before AMF relocation")
	}
	if update.ConnectState != "" {
		features, _ := openapi.NewSupportedFeature(association.PolicyAssociation().SuppFeat)
		if !features.GetFeature(3) || (update.ConnectState != models.Amf_EvtExpos_CmState_CONNECTED &&
			update.ConnectState != models.Amf_EvtExpos_CmState_IDLE) {
			return nil, uePolicyProblem(http.StatusBadRequest, "INVALID_UPDATE",
				"unnegotiated or invalid connectivity state")
		}
	}
	if !association.ApplyUpdate(update) {
		return nil, uePolicyProblem(http.StatusNotFound, "CONTEXT_NOT_FOUND", "UE policy association not found")
	}
	return &models.Pcf_UEPolCtrl_PolicyUpdate{
		ResourceUri: p.uePolicyAssociationURI(id),
	}, nil
}

// StartUEPolicyDelivery runs after the HTTP Create response has been flushed.
// It is also the retry entry point for a subsequent AMF UE policy request.
func (p *Processor) StartUEPolicyDelivery(id string) {
	config := p.uePolicyConfig()
	if config == nil || !config.Enabled {
		return
	}
	association, ok := p.Context().GetUEPolicyAssociation(id)
	if !ok {
		return
	}
	association.LockDelivery()
	defer association.UnlockDelivery()
	if !association.ClaimDelivery() {
		return
	}
	request := association.PolicyAssociation().Request
	if request.AccessType != "" && request.AccessType != models.AccessType_3_GPP_ACCESS {
		association.SetDeliveryError("fixed URSP delivery supports 3GPP access only", false)
		logger.CallbackLog.Infof("UE policy association %s (SUPI %s): URSP not delivered: access type %s, "+
			"only 3GPP access is supported", id, request.Supi, request.AccessType)
		return
	}
	if request.ServingPlmn != nil && (request.ServingPlmn.Mcc != config.PlmnID.MCC || request.ServingPlmn.Mnc != config.PlmnID.MNC || request.ServingPlmn.Nid != "") {
		association.SetDeliveryError("fixed URSP PLMN differs from serving PLMN or SNPN is unsupported", false)
		logger.CallbackLog.Infof("UE policy association %s (SUPI %s): URSP not delivered: serving PLMN %s/%s "+
			"(NID %q) differs from ursp.plmnId %s/%s or is an SNPN", id, request.Supi,
			request.ServingPlmn.Mcc, request.ServingPlmn.Mnc, request.ServingPlmn.Nid, config.PlmnID.MCC, config.PlmnID.MNC)
		return
	}
	if association.IsRoaming() {
		association.SetDeliveryError("fixed URSP supports non-roaming associations only", false)
		logger.CallbackLog.Infof("UE policy association %s (SUPI %s): URSP not delivered: roaming association "+
			"(hPcfId %s), only non-roaming is supported", id, request.Supi, request.HPcfId)
		return
	}
	if problem := p.initializeUEPolicyDelivery(association, *config); problem != nil {
		if !temporaryUEPolicyTransferCause(problem.Cause) {
			pending, _, _ := association.DeliveryState()
			if problem.Cause == "AMF_DISCOVERY_FAILURE" {
				// No remote resource was created, so a later negotiated readiness
				// notification can safely retry discovery.
				pending = true
			}
			association.SetDeliveryError(problem.Cause+": "+problem.Detail, pending)
		}
		logger.CallbackLog.Warnf("UE policy delivery %s: %s: %s", id, problem.Cause, problem.Detail)
	} else {
		association.SetDeliveryError("", false)
	}
}

func temporaryUEPolicyTransferCause(cause string) bool {
	switch cause {
	case "TEMPORARY_REJECT_REGISTRATION_ONGOING", "TEMPORARY_REJECT_HANDOVER_ONGOING", "HIGHER_PRIORITY_REQUEST_ONGOING":
		return true
	default:
		return false
	}
}

func (p *Processor) DeleteUEPolicyAssociation(id string) *models.ProblemDetails {
	association, exists := p.Context().GetUEPolicyAssociation(id)
	if !exists {
		association, exists = p.Context().UEPolicyCleanup(id)
	}
	if !exists {
		return nil
	} // idempotent deletion
	association.LockDelivery()
	defer association.UnlockDelivery()
	live, liveExists := p.Context().GetUEPolicyAssociation(id)
	cleanup, cleanupExists := p.Context().UEPolicyCleanup(id)
	if (!liveExists || live != association) && (!cleanupExists || cleanup != association) {
		return nil
	}
	if liveExists && live == association {
		p.Context().RetireUEPolicyAssociation(association)
	}
	amfURI, subscriptionID, supi, servingNFID := association.AMFSubscription()
	if subscriptionID == "" && association.SubscriptionUncertain() {
		// The N1N2MessageSubscribe outcome is unknown and no subscription ID was
		// ever received, so there is no resource the PCF can address with
		// N1N2MessageUnSubscribe (TS 29.518 5.2.2.3.4 needs the ID), and no
		// later Delete can do better. TS 29.525 4.2.5: the PCF shall delete the
		// policy association. Drop the local state; a subscription that the AMF
		// may still hold belongs to the AMF UE context, and its notifications
		// reach a removed association ID and are acknowledged as stale.
		association.SetDeliveryError("AMF subscription outcome unknown; deleted locally", false)
		logger.CallbackLog.Warnf("UE policy association %s (SUPI %s): AMF N1 subscription outcome at %s is unknown "+
			"and has no ID; deleted locally without N1N2MessageUnSubscribe", id, supi, amfURI)
		p.Context().UEPolicyCleanupPool.Delete(id)
		return nil
	}

	if subscriptionID != "" {
		if p.Consumer() == nil {
			association.SetDeliveryError("AMF unsubscribe pending: consumer unavailable", false)
			return uePolicyProblem(http.StatusBadGateway, "AMF_CLEANUP_PENDING", "Namf consumer unavailable")
		}
		problem, err := p.Consumer().UnsubscribeUEPolicyN1(amfURI, servingNFID, supi, subscriptionID)
		if err != nil && (problem == nil || problem.Status != http.StatusNotFound) {
			detail := "AMF unsubscribe pending: " + err.Error()
			association.SetDeliveryError(detail, false)
			logger.CallbackLog.Errorf("UE policy cleanup %s: %s", id, detail)
			return uePolicyProblem(http.StatusBadGateway, "AMF_CLEANUP_PENDING", detail)
		}
	}
	p.Context().UEPolicyCleanupPool.Delete(id)
	return nil
}

func (p *Processor) uePolicyConfig() *factory.URSPConfig {
	config := p.Config()
	if config == nil || config.Configuration == nil {
		return nil
	}
	return config.Configuration.URSP
}

func (p *Processor) initializeUEPolicyDelivery(
	association *pcf_context.UEPolicyAssociation,
	config factory.URSPConfig,
) *models.ProblemDetails {
	if p.Consumer() == nil {
		return uePolicyProblem(http.StatusInternalServerError, "SYSTEM_FAILURE", "Namf consumer is unavailable")
	}
	request := association.PolicyAssociation().Request
	if request == nil {
		return uePolicyProblem(http.StatusInternalServerError, "SYSTEM_FAILURE", "association request is unavailable")
	}
	// Validate/encode before creating any remote subscription.
	if _, err := uepolicy.EncodeManageCommand(1, config); err != nil {
		return uePolicyProblem(http.StatusInternalServerError, "UE_POLICY_ENCODING_FAILURE", err.Error())
	}
	amfURI, subscriptionID, _, _ := association.AMFSubscription()
	if subscriptionID == "" {
		var err error
		amfURI, err = p.Consumer().ResolveAMFCommunicationURI(p.Context().NrfUri, request.ServingNfId, request.Guami)
		if err != nil {
			return uePolicyProblem(http.StatusBadGateway, "AMF_DISCOVERY_FAILURE", err.Error())
		}
		callbackBase := p.Context().GetIPv4Uri() + factory.PcfCallbackResUriPrefix + "/ue-policy/" + association.ID
		location, id, problem, err := p.Consumer().SubscribeUEPolicyN1(amfURI, request.ServingNfId, request.Supi, callbackBase+"/n1-message-notify")
		if err != nil {
			// A timeout may occur after AMF created the subscription. Preserve every
			// known identifier; do not blindly POST another subscription on retry.
			if id != "" || problem == nil || problem.Status >= 500 {
				association.SetAMFSubscription(amfURI, location, id)
				if id == "" {
					association.SetSubscriptionUncertain()
				}
			}
			if problem != nil {
				return problem
			}
			return uePolicyProblem(http.StatusBadGateway, "AMF_SUBSCRIPTION_FAILURE", err.Error())
		}
		association.SetAMFSubscription(amfURI, location, id)
	}

	transaction, err := association.BeginTransaction([]uint16{config.UPSC}, func(pti byte) ([]byte, error) {
		return uepolicy.EncodeManageCommand(pti, config)
	})
	if err != nil {
		if errors.Is(err, pcf_context.ErrNoUEPolicyPTI) {
			return uePolicyProblem(http.StatusServiceUnavailable, "UE_POLICY_PTI_EXHAUSTED",
				"delete and recreate the association before starting another UE policy procedure")
		}
		return uePolicyProblem(http.StatusInternalServerError, "UE_POLICY_ENCODING_FAILURE", err.Error())
	}
	if problem := p.transferUEPolicyCommand(association, transaction.PTI, transaction.Command, config); problem != nil {
		return problem
	}
	return nil
}

func (p *Processor) transferUEPolicyCommand(
	association *pcf_context.UEPolicyAssociation,
	pti byte,
	command []byte,
	config factory.URSPConfig,
) *models.ProblemDetails {
	amfURI, _, supi, servingNFID := association.AMFSubscription()
	failureURI := p.Context().GetIPv4Uri() + factory.PcfCallbackResUriPrefix +
		"/ue-policy/" + association.ID + "/transfer-failure"
	active, _ := association.TransactionSnapshot()
	if active == nil || active.PTI != pti {
		return nil
	}
	failureURI += fmt.Sprintf("?transaction=%d", active.Generation)
	var location string
	var cause models.Amf_Comm_N1N2MessageTransferCause
	var problem *models.ProblemDetails
	var err error
	if !association.Dispatch(pti, func() {
		location, cause, problem, err = p.Consumer().TransferUEPolicyN1(amfURI, servingNFID, supi, failureURI, command)
		if err == nil && successfulTransferCause(cause) {
			association.SetTransferURI(pti, location)
		}
	}) {
		return nil
	}

	if err != nil {
		if !association.FinishTransaction(pti, pcf_context.UEPolicyTransactionFailed, nil, err.Error(), config.T3501Duration()) {
			return nil
		}
		business.IncUEPolicyDelivery(business.RESULT_FAILED)
		logger.CallbackLog.Infof("UE policy association %s (SUPI %s): N1N2MessageTransfer for PTI %d failed: %v",
			association.ID, supi, pti, err)
		if problem != nil {
			if temporaryUEPolicyTransferCause(problem.Cause) {
				delay := consumer.UEPolicyRetryAfter(err)
				if delay > 0 {
					association.SetDeliveryError(problem.Cause, true)
					if association.ScheduleDelivery(delay, func() { p.StartUEPolicyDelivery(association.ID) }) {
						business.IncUEPolicyRetry(business.REASON_RETRY_AFTER)
						logger.CallbackLog.Infof("UE policy association %s: AMF %s, retrying in %s (AMF retryAfter)",
							association.ID, problem.Cause, delay)
					}
				} else if association.HasConnectivityTrigger() {
					association.SetDeliveryError(problem.Cause, true)
					business.IncUEPolicyRetry(business.REASON_AWAITING_CONNECTIVITY)
					logger.CallbackLog.Infof("UE policy association %s: AMF %s, waiting for CON_STATE_CH CONNECTED",
						association.ID, problem.Cause)
				} else {
					// retryAfter is optional (TS 29.518 6.1.6.2.32) and without a
					// negotiated CON_STATE_CH nothing else will restart delivery.
					// Retry after a local interval, like the SMF's locally
					// configured guard timer for a temporarily rejected transfer
					// (TS 23.502 4.2.3.3); ScheduleDelivery keeps the five-attempt cap.
					delay = config.TemporaryRejectRetryDuration()
					association.SetDeliveryError(problem.Cause+": no retryAfter, retrying after "+delay.String(), true)
					if association.ScheduleDelivery(delay, func() { p.StartUEPolicyDelivery(association.ID) }) {
						business.IncUEPolicyRetry(business.REASON_RETRY_AFTER)
						logger.CallbackLog.Infof("UE policy association %s: AMF %s without retryAfter, retrying in %s "+
							"(ursp.temporaryRejectRetry)", association.ID, problem.Cause, delay)
					}
				}
			}
			return problem
		}
		return uePolicyProblem(http.StatusBadGateway, "AMF_TRANSFER_FAILURE", err.Error())
	}
	if !successfulTransferCause(cause) {
		detail := "AMF did not accept UE policy transfer: " + string(cause)
		if association.FinishTransaction(pti, pcf_context.UEPolicyTransactionFailed, nil, detail, config.T3501Duration()) {
			business.IncUEPolicyDelivery(business.RESULT_FAILED)
			logger.CallbackLog.Infof("UE policy association %s (SUPI %s): PTI %d: %s", association.ID, supi, pti, detail)
		}
		return uePolicyProblem(http.StatusServiceUnavailable, "UE_POLICY_TRANSFER_NOT_ACCEPTED", detail)
	}
	duration := config.T3501Duration()
	association.ArmT3501(pti, duration, func() {
		p.handleT3501Expiry(association.ID, association.Generation, pti, config)
	})
	return nil
}

func successfulTransferCause(cause models.Amf_Comm_N1N2MessageTransferCause) bool {
	switch cause {
	case models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE,
		models.Amf_Comm_N1N2MessageTransferCause_N1_N2_TRANSFER_INITIATED,
		models.Amf_Comm_N1N2MessageTransferCause_WAITING_FOR_ASYNCHRONOUS_TRANSFER:
		return true
	default:
		return false
	}
}

func (p *Processor) handleT3501Expiry(
	id string,
	generation uint64,
	pti byte,
	config factory.URSPConfig,
) {
	association, ok := p.Context().GetUEPolicyAssociation(id)
	if !ok || association.Generation != generation {
		return
	}
	command, retransmit, aborted := association.ExpireT3501(pti, config.T3501Duration())
	supi := association.PolicyAssociation().Request.Supi
	if aborted {
		// TS 24.501 D.2.1.5 a): on the fifth expiry the PCF aborts the procedure.
		business.IncUEPolicyDelivery(business.RESULT_TIMED_OUT)
		logger.CallbackLog.Infof("UE policy association %s (SUPI %s): T3501 expired the fifth time for PTI %d, "+
			"procedure aborted without MANAGE UE POLICY COMPLETE", id, supi, pti)
		return
	}
	if !retransmit {
		return
	}
	retries := uint8(0)
	if active, _ := association.TransactionSnapshot(); active != nil {
		retries = active.RetryCount
	}
	business.IncUEPolicyRetry(business.REASON_T3501_EXPIRY)
	logger.CallbackLog.Infof("UE policy association %s (SUPI %s): T3501 expired for PTI %d, "+
		"retransmitting MANAGE UE POLICY COMMAND (%d/4)", id, supi, pti, retries)
	_ = p.transferUEPolicyCommand(association, pti, command, config)
}

func (p *Processor) HandleUEPolicyN1Response(id, subscriptionID string, payload []byte) error {
	association, ok := p.Context().GetUEPolicyAssociation(id)
	if !ok {
		return nil // stale callback: acknowledge but never affect a new context
	}
	if !association.MatchesSubscription(subscriptionID) {
		return nil
	}
	response, err := uepolicy.DecodeResponse(payload)
	if err != nil {
		logger.CallbackLog.Warnf("UE policy association %s: cannot decode UE policy delivery message %x: %v",
			id, payload, err)
		return err
	}
	duration := factory.DefaultT3501
	if config := p.uePolicyConfig(); config != nil {
		duration = config.T3501Duration()
	}
	active, _ := association.TransactionSnapshot()
	if active == nil || active.PTI != response.PTI {
		return nil
	}
	if response.Type == uepolicy.MessageTypeManageReject {
		if err := uepolicy.ValidateReject(response, active.Command); err != nil {
			return err
		}
	}
	status := pcf_context.UEPolicyTransactionComplete
	var failed []pcf_context.UEPolicyInstructionResult
	if response.Type == uepolicy.MessageTypeManageReject {
		status = pcf_context.UEPolicyTransactionRejected
		for _, result := range response.Results {
			failed = append(failed, pcf_context.UEPolicyInstructionResult{
				UPSC: result.UPSC, FailedInstructionOrder: result.FailedInstructionOrder, Cause: result.Cause,
			})
		}
	}
	if association.FinishTransaction(response.PTI, status, failed, "", duration) {
		business.IncUEPolicyDelivery(business.ResultOf(string(status)))
		_, _, supi, _ := association.AMFSubscription()
		if status == pcf_context.UEPolicyTransactionComplete {
			logger.CallbackLog.Infof("UE policy association %s (SUPI %s): MANAGE UE POLICY COMPLETE received for PTI %d",
				id, supi, response.PTI)
		} else {
			logger.CallbackLog.Infof("UE policy association %s (SUPI %s): MANAGE UE POLICY COMMAND REJECT received "+
				"for PTI %d: %s", id, supi, response.PTI, formatUEPolicyResults(failed))
		}
	}
	return nil
}

// formatUEPolicyResults prints the UE policy section management result
// (TS 24.501 D.6.3) as UPSC, failed instruction order and cause value.
func formatUEPolicyResults(results []pcf_context.UEPolicyInstructionResult) string {
	if len(results) == 0 {
		return "no failed instruction"
	}
	parts := make([]string, 0, len(results))
	for _, result := range results {
		parts = append(parts, fmt.Sprintf("UPSC %d instruction %d cause #%d",
			result.UPSC, result.FailedInstructionOrder, result.Cause))
	}
	return strings.Join(parts, "; ")
}

func (p *Processor) HandleUEPolicyTransferFailure(
	id string,
	generation uint64,
	notification models.Amf_Comm_N1N2MsgTxfrFailureNotification,
) {
	association, ok := p.Context().GetUEPolicyAssociation(id)
	if !ok {
		return
	}
	duration := factory.DefaultT3501
	if config := p.uePolicyConfig(); config != nil {
		duration = config.T3501Duration()
	}
	if association.FinishTransferFailure(generation, notification.N1n2MsgDataUri,
		string(notification.Cause), duration) {
		business.IncUEPolicyDelivery(business.RESULT_FAILED)
		logger.CallbackLog.Infof("UE policy association %s: AMF reported N1N2 transfer failure %s",
			id, notification.Cause)
		switch notification.Cause {
		case models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING,
			models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_REACHABLE_FOR_SESSION:
			if association.HasConnectivityTrigger() {
				association.SetDeliveryError(string(notification.Cause), true)
				business.IncUEPolicyRetry(business.REASON_AWAITING_CONNECTIVITY)
			} else {
				association.SetDeliveryError(string(notification.Cause)+": no negotiated connectivity trigger", false)
			}
		}
	}
}

// ResumeUEPolicyDelivery accepts only readiness signals defined by the UE
// policy association: a UE policy request, or negotiated CON_STATE_CH to
// CONNECTED. An unrelated update cannot trigger another delivery.
func (p *Processor) ResumeUEPolicyDelivery(
	id string,
	update models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest,
) {
	if update.UePolReq != "" {
		if association, ok := p.Context().GetUEPolicyAssociation(id); ok && association.QueueDelivery(true) {
			p.StartUEPolicyDelivery(id)
		}
		return
	}
	if update.ConnectState != models.Amf_EvtExpos_CmState_CONNECTED {
		return
	}
	association, ok := p.Context().GetUEPolicyAssociation(id)
	if !ok {
		return
	}
	features, _ := openapi.NewSupportedFeature(association.PolicyAssociation().SuppFeat)
	if !features.GetFeature(3) {
		return
	}
	for _, trigger := range update.Triggers {
		if trigger == models.Pcf_UEPolCtrl_RequestTrigger_CON_STATE_CH {
			p.StartUEPolicyDelivery(id)
			return
		}
	}
}

func (p *Processor) uePolicyAssociationURI(id string) string {
	return p.Context().GetIPv4Uri() + factory.PcfUePolicyCtlResUriPrefix + "policies/" + id
}

func validateUEPolicyAssociationRequest(request models.Pcf_UEPolCtrl_PolicyAssociationRequest) *models.ProblemDetails {
	if request.Supi == "" || request.NotificationUri == "" || request.SuppFeat == "" {
		return uePolicyProblem(http.StatusBadRequest, "MANDATORY_IE_MISSING",
			"supi, notificationUri, and suppFeat are required")
	}
	if err := validateHTTPURI(request.NotificationUri); err != nil {
		return uePolicyProblem(http.StatusBadRequest, "INVALID_NOTIFICATION_URI", err.Error())
	}
	if _, err := openapi.NewSupportedFeature(request.SuppFeat); err != nil {
		return uePolicyProblem(http.StatusBadRequest, "INVALID_SUPPORTED_FEATURES", err.Error())
	}
	if request.ServingPlmn != nil {
		if err := validatePLMN(request.ServingPlmn); err != nil {
			return uePolicyProblem(http.StatusBadRequest, "INVALID_PLMN", err.Error())
		}
	}
	return nil
}

func validateHTTPURI(value string) error {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("notification URI must be an absolute HTTP or HTTPS URI")
	}
	return nil
}

func validatePLMN(plmn *models.PlmnIdNid) error {
	if plmn == nil || len(plmn.Mcc) != 3 || (len(plmn.Mnc) != 2 && len(plmn.Mnc) != 3) {
		return fmt.Errorf("PLMN requires a three-digit MCC and a two- or three-digit MNC")
	}
	for _, digit := range plmn.Mcc + plmn.Mnc {
		if digit < '0' || digit > '9' {
			return fmt.Errorf("PLMN MCC and MNC must contain only digits")
		}
	}
	return nil
}

func uePolicyProblem(status int32, cause, detail string) *models.ProblemDetails {
	return &models.ProblemDetails{
		Status: status,
		Title:  http.StatusText(int(status)),
		Cause:  cause,
		Detail: detail,
	}
}
