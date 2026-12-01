package consumer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/amf/Comm"
	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/pkg/factory"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
)

type namfService struct {
	consumer *Consumer

	nfComMu sync.RWMutex

	nfComClients map[string]*Comm.APIClient
}

func (s *namfService) tokenContext(servingNFID string) (context.Context, *models.ProblemDetails, error) {
	if servingNFID != "" {
		return s.consumer.Context().GetTokenCtxForNFInstance(
			models.Nrf_NFMgmt_ServiceName_NAMF_COMM, models.Nrf_NFMgmt_NFType_AMF, servingNFID)
	}
	return s.consumer.Context().GetTokenCtx(
		models.Nrf_NFMgmt_ServiceName_NAMF_COMM, models.Nrf_NFMgmt_NFType_AMF)
}

func (s *namfService) SubscribeUEPolicyN1(
	amfURI, servingNFID, supi, callbackURI string,
) (location, subscriptionID string, problem *models.ProblemDetails, err error) {
	client := s.getNFCommunicationClient(amfURI)
	if client == nil {
		return "", "", nil, fmt.Errorf("AMF URI is empty")
	}
	ctx, problem, err := s.tokenContext(servingNFID)
	if err != nil {
		return "", "", problem, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request := &Comm.N1N2MessageSubscribeRequest{
		UeContextId: &supi,
		RequestBody: &models.Amf_Comm_UeN1N2InfoSubscriptionCreateData{
			N1MessageClass:      models.Amf_Comm_N1MessageClass_UPDP,
			N1NotifyCallbackUri: callbackURI,
			NfId:                s.consumer.Context().NfId,
		},
	}
	response, err := client.N1N2SubscriptionsCollectionForIndividualUEContextsCollectionApi.
		N1N2MessageSubscribe(ctx, request)
	if err != nil {
		return "", "", problemFromOpenAPIError(err), err
	}
	if response == nil {
		return "", "", nil, fmt.Errorf("AMF returned an empty N1 subscription response")
	}
	id := ""
	if response.Amf_Comm_UeN1N2InfoSubscriptionCreatedData != nil {
		id = response.Amf_Comm_UeN1N2InfoSubscriptionCreatedData.N1n2NotifySubscriptionId
	}
	if id == "" {
		// A received Location can still identify the resource for compensation.
		location, parseErr := url.Parse(response.Location)
		prefix := "/namf-comm/v1/ue-contexts/" + url.PathEscape(supi) + "/n1-n2-messages/subscriptions/"
		if parseErr == nil {
			if pos := strings.Index(location.EscapedPath(), prefix); pos >= 0 {
				suffix := location.EscapedPath()[pos+len(prefix):]
				if suffix != "" && !strings.Contains(suffix, "/") {
					id, _ = url.PathUnescape(suffix)
				}
			}
		}
		return response.Location, id, nil, fmt.Errorf("AMF subscription response has no subscription ID")
	}
	return response.Location, id, nil, nil
}

func (s *namfService) UnsubscribeUEPolicyN1(
	amfURI, servingNFID, supi, subscriptionID string,
) (*models.ProblemDetails, error) {
	if amfURI == "" {
		return nil, fmt.Errorf("AMF URI is empty")
	}
	ctx, problem, err := s.tokenContext(servingNFID)
	if err != nil {
		return problem, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// The generated unsubscribe client drops the HTTP status for 404. Use the
	// same OpenAPI transport/token/metrics hooks while retaining that status.
	cfg := Comm.NewConfiguration()
	cfg.SetBasePath(amfURI)
	cfg.SetMetrics(sbi_metrics.SbiMetricHook)
	path := cfg.BasePath() + "/ue-contexts/" + url.PathEscape(supi) + "/n1-n2-messages/subscriptions/" + url.PathEscape(subscriptionID)
	request, err := openapi.PrepareRequest(ctx, cfg, path, http.MethodDelete, nil,
		map[string]string{"Accept": "application/json, application/problem+json"}, nil, nil, "", "", nil)
	if err != nil {
		return nil, err
	}
	response, err := openapi.CallAPI(cfg, request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
	if err != nil {
		return nil, err
	}
	problem = &models.ProblemDetails{}
	_ = json.Unmarshal(body, problem)
	problem.Status = int32(response.StatusCode)
	return problem, fmt.Errorf("AMF unsubscribe HTTP %d: %s", response.StatusCode, problem.Cause)
}

func (s *namfService) TransferUEPolicyN1(
	amfURI, servingNFID, supi, failureCallbackURI string,
	payload []byte,
) (location string, cause models.Amf_Comm_N1N2MessageTransferCause, problem *models.ProblemDetails, err error) {
	client := s.getNFCommunicationClient(amfURI)
	if client == nil {
		return "", "", nil, fmt.Errorf("AMF URI is empty")
	}
	ctx, problem, err := s.tokenContext(servingNFID)
	if err != nil {
		return "", "", problem, err
	}
	const contentID = "ue-policy"
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request := &Comm.N1N2MessageTransferRequest{
		UeContextId: &supi,
		RequestBody: &models.N1N2MessageTransferRequestBody{
			JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
				N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
					N1MessageClass:   models.Amf_Comm_N1MessageClass_UPDP,
					N1MessageContent: &models.RefToBinaryData{ContentId: contentID},
					NfId:             s.consumer.Context().NfId,
				},
				N1n2FailureTxfNotifURI: failureCallbackURI,
			},
			BinaryDataN1Message: &multipart.RelatedContent{ContentID: contentID, Content: payload},
		},
	}
	response, err := client.N1N2MessageCollectionCollectionApi.N1N2MessageTransfer(ctx, request)
	if err != nil {
		return "", "", problemFromOpenAPIError(err), err
	}
	if response == nil || response.Amf_Comm_N1N2MessageTransferRspData == nil {
		return "", "", nil, fmt.Errorf("AMF returned an empty N1 transfer response")
	}
	return response.Location, response.Amf_Comm_N1N2MessageTransferRspData.Cause, nil, nil
}

func problemFromOpenAPIError(err error) *models.ProblemDetails {
	generic, ok := err.(openapi.GenericOpenAPIError)
	if !ok {
		return nil
	}
	switch model := generic.Model().(type) {
	case models.ProblemDetails:
		return &model
	case *models.ProblemDetails:
		return model
	case Comm.N1N2MessageSubscribeError:
		return model.ProblemDetails
	case Comm.N1N2MessageUnSubscribeError:
		return model.ProblemDetails
	case Comm.N1N2MessageTransferError:
		if model.Amf_Comm_N1N2MessageTransferError != nil {
			return model.Amf_Comm_N1N2MessageTransferError.Error
		}
		return model.ProblemDetails
	default:
		return nil
	}
}

func (s *namfService) getNFCommunicationClient(uri string) *Comm.APIClient {
	if uri == "" {
		return nil
	}
	s.nfComMu.RLock()
	client, ok := s.nfComClients[uri]
	if ok {
		defer s.nfComMu.RUnlock()
		return client
	}

	configuration := Comm.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = Comm.NewAPIClient(configuration)

	s.nfComMu.RUnlock()
	s.nfComMu.Lock()
	defer s.nfComMu.Unlock()
	s.nfComClients[uri] = client
	return client
}

func (s *namfService) AmfStatusChangeSubscribe(amfUri string, guamiList []models.Guami) (
	problemDetails *models.ProblemDetails, err error,
) {
	logger.ConsumerLog.Debugf("PCF Subscribe to AMF status[%+v]", amfUri)
	pcfContext := s.consumer.pcf.Context()

	// Set client and set url
	client := s.getNFCommunicationClient(amfUri)

	subscriptionData := models.Amf_Comm_SubscriptionData{
		AmfStatusUri: fmt.Sprintf("%s"+factory.PcfCallbackResUriPrefix+"/amfstatus", pcfContext.GetIPv4Uri()),
		GuamiList:    guamiList,
	}
	amfStausChangeRequest := &Comm.AMFStatusChangeSubscribeRequest{
		RequestBody: &subscriptionData,
	}
	ctx, pd, err := pcfContext.GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NAMF_COMM, models.Nrf_NFMgmt_NFType_AMF)
	if err != nil {
		return pd, err
	}
	res, localErr := client.SubscriptionsCollectionCollectionApi.AMFStatusChangeSubscribe(
		ctx, amfStausChangeRequest)

	if localErr == nil {
		locationHeader := res.Location
		logger.ConsumerLog.Debugf("location header: %+v", locationHeader)

		subscriptionID := locationHeader[strings.LastIndex(locationHeader, "/")+1:]
		amfStatusSubsData := pcf_context.AMFStatusSubscriptionData{
			AmfUri:       amfUri,
			AmfStatusUri: res.Amf_Comm_SubscriptionData.AmfStatusUri,
			GuamiList:    res.Amf_Comm_SubscriptionData.GuamiList,
		}
		pcfContext.NewAmfStatusSubscription(subscriptionID, amfStatusSubsData)
	}

	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, localErr
	}
	return nil, localErr
}

// UEPolicyRetryAfter reads the structured TS 29.518 error; zero means there
// is no AMF-provided timer, not permission to spin or invent a retry interval.
func UEPolicyRetryAfter(err error) time.Duration {
	generic, ok := err.(openapi.GenericOpenAPIError)
	if !ok {
		return 0
	}
	model, ok := generic.Model().(Comm.N1N2MessageTransferError)
	if !ok || model.Amf_Comm_N1N2MessageTransferError == nil {
		return 0
	}
	info := model.Amf_Comm_N1N2MessageTransferError.ErrInfo
	if info == nil || info.RetryAfter <= 0 {
		return 0
	}
	return time.Duration(info.RetryAfter) * time.Second
}
