package consumer

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/udr/DR"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	sbi_metrics "github.com/free5gc/util/metrics/sbi"
)

// GetUEPolicySet reads the subscriber-specific UE policy document. A missing
// document is distinct from a transport failure.
func (s *nudrService) GetUEPolicySet(uri, supi string) (*models.Udr_DR_UePolicySet, *models.ProblemDetails, error) {
	if uri == "" || supi == "" {
		return nil, nil, errors.New("UDR URI and SUPI are required")
	}
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil || pd != nil {
		return nil, pd, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	resp, err := s.getDataSubscription(uri).UEPolicySetDocumentApi.ReadUEPolicySet(ctx,
		&DR.ReadUEPolicySetRequest{UeId: &supi})
	if err == nil {
		if resp == nil {
			return nil, nil, errors.New("UDR returned an empty UE policy response")
		}
		return resp.Udr_DR_UePolicySet, nil, nil
	}
	if apiErr, ok := err.(openapi.GenericOpenAPIError); ok {
		if response, ok := apiErr.Model().(DR.ReadUEPolicySetError); ok && response.ProblemDetails != nil {
			return nil, response.ProblemDetails, nil
		}
	}
	return nil, nil, err
}

// CreateFallbackPolicySet stores the confirmed section only if provisioning
// has not already created a subscriber policy. Keep If-None-Match off shared clients.
func (s *nudrService) CreateFallbackPolicySet(uri, supi string, set *models.Udr_DR_UePolicySet) error {
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return err
	}
	if pd != nil {
		return errors.New(pd.Cause)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cfg := DR.NewConfiguration()
	cfg.SetBasePath(uri)
	cfg.SetMetrics(sbi_metrics.SbiMetricHook)
	cfg.AddDefaultHeader("If-None-Match", "*")
	_, err = DR.NewAPIClient(cfg).UEPolicySetDocumentApi.CreateOrReplaceUEPolicySet(ctx,
		&DR.CreateOrReplaceUEPolicySetRequest{UeId: &supi, RequestBody: set})
	return err
}

// UpdateUEPolicyUPSIs records the sections confirmed by the UE.
func (s *nudrService) UpdateUEPolicyUPSIs(uri, supi string, upsis []string) (*models.ProblemDetails, error) {
	if uri == "" || supi == "" {
		return nil, errors.New("UDR URI and SUPI are required")
	}
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil || pd != nil {
		return pd, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if len(upsis) == 0 {
		// UePolicySetPatch.upsis requires at least one item. PUT the complete
		// document without upsis, then check that the UDR removed the field.
		set, readProblem, readErr := s.GetUEPolicySet(uri, supi)
		if readErr != nil || readProblem != nil {
			return readProblem, readErr
		}
		if set == nil {
			return nil, errors.New("UDR returned an empty UE policy set")
		}
		set.Upsis = nil
		_, err = s.getDataSubscription(uri).UEPolicySetDocumentApi.CreateOrReplaceUEPolicySet(ctx,
			&DR.CreateOrReplaceUEPolicySetRequest{UeId: &supi, RequestBody: set})
		if err != nil {
			if apiErr, ok := err.(openapi.GenericOpenAPIError); ok {
				if response, ok := apiErr.Model().(DR.CreateOrReplaceUEPolicySetError); ok && response.ProblemDetails != nil {
					return response.ProblemDetails, nil
				}
			}
			return nil, err
		}
		stored, readProblem, readErr := s.GetUEPolicySet(uri, supi)
		if readErr != nil || readProblem != nil {
			return readProblem, readErr
		}
		if stored == nil || len(stored.Upsis) != 0 {
			return nil, errors.New("UDR PUT did not remove the old UPSIs")
		}
		return nil, nil
	}
	patch := models.Udr_DR_UePolicySetPatch{Upsis: upsis}
	_, err = s.getDataSubscription(uri).UEPolicySetDocumentApi.UpdateUEPolicySet(ctx,
		&DR.UpdateUEPolicySetRequest{UeId: &supi, RequestBody: &patch})
	if err == nil {
		return nil, nil
	}
	if apiErr, ok := err.(openapi.GenericOpenAPIError); ok {
		if response, ok := apiErr.Model().(DR.UpdateUEPolicySetError); ok && response.ProblemDetails != nil {
			return response.ProblemDetails, nil
		}
	}
	return nil, err
}

type nudrService struct {
	consumer *Consumer

	nfDataSubMu sync.RWMutex

	nfDataSubClients map[string]*DR.APIClient
}

func (s *nudrService) getDataSubscription(uri string) *DR.APIClient {
	if uri == "" {
		return nil
	}
	s.nfDataSubMu.RLock()
	client, ok := s.nfDataSubClients[uri]
	if ok {
		defer s.nfDataSubMu.RUnlock()
		return client
	}

	configuration := DR.NewConfiguration()
	configuration.SetBasePath(uri)
	configuration.SetMetrics(sbi_metrics.SbiMetricHook)
	client = DR.NewAPIClient(configuration)

	s.nfDataSubMu.RUnlock()
	s.nfDataSubMu.Lock()
	defer s.nfDataSubMu.Unlock()
	s.nfDataSubClients[uri] = client
	return client
}

func (s *nudrService) GetSessionManagementPolicyData(uri string,
	ueId string, sliceInfo *models.Snssai, dnn string) (
	resp *DR.ReadSessionManagementPolicyDataResponse,
	problemDetails *models.ProblemDetails, err error,
) {
	if uri == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetSessionManagementPolicyData Can't find UDR URI")
		return nil, &problemDetail, nil
	}

	if ueId == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetSessionManagementPolicyData Can't find UE ID")
		return nil, &problemDetail, nil
	}

	if sliceInfo == nil {
		problemDetails := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetSessionManagementPolicyData Can't find Slice Info")
		return nil, &problemDetails, nil
	}

	if dnn == "" {
		problemDetails := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetSessionManagementPolicyData Can't find DNN")
		return nil, &problemDetails, nil
	}

	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, nil, err
	} else if pd != nil {
		return nil, pd, nil
	}

	client := s.getDataSubscription(uri)
	param := DR.ReadSessionManagementPolicyDataRequest{
		UeId:   &ueId,
		Snssai: sliceInfo,
		Dnn:    &dnn,
	}
	resp, localErr := client.SessionManagementPolicyDataDocumentApi.ReadSessionManagementPolicyData(ctx, &param)
	if localErr == nil {
		return resp, nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return nil, &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, nil, localErr
	}

	return nil, nil, localErr
}

func (s *nudrService) CreateBdtData(uri string, bdtData *models.Udr_DR_BdtData) (
	problemDetails *models.ProblemDetails, err error,
) {
	if uri == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"CreateBdtData Can't find UDR URI")
		return &problemDetail, nil
	}

	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, err
	} else if pd != nil {
		return pd, nil
	}

	client := s.getDataSubscription(uri)
	param := DR.CreateIndividualBdtDataRequest{
		RequestBody:    bdtData,
		BdtReferenceId: &bdtData.BdtRefId,
	}
	_, localErr := client.IndividualBdtDataDocumentApi.CreateIndividualBdtData(ctx, &param)
	if localErr == nil {
		return nil, nil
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

func (s *nudrService) CreateBdtPolicyContext(uri string, req *DR.ReadBdtDataRequest) (
	resp *DR.ReadBdtDataResponse, problemDetails *models.ProblemDetails, err error,
) {
	if uri == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"CreateBdtData Can't find UDR URI")
		return nil, &problemDetail, nil
	}
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, nil, err
	} else if pd != nil {
		return nil, pd, nil
	}

	client := s.getDataSubscription(uri)
	resp, localErr := client.BdtDataStoreApi.ReadBdtData(ctx, req)
	if localErr == nil {
		return resp, nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return nil, &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, nil, localErr
	}

	return nil, nil, localErr
}

func (s *nudrService) GetBdtData(uri string, bdtRefId string) (
	resp *DR.ReadIndividualBdtDataResponse, problemDetails *models.ProblemDetails, err error,
) {
	if uri == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetBdtData Can't find UDR URI")
		return nil, &problemDetail, nil
	}

	if bdtRefId == "" {
		problemDetail := util.GetProblemDetail("Can't find any UDR which supported to this PCF",
			"GetBdtData Can't find BdtRefId")
		return nil, &problemDetail, nil
	}

	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, nil, err
	} else if pd != nil {
		return nil, pd, nil
	}

	readBdtDataReq := DR.ReadIndividualBdtDataRequest{
		BdtReferenceId: &bdtRefId,
	}

	client := s.getDataSubscription(uri)
	resp, localErr := client.IndividualBdtDataDocumentApi.ReadIndividualBdtData(ctx, &readBdtDataReq)
	if localErr == nil {
		return resp, nil, nil
	}

	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return nil, &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, nil, localErr
	}

	return nil, nil, localErr
}

func (s *nudrService) GetAccessAndMobilityPolicyData(ue *pcf_context.UeContext) (
	amPolicyData *models.Udr_DR_AmPolicyData,
	problemDetails *models.ProblemDetails, err error,
) {
	if ue.Supi == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding SUPI with UE", util.USER_UNKNOWN)
		logger.ConsumerLog.Warn("Can't find corresponding SUPI with UE")
		return nil, &problemDetail, nil
	}

	ue.AMPolicyMu.RLock()
	udrUri := ue.UdrUri
	ue.AMPolicyMu.RUnlock()
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.ConsumerLog.Warnf("Can't find corresponding UDR with UE[%s]", ue.Supi)
		return nil, &problemDetail, nil
	}

	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return nil, nil, err
	} else if pd != nil {
		return nil, pd, nil
	}

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := s.getDataSubscription(udrUri)
	param := DR.ReadAccessAndMobilityPolicyDataRequest{
		UeId: &ue.Supi,
	}
	resp, localErr := client.AccessAndMobilityPolicyDataDocumentApi.ReadAccessAndMobilityPolicyData(ctx, &param)
	if localErr == nil {
		return resp.Udr_DR_AmPolicyData, nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		response, parsed := genericErr.Model().(DR.ReadAccessAndMobilityPolicyDataError)
		if parsed && response.ProblemDetails != nil {
			return nil, response.ProblemDetails, nil
		}
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return nil, &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return nil, nil, localErr
	}

	return nil, nil, localErr
}

func (s *nudrService) CreateInfluenceDataSubscription(
	ue *pcf_context.UeContext, request models.Pcf_SMPolCtrl_SmPolicyContextData,
) (
	subscriptionID string, problemDetails *models.ProblemDetails, err error,
) {
	ue.AMPolicyMu.RLock()
	udrUri := ue.UdrUri
	ue.AMPolicyMu.RUnlock()
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.ConsumerLog.Warnf("Can't find corresponding UDR with UE[%s]", ue.Supi)
		return "", &problemDetail, nil
	}
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return "", pd, err
	}
	client := s.getDataSubscription(udrUri)
	trafficInfluSub := s.buildTrafficInfluSub(request)
	individualInfluenceDataSubscReq := DR.CreateIndividualInfluenceDataSubscriptionRequest{
		RequestBody: &trafficInfluSub,
	}
	httpResp, localErr := client.InfluenceDataSubscriptionsCollectionApi.
		CreateIndividualInfluenceDataSubscription(ctx, &individualInfluenceDataSubscReq)
	if localErr == nil {
		locationHeader := httpResp.Location
		subscriptionID = locationHeader[strings.LastIndex(locationHeader, "/")+1:]
		logger.ConsumerLog.Debugf("Influence Data Subscription ID: %s", subscriptionID)
		return subscriptionID, nil, nil
	}
	if genericErr, ok := localErr.(openapi.GenericOpenAPIError); ok {
		if problemDetails, ok := genericErr.Model().(models.ProblemDetails); ok {
			return "", &problemDetails, nil
		}

		logger.ConsumerLog.Errorf("openapi error: %+v", localErr)
		return "", nil, err
	}

	return "", nil, localErr
}

func (
	s *nudrService) buildTrafficInfluSub(request models.Pcf_SMPolCtrl_SmPolicyContextData,
) models.Udr_DR_TrafficInfluSub {
	trafficInfluSub := models.Udr_DR_TrafficInfluSub{
		Dnns:             []string{request.Dnn},
		Snssais:          []models.Snssai{*request.SliceInfo},
		InternalGroupIds: request.InterGrpIds,
		Supis:            []string{request.Supi},
		NotificationUri: s.consumer.Context().GetIPv4Uri() +
			pcf_context.InfluenceDataUpdateNotifyUri + "/" +
			request.Supi + "/" + strconv.Itoa(int(request.PduSessionId)),
		// TODO: support expiry time and resend subscription when expired
	}
	return trafficInfluSub
}

func (s *nudrService) RemoveInfluenceDataSubscription(ue *pcf_context.UeContext, subscriptionID string) (
	problemDetails *models.ProblemDetails, err error,
) {
	ue.AMPolicyMu.RLock()
	udrUri := ue.UdrUri
	ue.AMPolicyMu.RUnlock()
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.ConsumerLog.Warnf("Can't find corresponding UDR with UE[%s]", ue.Supi)
		return &problemDetail, nil
	}
	ctx, pd, err := s.consumer.Context().GetTokenCtx(models.Nrf_NFMgmt_ServiceName_NUDR_DR, models.Nrf_NFMgmt_NFType_UDR)
	if err != nil {
		return pd, err
	}
	client := s.getDataSubscription(udrUri)
	deleteIndividualInfluenceDataSubscriptionReq := DR.DeleteIndividualInfluenceDataSubscriptionRequest{
		SubscriptionId: &subscriptionID,
	}
	_, localErr := client.IndividualInfluenceDataSubscriptionDocumentApi.
		DeleteIndividualInfluenceDataSubscription(ctx, &deleteIndividualInfluenceDataSubscriptionReq)
	if localErr == nil {
		logger.ConsumerLog.Debugf("DataRepository Remove Influence Data Subscription Status With No Err")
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
