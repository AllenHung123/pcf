package sbi

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	mime_multipart "mime/multipart"
	"net/http"
	"slices"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/free5gc/openapi"
	openapi_multipart "github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/pcf/internal/util"
	"github.com/free5gc/util/metrics/sbi"
)

func validateTrafficInfluDataNotif(
	trafficInfluDataNotif []models.Udr_DR_TrafficInfluDataNotif,
) *models.ProblemDetails {
	for i, notification := range trafficInfluDataNotif {
		if notification.TrafficInfluData == nil {
			continue
		}

		if notification.TrafficInfluData.Snssai == nil {
			problemDetail := util.GetProblemDetail(
				fmt.Sprintf("Errorneous/Missing Mandotory IE: trafficInfluData.snssai at index %d", i),
				util.ERROR_REQUEST_PARAMETERS,
			)
			return &problemDetail
		}
	}

	return nil
}

func (s *Server) getHttpCallBackRoutes() []Route {
	return []Route{
		{
			Method:  http.MethodPost,
			Pattern: "/nudr-notify/policy-data/:supi",
			APIFunc: s.HTTPUdrPolicyDataChangeNotify,
		},
		{
			Method:  http.MethodPost,
			Pattern: "/nudr-notify/influence-data/:supi/:pduSessionId",
			APIFunc: s.HTTPUdrInfluenceDataUpdateNotify,
		},
		{
			Method:  http.MethodPost,
			Pattern: "/amfstatus",
			APIFunc: s.HTTPAmfStatusChangeNotify,
		},
		{
			Method:  http.MethodPost,
			Pattern: "/ue-policy/:polAssoId/n1-message-notify",
			APIFunc: s.HTTPUEPolicyN1MessageNotify,
		},
		{
			Method:  http.MethodPost,
			Pattern: "/ue-policy/:polAssoId/transfer-failure",
			APIFunc: s.HTTPUEPolicyTransferFailure,
		},
	}
}

func (s *Server) HTTPUEPolicyN1MessageNotify(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10)
	mediaType, params, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || mediaType != "multipart/related" || params["boundary"] == "" {
		writeUEPolicyProblem(c, &models.ProblemDetails{
			Status: http.StatusBadRequest, Title: "Malformed request syntax", Cause: "INVALID_MSG_FORMAT",
			Detail: "expected multipart/related with a boundary",
		})
		return
	}
	body, err := c.GetRawData()
	if err != nil {
		writeUEPolicyProblem(c, &models.ProblemDetails{
			Status: http.StatusBadRequest, Title: "Invalid request body", Cause: "INVALID_MSG_FORMAT",
		})
		return
	}
	if err = validateUEPolicyMultipart(params["boundary"], body); err != nil {
		writeUEPolicyProblem(c, &models.ProblemDetails{Status: http.StatusBadRequest, Cause: "INVALID_MSG_FORMAT", Detail: err.Error()})
		return
	}
	request := models.N1MessageNotifyRequestBody{}
	if err = openapi_multipart.Unmarshal(params["boundary"], body, &request); err != nil ||
		request.JsonData == nil || request.JsonData.N1MessageContainer == nil ||
		request.JsonData.N1MessageContainer.N1MessageClass != models.Amf_Comm_N1MessageClass_UPDP ||
		request.JsonData.N1MessageContainer.N1MessageContent == nil || request.BinaryDataN1Message == nil ||
		request.JsonData.N1NotifySubscriptionId == "" ||
		request.BinaryDataN1Message.ContentID == "" || len(request.BinaryDataN1Message.Content) < 2 ||
		len(request.BinaryDataN1Message.Content) > 65535 ||
		request.JsonData.N1MessageContainer.N1MessageContent.ContentId != request.BinaryDataN1Message.ContentID {
		detail := "invalid UPDP N1 notification metadata or binary Content-ID"
		if err != nil {
			detail = err.Error()
		}
		writeUEPolicyProblem(c, &models.ProblemDetails{
			Status: http.StatusBadRequest, Title: "Malformed request syntax", Cause: "INVALID_MSG_FORMAT", Detail: detail,
		})
		return
	}
	if err = s.Processor().HandleUEPolicyN1Response(c.Param("polAssoId"),
		request.JsonData.N1NotifySubscriptionId, request.BinaryDataN1Message.Content); err != nil {
		writeUEPolicyProblem(c, &models.ProblemDetails{
			Status: http.StatusBadRequest, Title: "Malformed request syntax", Cause: "INVALID_UPDP", Detail: err.Error(),
		})
		return
	}
	c.Status(http.StatusNoContent)
}

func (s *Server) HTTPUEPolicyTransferFailure(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	generation, genErr := strconv.ParseUint(c.Query("transaction"), 10, 64)
	mediaType, _, mediaErr := mime.ParseMediaType(c.GetHeader("Content-Type"))
	var notification models.Amf_Comm_N1N2MsgTxfrFailureNotification
	body, err := c.GetRawData()
	if err == nil {
		err = openapi.Deserialize(&notification, body, "application/json")
	}
	if mediaErr != nil || mediaType != "application/json" || genErr != nil || generation == 0 || err != nil ||
		!validUEPolicyTransferFailureCause(notification.Cause) || notification.N1n2MsgDataUri == "" {
		detail := "transfer failure cause and N1N2 message data URI are required"
		if err != nil {
			detail = err.Error()
		}
		writeUEPolicyProblem(c, &models.ProblemDetails{
			Status: http.StatusBadRequest, Title: "Malformed request syntax", Cause: "INVALID_MSG_FORMAT", Detail: detail,
		})
		return
	}
	s.Processor().HandleUEPolicyTransferFailure(c.Param("polAssoId"), generation, notification)
	c.Status(http.StatusNoContent)
}

func validUEPolicyTransferFailureCause(cause models.Amf_Comm_N1N2MessageTransferCause) bool {
	switch cause {
	case models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING,
		models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_REACHABLE_FOR_SESSION,
		models.Amf_Comm_N1N2MessageTransferCause_TEMPORARY_REJECT_REGISTRATION_ONGOING,
		models.Amf_Comm_N1N2MessageTransferCause_TEMPORARY_REJECT_HANDOVER_ONGOING,
		models.Amf_Comm_N1N2MessageTransferCause_REJECTION_DUE_TO_PAGING_RESTRICTION,
		models.Amf_Comm_N1N2MessageTransferCause_AN_NOT_RESPONDING,
		models.Amf_Comm_N1N2MessageTransferCause_FAILURE_CAUSE_UNSPECIFIED:
		return true
	default:
		return false
	}
}

// amf_status_change
func (s *Server) HTTPAmfStatusChangeNotify(c *gin.Context) {
	var amfStatusChangeNotification models.Amf_Comm_AmfStatusChangeNotification

	requestBody, err := c.GetRawData()
	if err != nil {
		problemDetail := models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		logger.CallbackLog.Errorf("Get Request Body error: %+v", err)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}

	err = openapi.Deserialize(&amfStatusChangeNotification, requestBody, "application/json")
	if err != nil {
		problemDetail := "[Request Body] " + err.Error()
		rsp := models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: problemDetail,
		}
		logger.CallbackLog.Errorln(problemDetail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, http.StatusText(int(rsp.Status)))
		c.JSON(int(rsp.Status), rsp)
		return
	}

	s.Processor().HandleAmfStatusChangeNotify(c, amfStatusChangeNotification)
}

// sm_policy_notify
// Nudr-Notify-smpolicy
func (s *Server) HTTPUdrPolicyDataChangeNotify(c *gin.Context) {
	var notifications []*models.Udr_DR_PolicyDataChangeNotification

	requestBody, err := c.GetRawData()
	if err != nil {
		problemDetail := models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		logger.CallbackLog.Errorf("Get Request Body error: %+v", err)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}

	err = openapi.Deserialize(&notifications, requestBody, "application/json")
	if err == nil && (len(notifications) == 0 || slices.Contains(notifications, nil)) {
		err = errors.New("expected a non-empty array of policy data change notification objects")
	}
	if err != nil {
		problemDetail := "[Request Body] " + err.Error()
		rsp := models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: problemDetail,
		}
		logger.CallbackLog.Errorln(problemDetail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, http.StatusText(int(rsp.Status)))
		c.JSON(int(rsp.Status), rsp)
		return
	}

	supi := c.Params.ByName("supi")
	if supi == "" {
		problemDetails := &models.ProblemDetails{
			Title:  util.ERROR_INITIAL_PARAMETERS,
			Status: http.StatusBadRequest,
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, http.StatusText(int(problemDetails.Status)))
		c.JSON(http.StatusBadRequest, problemDetails)
		return
	}
	s.Processor().HandlePolicyDataChangeNotify(c, supi, notifications)
}

// Influence Data Update Notification
func (s *Server) HTTPUdrInfluenceDataUpdateNotify(c *gin.Context) {
	var trafficInfluDataNotif []models.Udr_DR_TrafficInfluDataNotif

	requestBody, err := c.GetRawData()
	if err != nil {
		problemDetail := models.ProblemDetails{
			Title:  "System failure",
			Status: http.StatusInternalServerError,
			Detail: err.Error(),
			Cause:  "SYSTEM_FAILURE",
		}
		logger.CallbackLog.Errorf("Get Request Body error: %+v", err)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetail.Cause)
		c.JSON(http.StatusInternalServerError, problemDetail)
		return
	}

	err = openapi.Deserialize(&trafficInfluDataNotif, requestBody, "application/json")
	if err != nil {
		problemDetail := "[Request Body] " + err.Error()
		rsp := models.ProblemDetails{
			Title:  "Malformed request syntax",
			Status: http.StatusBadRequest,
			Detail: problemDetail,
		}
		logger.CallbackLog.Errorln(problemDetail)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, http.StatusText(int(rsp.Status)))
		c.JSON(int(rsp.Status), rsp)
		return
	}

	supi := c.Params.ByName("supi")
	pduSessionId := c.Params.ByName("pduSessionId")
	if supi == "" || pduSessionId == "" {
		problemDetails := &models.ProblemDetails{
			Title:  util.ERROR_INITIAL_PARAMETERS,
			Status: http.StatusBadRequest,
		}
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Title)
		c.JSON(http.StatusBadRequest, problemDetails)
		return
	}

	if problemDetails := validateTrafficInfluDataNotif(trafficInfluDataNotif); problemDetails != nil {
		logger.CallbackLog.Warnf("Influence data notify validation failed: %+v", problemDetails)
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, problemDetails.Cause)
		c.JSON(int(problemDetails.Status), problemDetails)
		return
	}

	s.Processor().HandleInfluenceDataUpdateNotify(c, supi, pduSessionId, trafficInfluDataNotif)
}

// Do not let duplicate JSON parts overwrite notification correlation fields.
func validateUEPolicyMultipart(boundary string, body []byte) error {
	reader := mime_multipart.NewReader(bytes.NewReader(body), boundary)
	seenIDs := make(map[string]bool)
	parts, jsonParts := 0, 0
	for {
		part, err := reader.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		parts++
		if parts > 2 {
			return fmt.Errorf("UPDP notification requires exactly two parts")
		}
		kind, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil {
			return err
		}
		if kind == "application/json" {
			jsonParts++
		}
		id := part.Header.Get("Content-ID")
		if id != "" {
			if seenIDs[id] {
				return fmt.Errorf("duplicate multipart Content-ID")
			}
			seenIDs[id] = true
		}
		if err := part.Close(); err != nil {
			return err
		}
	}
	if parts != 2 || jsonParts != 1 {
		return fmt.Errorf("expected one JSON and one N1 binary part")
	}
	return nil
}
