package sbi

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	openapi_multipart "github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/uepolicy"
	"github.com/free5gc/pcf/pkg/factory"
)

func TestOAuthRequiredUEPolicyCallbacksAreExemptAndCanChangeCorrelatedTransactions(t *testing.T) {
	// TS 29.500 does not use OAuth access tokens for notification callbacks.
	// OAuth2Required therefore does not authenticate this request; the test also
	// proves that a correctly correlated request changes real transaction state.
	ctx := &pcf_context.PCFContext{OAuth2Required: true}
	app := &callbackOAuthApp{
		cfg: &factory.Config{Configuration: &factory.Configuration{Sbi: &factory.Sbi{
			BindingIPv4: "127.0.0.1", Port: 0,
		}}},
		ctx: ctx,
	}
	server, err := NewServer(app, "")
	require.NoError(t, err)
	association := ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi: "imsi-001010000000001",
	}, "0")
	association.SetAMFSubscription("http://amf.example", "http://amf.example/subscriptions/sub-1", "sub-1")
	transaction, err := association.BeginTransaction([]uint16{1}, func(pti byte) ([]byte, error) {
		return []byte{pti, uepolicy.MessageTypeManageCommand}, nil
	})
	require.NoError(t, err)

	const contentID = "updp-response"
	body := &models.N1MessageNotifyRequestBody{
		JsonData: &models.Amf_Comm_N1MessageNotification{
			N1NotifySubscriptionId: "sub-1",
			N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
				N1MessageClass:   models.Amf_Comm_N1MessageClass_UPDP,
				N1MessageContent: &models.RefToBinaryData{ContentId: contentID},
			},
		},
		BinaryDataN1Message: &openapi_multipart.RelatedContent{
			ContentID: contentID,
			Content:   []byte{transaction.PTI, uepolicy.MessageTypeManageComplete},
		},
	}
	boundary, payload, err := openapi_multipart.Marshal(body)
	require.NoError(t, err)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		factory.PcfCallbackResUriPrefix+"/ue-policy/"+association.ID+"/n1-message-notify", bytes.NewReader(payload))
	request.Header.Set("Content-Type", fmt.Sprintf("multipart/related; boundary=%q", boundary))
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	require.Equal(t, http.StatusNoContent, response.Code, response.Body.String())
	active, last := association.TransactionSnapshot()
	require.Nil(t, active)
	require.Equal(t, pcf_context.UEPolicyTransactionComplete, last.Status)

	transaction, err = association.BeginTransaction([]uint16{1}, func(pti byte) ([]byte, error) {
		return []byte{pti, uepolicy.MessageTypeManageCommand}, nil
	})
	require.NoError(t, err)
	require.True(t, association.SetTransferURI(transaction.PTI, "http://amf.example/messages/1"))
	require.True(t, association.ArmT3501(transaction.PTI, time.Hour, func() {}))
	request = httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		factory.PcfCallbackResUriPrefix+"/ue-policy/"+association.ID+fmt.Sprintf("/transfer-failure?transaction=%d", transaction.Generation),
		bytes.NewBufferString(`{"cause":"UE_NOT_RESPONDING","n1n2MsgDataUri":"http://amf.example/messages/1"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	require.Equal(t, http.StatusNoContent, response.Code, response.Body.String())
	active, last = association.TransactionSnapshot()
	require.Nil(t, active)
	require.Equal(t, pcf_context.UEPolicyTransactionFailed, last.Status)
	require.Equal(t, "UE_NOT_RESPONDING", last.LastError)
}

func TestUEPolicyN1CallbackRejectsMismatchedContentID(t *testing.T) {
	app := &callbackOAuthApp{
		cfg: &factory.Config{Configuration: &factory.Configuration{Sbi: &factory.Sbi{
			BindingIPv4: "127.0.0.1", Port: 0,
		}}},
		ctx: &pcf_context.PCFContext{},
	}
	server, err := NewServer(app, "")
	require.NoError(t, err)
	body := &models.N1MessageNotifyRequestBody{
		JsonData: &models.Amf_Comm_N1MessageNotification{
			N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
				N1MessageClass:   models.Amf_Comm_N1MessageClass_UPDP,
				N1MessageContent: &models.RefToBinaryData{ContentId: "metadata"},
			},
		},
		BinaryDataN1Message: &openapi_multipart.RelatedContent{ContentID: "binary", Content: []byte{1, 2}},
	}
	boundary, payload, err := openapi_multipart.Marshal(body)
	require.NoError(t, err)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		factory.PcfCallbackResUriPrefix+"/ue-policy/unknown/n1-message-notify", bytes.NewReader(payload))
	request.Header.Set("Content-Type", fmt.Sprintf("multipart/related; boundary=%q", boundary))
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	require.Equal(t, http.StatusBadRequest, response.Code)
}

func TestUEPolicyCallbackLimitsAndMissingCorrelation(t *testing.T) {
	app := &callbackOAuthApp{cfg: &factory.Config{Configuration: &factory.Configuration{Sbi: &factory.Sbi{BindingIPv4: "127.0.0.1", Port: 0}}}, ctx: &pcf_context.PCFContext{OAuth2Required: true}}
	server, err := NewServer(app, "")
	require.NoError(t, err)
	for _, tc := range []struct {
		name, path, contentType string
		body                    []byte
		want                    int
	}{
		{"oversized multipart", "/n1-message-notify", "multipart/related; boundary=test", bytes.Repeat([]byte("x"), 128<<10+1), 400},
		{"oversized failure", "/transfer-failure?transaction=1", "application/json", bytes.Repeat([]byte("x"), 16<<10+1), 400},
		{"missing generation", "/transfer-failure", "application/json", []byte(`{"cause":"UE_NOT_RESPONDING","n1n2MsgDataUri":"http://amf/messages/1"}`), 400},
		{"missing URI", "/transfer-failure?transaction=1", "application/json", []byte(`{"cause":"UE_NOT_RESPONDING"}`), 400},
		{"wrong content type", "/transfer-failure?transaction=1", "text/plain", []byte(`{"cause":"UE_NOT_RESPONDING","n1n2MsgDataUri":"http://amf/messages/1"}`), 400},
		{"invalid cause", "/transfer-failure?transaction=1", "application/json", []byte(`{"cause":"N1_N2_TRANSFER_INITIATED","n1n2MsgDataUri":"http://amf/messages/1"}`), 400},
		{"stale callback OAuth exempt", "/transfer-failure?transaction=1", "application/json", []byte(`{"cause":"UE_NOT_RESPONDING","n1n2MsgDataUri":"http://amf/messages/1"}`), 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, factory.PcfCallbackResUriPrefix+"/ue-policy/stale"+tc.path, bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			res := httptest.NewRecorder()
			server.router.ServeHTTP(res, req)
			require.Equal(t, tc.want, res.Code, res.Body.String())
		})
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, factory.PcfUePolicyCtlResUriPrefix+"policies", bytes.NewBufferString(`{}`))
	res := httptest.NewRecorder()
	server.router.ServeHTTP(res, req)
	require.Equal(t, http.StatusUnauthorized, res.Code)
}

func TestUEPolicyCallbacksCannotCrossAssociationCorrelation(t *testing.T) {
	ctx := &pcf_context.PCFContext{OAuth2Required: true}
	app := &callbackOAuthApp{
		cfg: &factory.Config{Configuration: &factory.Configuration{Sbi: &factory.Sbi{
			BindingIPv4: "127.0.0.1", Port: 0,
		}}},
		ctx: ctx,
	}
	server, err := NewServer(app, "")
	require.NoError(t, err)
	associations := make([]*pcf_context.UEPolicyAssociation, 2)
	transactions := make([]*pcf_context.UEPolicyTransaction, 2)
	for i := range associations {
		associations[i] = ctx.NewUEPolicyAssociation(models.Pcf_UEPolCtrl_PolicyAssociationRequest{
			Supi: fmt.Sprintf("imsi-00101000000000%d", i),
		}, "0")
		associations[i].SetAMFSubscription("http://amf.example", "http://amf.example/subscriptions/sub", fmt.Sprintf("sub-%d", i))
		transactions[i], err = associations[i].BeginTransaction([]uint16{1}, func(pti byte) ([]byte, error) {
			return []byte{pti, uepolicy.MessageTypeManageCommand}, nil
		})
		require.NoError(t, err)
		require.True(t, associations[i].SetTransferURI(transactions[i].PTI, fmt.Sprintf("http://amf.example/messages/%d", i)))
	}

	body := &models.N1MessageNotifyRequestBody{
		JsonData: &models.Amf_Comm_N1MessageNotification{
			N1NotifySubscriptionId: "sub-1",
			N1MessageContainer: &models.Amf_Comm_N1MessageContainer{
				N1MessageClass:   models.Amf_Comm_N1MessageClass_UPDP,
				N1MessageContent: &models.RefToBinaryData{ContentId: "updp"},
			},
		},
		BinaryDataN1Message: &openapi_multipart.RelatedContent{
			ContentID: "updp", Content: []byte{transactions[0].PTI, uepolicy.MessageTypeManageComplete},
		},
	}
	boundary, payload, err := openapi_multipart.Marshal(body)
	require.NoError(t, err)
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		factory.PcfCallbackResUriPrefix+"/ue-policy/"+associations[0].ID+"/n1-message-notify", bytes.NewReader(payload))
	request.Header.Set("Content-Type", fmt.Sprintf("multipart/related; boundary=%q", boundary))
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	require.Equal(t, http.StatusNoContent, response.Code)

	request = httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		factory.PcfCallbackResUriPrefix+"/ue-policy/"+associations[0].ID+
			fmt.Sprintf("/transfer-failure?transaction=%d", transactions[0].Generation),
		bytes.NewBufferString(`{"cause":"UE_NOT_RESPONDING","n1n2MsgDataUri":"http://amf.example/messages/1"}`))
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	require.Equal(t, http.StatusNoContent, response.Code)

	for i, association := range associations {
		active, last := association.TransactionSnapshot()
		require.NotNil(t, active, "association %d transaction was modified", i)
		require.Nil(t, last)
	}
}

func TestUEPolicyMultipartRejectsDuplicateJSON(t *testing.T) {
	raw := []byte("--test\r\nContent-Type: application/json\r\n\r\n{}\r\n--test\r\nContent-Type: application/json\r\n\r\n{}\r\n--test--\r\n")
	require.Error(t, validateUEPolicyMultipart("test", raw))
}
