package processor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	openapi_multipart "github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/internal/uepolicy"
	"github.com/free5gc/pcf/pkg/factory"
)

type uePolicyTestPCF struct {
	PCF
	ctx      *pcf_context.PCFContext
	cfg      *factory.Config
	consumer *consumer.Consumer
}

func (p *uePolicyTestPCF) Context() *pcf_context.PCFContext { return p.ctx }
func (p *uePolicyTestPCF) Config() *factory.Config          { return p.cfg }
func (p *uePolicyTestPCF) Consumer() *consumer.Consumer     { return p.consumer }
func (p *uePolicyTestPCF) CancelContext() context.Context   { return context.Background() }

func uePolicyProcessor(t *testing.T) (*Processor, *pcf_context.PCFContext) {
	t.Helper()
	feature, err := openapi.NewSupportedFeature("3")
	require.NoError(t, err)
	ctx := &pcf_context.PCFContext{
		UriScheme:    models.UriScheme_HTTP,
		RegisterIPv4: "127.0.0.7",
		SBIPort:      8000,
		PcfSuppFeats: map[models.Nrf_NFMgmt_ServiceName]openapi.SupportedFeature{
			models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL: feature,
		},
	}
	app := &uePolicyTestPCF{ctx: ctx, cfg: &factory.Config{Configuration: &factory.Configuration{}}}
	return &Processor{PCF: app}, ctx
}

func validUEPolicyRequest() models.Pcf_UEPolCtrl_PolicyAssociationRequest {
	return models.Pcf_UEPolCtrl_PolicyAssociationRequest{
		Supi:            "imsi-001010000000001",
		NotificationUri: "http://amf.example/ue-policy/callback",
		SuppFeat:        "1",
		ServingPlmn:     &models.PlmnIdNid{Mcc: "001", Mnc: "01"},
		ServingNfId:     "00000000-0000-4000-8000-000000000001",
	}
}

func TestUEPolicyAssociationCreateAcrossAccesses(t *testing.T) {
	p, _ := uePolicyProcessor(t)
	request := validUEPolicyRequest()
	request.AccessType = models.AccessType_3_GPP_ACCESS
	request.RatType = models.RatType_NR
	first, _, problem := p.CreateUEPolicyAssociation(request)
	require.Nil(t, problem)
	request.AccessType = models.AccessType_NON_3_GPP_ACCESS
	request.RatType = models.RatType_WLAN
	same, _, problem := p.CreateUEPolicyAssociation(request)
	require.Nil(t, problem)
	require.Same(t, first, same)
	require.Empty(t, same.PolicyAssociation().Request.AccessType)
	request.ServingPlmn = &models.PlmnIdNid{Mcc: "002", Mnc: "02"}
	separate, _, problem := p.CreateUEPolicyAssociation(request)
	require.Nil(t, problem)
	require.NotEqual(t, first.ID, separate.ID)
}

func TestUEPolicyCreateRejectsMalformedUEState(t *testing.T) {
	p, ctx := uePolicyProcessor(t)
	request := validUEPolicyRequest()
	request.UePolReq = "AQ=="
	association, _, problem := p.CreateUEPolicyAssociation(request)
	require.Nil(t, association)
	require.NotNil(t, problem)
	require.Equal(t, "INVALID_UE_POLICY_REQUEST", problem.Cause)
	require.Zero(t, ctx.CountUEPolicyAssociations())
}

func TestUEPolicyAssociationLifecycle(t *testing.T) {
	processor, _ := uePolicyProcessor(t)
	association, created, problem := processor.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.NotEmpty(t, association.ID)
	require.Equal(t, "01", created.SuppFeat)
	require.Empty(t, created.UePolicy, "non-roaming Create response must not deliver UE policy")

	read, problem := processor.ReadUEPolicyAssociation(association.ID)
	require.Nil(t, problem)
	require.Equal(t, validUEPolicyRequest().Supi, read.Request.Supi)

	updated, problem := processor.UpdateUEPolicyAssociation(association.ID,
		models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{
			NotificationUri: "https://amf.example/new-callback",
		})
	require.Nil(t, problem)
	require.Contains(t, updated.ResourceUri, association.ID)
	read, problem = processor.ReadUEPolicyAssociation(association.ID)
	require.Nil(t, problem)
	require.Equal(t, "https://amf.example/new-callback", read.Request.NotificationUri)

	require.Nil(t, processor.DeleteUEPolicyAssociation(association.ID))
	_, problem = processor.ReadUEPolicyAssociation(association.ID)
	require.Equal(t, int32(404), problem.Status)
	require.Equal(t, "CONTEXT_NOT_FOUND", problem.Cause)
	require.Nil(t, processor.DeleteUEPolicyAssociation(association.ID))
}

func TestUEPolicyCreateIsIdempotentForSameRequestAndRejectsConflictingDuplicate(t *testing.T) {
	processor, _ := uePolicyProcessor(t)
	first, _, problem := processor.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	duplicate, _, problem := processor.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.Same(t, first, duplicate)

	conflict := validUEPolicyRequest()
	conflict.NotificationUri = "https://amf.example/different"
	_, _, problem = processor.CreateUEPolicyAssociation(conflict)
	require.Equal(t, "ASSOCIATION_EXISTS", problem.Cause)
}

func TestUEPolicyCreateValidatesRelease17MandatoryFields(t *testing.T) {
	processor, _ := uePolicyProcessor(t)
	for _, field := range []string{"supi", "notificationUri", "suppFeat"} {
		t.Run(field, func(t *testing.T) {
			request := validUEPolicyRequest()
			switch field {
			case "supi":
				request.Supi = ""
			case "notificationUri":
				request.NotificationUri = ""
			case "suppFeat":
				request.SuppFeat = ""
			}
			_, _, problem := processor.CreateUEPolicyAssociation(request)
			require.Equal(t, "MANDATORY_IE_MISSING", problem.Cause)
		})
	}
}

func TestUEPolicyNonRoamingUpdateRejectsDeliveryResult(t *testing.T) {
	processor, _ := uePolicyProcessor(t)
	association, _, problem := processor.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	_, problem = processor.UpdateUEPolicyAssociation(association.ID,
		models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{UePolDelResult: "AQ=="})
	require.Equal(t, "INVALID_UPDATE", problem.Cause)
}

func TestConcurrentUEPolicyAssociationsAreIndependent(t *testing.T) {
	processor, ctx := uePolicyProcessor(t)
	const count = 64
	ids := make(chan string, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			request := validUEPolicyRequest()
			request.Supi = fmt.Sprintf("imsi-%015d", i)
			association, _, problem := processor.CreateUEPolicyAssociation(request)
			if problem != nil {
				t.Errorf("create: %+v", problem)
				return
			}
			ids <- association.ID
		}()
	}
	wg.Wait()
	close(ids)
	seen := make(map[string]struct{}, count)
	for id := range ids {
		seen[id] = struct{}{}
	}
	require.Len(t, seen, count)
	for id := range seen {
		require.True(t, ctx.DeleteUEPolicyAssociation(id))
	}
}

func TestUEPolicyCreateSubscribesThenTransfersAndCleansUp(t *testing.T) {
	var server *httptest.Server
	events := make(chan string, 4)
	server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(request.URL.Path, "/nf-instances"):
			_, err := io.WriteString(w, `{"nfInstances":[{"nfInstanceId":"00000000-0000-4000-8000-000000000001",`+
				`"nfType":"AMF","nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"comm",`+
				`"serviceName":"namf-comm","nfServiceStatus":"REGISTERED","scheme":"http","apiPrefix":"`+
				server.URL+`"}]}]}`)
			require.NoError(t, err)
		case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/subscriptions"):
			events <- "subscribe"
			var body models.Amf_Comm_UeN1N2InfoSubscriptionCreateData
			require.NoError(t, json.NewDecoder(request.Body).Decode(&body))
			require.Equal(t, models.Amf_Comm_N1MessageClass_UPDP, body.N1MessageClass)
			w.Header().Set("Location", server.URL+request.URL.Path+"/sub-1")
			w.WriteHeader(http.StatusCreated)
			_, err := io.WriteString(w, `{"n1n2NotifySubscriptionId":"sub-1"}`)
			require.NoError(t, err)
		case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/n1-n2-messages"):
			events <- "transfer"
			mediaType, params, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
			require.NoError(t, err)
			require.Equal(t, "multipart/related", mediaType)
			payload, err := io.ReadAll(request.Body)
			require.NoError(t, err)
			var body models.N1N2MessageTransferRequestBody
			require.NoError(t, openapi_multipart.Unmarshal(params["boundary"], payload, &body))
			require.Equal(t, models.Amf_Comm_N1MessageClass_UPDP, body.JsonData.N1MessageContainer.N1MessageClass)
			require.Equal(t, body.JsonData.N1MessageContainer.N1MessageContent.ContentId,
				body.BinaryDataN1Message.ContentID)
			require.Equal(t, byte(1), body.BinaryDataN1Message.Content[1])
			_, err = io.WriteString(w, `{"cause":"N1_N2_TRANSFER_INITIATED"}`)
			require.NoError(t, err)
		case request.Method == http.MethodDelete && strings.HasSuffix(request.URL.Path, "/sub-1"):
			events <- "unsubscribe"
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s %s", request.Method, request.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server.Config.Protocols = protocols
	server.Start()
	defer server.Close()

	feature, err := openapi.NewSupportedFeature("1")
	require.NoError(t, err)
	ctx := &pcf_context.PCFContext{
		NfId: "00000000-0000-4000-8000-000000000002", NrfUri: server.URL,
		UriScheme: models.UriScheme_HTTP, RegisterIPv4: "127.0.0.7", SBIPort: 8000,
		PcfSuppFeats: map[models.Nrf_NFMgmt_ServiceName]openapi.SupportedFeature{
			models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL: feature,
		},
	}
	ssc := uint8(1)
	cfg := &factory.Config{Configuration: &factory.Configuration{URSP: &factory.URSPConfig{
		// Legacy local policy with rules and no source.
		Enabled: true, PlmnID: factory.PLMNConfig{MCC: "001", MNC: "01"}, UPSC: 1, T3501: time.Hour,
		Rules: []factory.URSPRuleConfig{{
			TrafficDescriptor:         factory.URSPTrafficDescriptorConfig{MatchAll: true},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{SSCMode: &ssc}},
		}},
	}}}
	app := &uePolicyTestPCF{ctx: ctx, cfg: cfg}
	app.consumer, err = consumer.NewConsumer(app)
	require.NoError(t, err)
	processor := &Processor{PCF: app}

	association, response, problem := processor.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.Empty(t, response.UePolicy)
	processor.StartUEPolicyDelivery(association.ID)
	require.Equal(t, "subscribe", <-events)
	require.Equal(t, "transfer", <-events)
	active, _ := association.TransactionSnapshot()
	require.NotNil(t, active)
	require.NoError(t, processor.HandleUEPolicyN1Response(association.ID, "sub-1",
		[]byte{active.PTI, uepolicy.MessageTypeManageComplete}))
	_, _, pending := association.PendingUPSIs()
	require.False(t, pending)
	require.Nil(t, processor.RefreshUEPolicyAssociation(association.ID))
	require.Nil(t, processor.DeleteUEPolicyAssociation(association.ID))
	require.Equal(t, "unsubscribe", <-events)
}
