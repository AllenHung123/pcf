package sbi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	nfcontext "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/internal/sbi/processor"
	"github.com/free5gc/pcf/pkg/factory"
)

// uePolicySwitchApp is a PCF without a Namf consumer: delivery started by a
// successful Create stops at "consumer unavailable" instead of calling an AMF.
type uePolicySwitchApp struct{ callbackOAuthApp }

func (a *uePolicySwitchApp) Consumer() *consumer.Consumer    { return nil }
func (a *uePolicySwitchApp) Processor() *processor.Processor { return &processor.Processor{PCF: a} }

func newUEPolicySwitchServer(t *testing.T, ursp *factory.URSPConfig) (*Server, *nfcontext.PCFContext) {
	t.Helper()
	ctx := &nfcontext.PCFContext{}
	app := &uePolicySwitchApp{callbackOAuthApp{
		cfg: &factory.Config{Configuration: &factory.Configuration{
			Sbi:  &factory.Sbi{BindingIPv4: "127.0.0.1", Port: 0},
			URSP: ursp,
		}},
		ctx: ctx,
	}}
	server, err := NewServer(app, "")
	require.NoError(t, err)
	return server, ctx
}

func serveUEPolicy(t *testing.T, server *Server, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), method,
		strings.TrimSuffix(factory.PcfUePolicyCtlResUriPrefix, "/")+path, bytes.NewBufferString(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	server.router.ServeHTTP(response, request)
	return response
}

const uePolicyCreateBody = `{"supi":"imsi-001010000000001","notificationUri":"http://amf.example/ue-policy",` +
	`"suppFeat":"1","servingPlmn":{"mcc":"001","mnc":"01"}}`

// With configuration.ursp.enabled false (or no ursp section) the PCF answers
// every Npcf_UEPolicyControl operation like the upstream PCF without the
// feature: 501 Not Implemented, and it creates no association.
func TestUEPolicyControlAnswers501WhenURSPIsDisabled(t *testing.T) {
	for _, tc := range []struct {
		name string
		ursp *factory.URSPConfig
	}{
		{"no ursp section", nil},
		{"ursp.enabled false", &factory.URSPConfig{
			Source: "local", Enabled: false,
			PlmnID: factory.PLMNConfig{MCC: "001", MNC: "01"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, ctx := newUEPolicySwitchServer(t, tc.ursp)
			for _, request := range []struct{ method, path, body string }{
				{http.MethodPost, "/policies", uePolicyCreateBody},
				{http.MethodGet, "/policies/any", ""},
				{http.MethodPost, "/policies/any/update", `{"uePolReq":"AQ=="}`},
				{http.MethodDelete, "/policies/any", ""},
			} {
				response := serveUEPolicy(t, server, request.method, request.path, request.body)
				require.Equal(t, http.StatusNotImplemented, response.Code, "%s %s", request.method, request.path)
				var problem models.ProblemDetails
				require.NoError(t, json.Unmarshal(response.Body.Bytes(), &problem))
				require.EqualValues(t, http.StatusNotImplemented, problem.Status)
				require.Empty(t, response.Header().Get("Location"))
			}
			associations := 0
			ctx.UEPolicyAssociationPool.Range(func(_, _ any) bool { associations++; return true })
			require.Zero(t, associations, "no association is created while URSP is off")
		})
	}
}

func TestUEPolicyControlWorksWhenURSPIsEnabled(t *testing.T) {
	ssc := uint8(1)
	server, _ := newUEPolicySwitchServer(t, &factory.URSPConfig{
		Source:  "local",
		Enabled: true, PlmnID: factory.PLMNConfig{MCC: "001", MNC: "01"}, UPSC: 1,
		Rules: []factory.URSPRuleConfig{{
			TrafficDescriptor:         factory.URSPTrafficDescriptorConfig{MatchAll: true},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{{SSCMode: &ssc}},
		}},
	})
	created := serveUEPolicy(t, server, http.MethodPost, "/policies", uePolicyCreateBody)
	require.Equal(t, http.StatusCreated, created.Code, created.Body.String())
	location := created.Header().Get("Location")
	require.Contains(t, location, "/npcf-ue-policy-control/v1/policies/")
	id := location[strings.LastIndex(location, "/")+1:]
	require.Equal(t, http.StatusOK, serveUEPolicy(t, server, http.MethodGet, "/policies/"+id, "").Code)
	require.Equal(t, http.StatusNoContent, serveUEPolicy(t, server, http.MethodDelete, "/policies/"+id, "").Code)
	require.Equal(t, http.StatusNotFound, serveUEPolicy(t, server, http.MethodGet, "/policies/"+id, "").Code)
}
