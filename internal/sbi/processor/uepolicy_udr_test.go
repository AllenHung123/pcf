package processor

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/pcf/internal/uepolicy"
	"github.com/stretchr/testify/require"
)

func TestUEPolicyDeliveryReadsSubscriberUDRSet(t *testing.T) {
	p, association, amf, _ := deliveryFixture(t)
	app := p.PCF.(*uePolicyTestPCF)
	config := app.cfg.Configuration.URSP
	local, err := uepolicy.EncodeManageCommand(0x80, *config)
	require.NoError(t, err)
	identifier := append(append([]byte{}, local[6:9]...), local[11:13]...)
	upsi := base64.StdEncoding.EncodeToString(identifier)
	foreignUPSI := base64.StdEncoding.EncodeToString([]byte{0x00, 0x21, 0xf3, 0, 7})
	set := models.Udr_DR_UePolicySet{Upsis: []string{foreignUPSI}, UePolicySections: map[string]models.Udr_DR_UePolicySection{
		upsi: {Upsi: upsi, UePolicySectionInfo: base64.StdEncoding.EncodeToString(local[13:])},
	}}
	config.Source, config.UPSC, config.Rules = "udr", 0, nil
	var reads int
	var writes int
	var failPatch bool
	var server *httptest.Server
	server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/nf-instances"):
			if r.URL.Query().Get("target-nf-type") == "UDR" {
				require.NotEmpty(t, r.URL.Query().Get("supi"))
			}
			fmt.Fprintf(w, `{"nfInstances":[{"nfInstanceId":"00000000-0000-4000-8000-000000000002","nfType":"UDR","nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"dr","serviceName":"nudr-dr","nfServiceStatus":"REGISTERED","scheme":"http","apiPrefix":%q}]},{"nfInstanceId":"00000000-0000-4000-8000-000000000001","nfType":"AMF","nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"comm","serviceName":"namf-comm","nfServiceStatus":"REGISTERED","scheme":"http","apiPrefix":%q}]}]}`, server.URL, amf.server.URL)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/ue-policy-set"):
			reads++
			if !strings.Contains(r.URL.Path, association.Request.Supi) {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"status":404,"cause":"DATA_NOT_FOUND"}`))
				return
			}
			require.NoError(t, json.NewEncoder(w).Encode(set))
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/ue-policy-set"):
			writes++
			if failPatch {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"status":503,"cause":"SYSTEM_FAILURE"}`))
				return
			}
			var patch models.Udr_DR_UePolicySetPatch
			require.NoError(t, json.NewDecoder(r.Body).Decode(&patch))
			set.Upsis = patch.Upsis
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server.Config.Protocols = protocols
	server.Start()
	defer server.Close()
	app.ctx.NrfUri = server.URL
	same, _, problem := p.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.Same(t, association, same)
	require.Equal(t, 1, reads, "Create queries UDR before returning")
	p.StartUEPolicyDelivery(association.ID)
	require.Equal(t, 1, reads)
	require.EqualValues(t, 1, amf.subscriptions.Load())
	require.EqualValues(t, 1, amf.transfers.Load())
	active, _ := association.TransactionSnapshot()
	require.NotNil(t, active)
	require.Equal(t, local, active.Command)
	updated := append([]byte(nil), local[13:]...)
	updated[len(updated)-1] ^= 1
	set.UePolicySections[upsi] = models.Udr_DR_UePolicySection{Upsi: upsi, UePolicySectionInfo: base64.StdEncoding.EncodeToString(updated)}
	_, _, problem = p.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.Equal(t, base64.StdEncoding.EncodeToString(local[13:]),
		association.GetUDRPolicySet().UePolicySections[upsi].UePolicySectionInfo,
		"re-registration does not replace policy during T3501")
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.EqualValues(t, 1, amf.transfers.Load(), "an active T3501 procedure is not interrupted")
	require.NoError(t, p.HandleUEPolicyN1Response(association.ID, "sub-1", []byte{active.PTI, uepolicy.MessageTypeManageComplete}))
	require.Equal(t, 1, writes)
	require.ElementsMatch(t, []string{foreignUPSI, upsi}, set.Upsis)
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.EqualValues(t, 2, amf.transfers.Load(), "changed policy starts a new procedure")
	held, known := association.GetUEUPSIs()
	require.True(t, known)
	require.True(t, held[upsi], "old section remains held until the update is confirmed")
	require.EqualValues(t, 1, amf.subscriptions.Load(), "the existing AMF subscription is reused")
	second, _ := association.TransactionSnapshot()
	require.NotNil(t, second)
	failPatch = true
	require.NoError(t, p.HandleUEPolicyN1Response(association.ID, "sub-1", []byte{second.PTI, uepolicy.MessageTypeManageComplete}))
	require.Equal(t, 2, writes)
	_, _, pending := association.PendingUPSIs()
	require.True(t, pending)
	failPatch = false
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.Equal(t, 3, writes, "polling retries failed UDR writeback")
	_, _, pending = association.PendingUPSIs()
	require.False(t, pending)
	ueState := []byte{1, 4, 0, 7, 0, 5, 0, 0xf1, 0x10, 0, 1, 1, 0}
	request := validUEPolicyRequest()
	request.UePolReq = base64.StdEncoding.EncodeToString(ueState)
	_, _, problem = p.CreateUEPolicyAssociation(request)
	require.Nil(t, problem)
	p.StartUEPolicyDelivery(association.ID)
	require.EqualValues(t, 2, amf.transfers.Load(), "a UE reporting the UPSI receives no duplicate section")
	upsi2 := base64.StdEncoding.EncodeToString([]byte{0, 0xf1, 0x10, 0, 2})
	set.UePolicySections = map[string]models.Udr_DR_UePolicySection{
		upsi2: {Upsi: upsi2, UePolicySectionInfo: base64.StdEncoding.EncodeToString(updated)},
	}
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	delta, _ := association.TransactionSnapshot()
	require.NotNil(t, delta)
	instructions, err := uepolicy.CommandInstructions(delta.Command)
	require.NoError(t, err)
	require.Len(t, instructions, 2)
	require.Equal(t, upsi2, instructions[0].UPSI)
	require.Equal(t, upsi, instructions[1].UPSI)
	require.True(t, instructions[1].Delete)
	// The UE rejects only the deletion. The successful addition is recorded;
	// the rejected deletion stays in the UDR UPSI list for a later retry.
	reject := []byte{delta.PTI, 3, 0, 9, 1, 0, 0xf1, 0x10, 0, 1, 0, 2, 0x6f}
	require.NoError(t, p.HandleUEPolicyN1Response(association.ID, "sub-1", reject))
	require.Equal(t, 4, writes)
	require.ElementsMatch(t, []string{foreignUPSI, upsi, upsi2}, set.Upsis)
	missing := validUEPolicyRequest()
	missing.Supi = "imsi-001010000000002"
	other, _, problem := p.CreateUEPolicyAssociation(missing)
	require.Nil(t, other)
	require.NotNil(t, problem)
	require.EqualValues(t, http.StatusNotFound, problem.Status)
	require.Equal(t, "UE_POLICY_NOT_FOUND", problem.Cause)
	require.EqualValues(t, 3, amf.transfers.Load(), "missing subscriber policy must never use local rules")
}
