package processor

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/uepolicy"
	"github.com/free5gc/pcf/pkg/factory"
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
	set := models.Udr_DR_UePolicySet{
		Upsis: []string{foreignUPSI},
		UePolicySections: map[string]models.Udr_DR_UePolicySection{
			upsi: {
				Upsi:                upsi,
				UePolicySectionInfo: base64.StdEncoding.EncodeToString(local[13:]),
			},
		},
	}
	fallback := &factory.URSPFallback{UPSC: config.UPSC, Rules: config.Rules}
	var stored *models.Udr_DR_UePolicySet
	var subscriberKnown bool
	var unavailable bool
	config.Source, config.UPSC, config.Rules = "udr", 0, nil
	var discoveries int
	var reads int
	var writes int
	var failPatch bool
	var server *httptest.Server
	server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/nf-instances"):
			if r.URL.Query().Get("target-nf-type") == "UDR" {
				discoveries++
				require.NotEmpty(t, r.URL.Query().Get("supi"))
			}
			if _, err := fmt.Fprintf(w, `{"nfInstances":[
				{"nfInstanceId":"00000000-0000-4000-8000-000000000002","nfType":"UDR","nfStatus":"REGISTERED",
				"nfServices":[{"serviceInstanceId":"dr","serviceName":"nudr-dr",
				"nfServiceStatus":"REGISTERED","scheme":"http","apiPrefix":%q}]},
				{"nfInstanceId":"00000000-0000-4000-8000-000000000001","nfType":"AMF","nfStatus":"REGISTERED",
				"nfServices":[{"serviceInstanceId":"comm","serviceName":"namf-comm",
				"nfServiceStatus":"REGISTERED","scheme":"http","apiPrefix":%q}]}]}
			`, server.URL, amf.server.URL); err != nil {
				t.Error(err)
			}
		case strings.HasPrefix(r.URL.Path, "/stale/"):
			w.WriteHeader(http.StatusServiceUnavailable)
			require.NoError(t, json.NewEncoder(w).Encode(models.ProblemDetails{Status: 503}))
		case strings.HasSuffix(r.URL.Path, "/am-data"):
			if !subscriberKnown {
				w.WriteHeader(http.StatusNotFound)
				require.NoError(t, json.NewEncoder(w).Encode(models.ProblemDetails{Status: 404, Cause: "DATA_NOT_FOUND"}))
				return
			}
			require.NoError(t, json.NewEncoder(w).Encode(models.Udr_DR_AmPolicyData{}))
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/ue-policy-set"):
			require.Equal(t, "*", r.Header.Get("If-None-Match"))
			require.Nil(t, stored)
			require.NoError(t, json.NewDecoder(r.Body).Decode(&stored))
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/ue-policy-set"):
			reads++
			if !strings.Contains(r.URL.Path, association.Request.Supi) {
				if unavailable {
					w.WriteHeader(http.StatusServiceUnavailable)
					require.NoError(t, json.NewEncoder(w).Encode(models.ProblemDetails{Status: 503}))
					return
				}
				if stored != nil {
					require.NoError(t, json.NewEncoder(w).Encode(stored))
					return
				}
				w.WriteHeader(http.StatusNotFound)
				if _, err := w.Write([]byte(`{"status":404,"cause":"DATA_NOT_FOUND"}`)); err != nil {
					t.Error(err)
				}
				return
			}
			require.NoError(t, json.NewEncoder(w).Encode(set))
		case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/ue-policy-set"):
			writes++
			if failPatch {
				w.WriteHeader(http.StatusServiceUnavailable)
				if _, err := w.Write([]byte(`{"status":503,"cause":"SYSTEM_FAILURE"}`)); err != nil {
					t.Error(err)
				}
				return
			}
			var patch models.Udr_DR_UePolicySetPatch
			require.NoError(t, json.NewDecoder(r.Body).Decode(&patch))
			if strings.Contains(r.URL.Path, association.Request.Supi) {
				set.Upsis = patch.Upsis
			} else {
				require.NotNil(t, stored)
				stored.Upsis = patch.Upsis
			}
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
	require.Equal(t, 1, discoveries, "cold Create discovers UDR once")
	p.StartUEPolicyDelivery(association.ID)
	require.Equal(t, 1, reads)
	require.EqualValues(t, 1, amf.subscriptions.Load())
	require.EqualValues(t, 1, amf.transfers.Load())
	active, _ := association.TransactionSnapshot()
	require.NotNil(t, active)
	require.Equal(t, local, active.Command)
	updated := append([]byte(nil), local[13:]...)
	updated[len(updated)-1] ^= 1
	set.UePolicySections[upsi] = models.Udr_DR_UePolicySection{
		Upsi:                upsi,
		UePolicySectionInfo: base64.StdEncoding.EncodeToString(updated),
	}
	_, _, problem = p.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.Equal(t, base64.StdEncoding.EncodeToString(local[13:]),
		association.GetUDRPolicySet().UePolicySections[upsi].UePolicySectionInfo,
		"re-registration does not replace policy during T3501")
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.EqualValues(t, 1, amf.transfers.Load(), "an active T3501 procedure is not interrupted")
	require.Equal(t, 1, discoveries, "re-registration and refresh reuse the association URI")
	require.NoError(t, p.HandleUEPolicyN1Response(association.ID, "sub-1",
		[]byte{active.PTI, uepolicy.MessageTypeManageComplete}))
	require.Zero(t, writes)
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.Equal(t, 1, writes)
	require.ElementsMatch(t, []string{foreignUPSI, upsi}, set.Upsis)
	require.EqualValues(t, 2, amf.transfers.Load(), "changed policy starts a new procedure")
	held, known := association.GetUEUPSIs()
	require.True(t, known)
	require.True(t, held[upsi], "old section remains held until the update is confirmed")
	require.EqualValues(t, 1, amf.subscriptions.Load(), "the existing AMF subscription is reused")
	second, _ := association.TransactionSnapshot()
	require.NotNil(t, second)
	failPatch = true
	require.NoError(t, p.HandleUEPolicyN1Response(association.ID, "sub-1",
		[]byte{second.PTI, uepolicy.MessageTypeManageComplete}))
	require.Equal(t, 1, writes)
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.Equal(t, 2, writes)
	_, _, pending := association.PendingUPSIs()
	require.True(t, pending)
	failPatch = false
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.Equal(t, 3, writes, "polling retries failed UDR writeback")
	_, _, pending = association.PendingUPSIs()
	require.False(t, pending)
	association.SetUDRPolicySet(server.URL+"/stale", association.GetUDRPolicySet())
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.Equal(t, 2, discoveries, "rediscover once on a stale endpoint")
	require.Equal(t, server.URL, association.GetUDRURI(), "cache replacement even for unchanged sections")
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.Equal(t, 2, discoveries)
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
	require.Equal(t, 3, writes)
	require.Nil(t, p.RefreshUEPolicyAssociation(association.ID))
	require.Equal(t, 4, writes)
	require.ElementsMatch(t, []string{foreignUPSI, upsi, upsi2}, set.Upsis)
	missing := validUEPolicyRequest()
	missing.Supi = "imsi-001010000000002"
	app.ctx.UePool.Store(missing.Supi, &pcf_context.UeContext{Supi: missing.Supi, UdrUri: server.URL})
	other, _, problem := p.CreateUEPolicyAssociation(missing)
	require.Equal(t, 2, discoveries, "reuse AM URI and do not rediscover on policy 404")
	require.Nil(t, other)
	require.NotNil(t, problem)
	require.EqualValues(t, http.StatusBadRequest, problem.Status)
	require.Equal(t, "ERROR_REQUEST_PARAMETERS", problem.Cause)
	config.Fallback = fallback
	require.NoError(t, config.Validate())
	_, _, problem = p.CreateUEPolicyAssociation(missing)
	require.NotNil(t, problem)
	require.Equal(t, "USER_UNKNOWN", problem.Cause)
	require.EqualValues(t, http.StatusBadRequest, problem.Status)
	subscriberKnown, unavailable = true, true
	_, _, problem = p.CreateUEPolicyAssociation(missing)
	require.NotNil(t, problem)
	require.EqualValues(t, http.StatusBadGateway, problem.Status)
	unavailable = false
	other, _, problem = p.CreateUEPolicyAssociation(missing)
	require.Nil(t, problem)
	p.StartUEPolicyDelivery(other.ID)
	tx, _ := other.TransactionSnapshot()
	require.NotNil(t, tx)
	require.Equal(t, local, tx.Command)
	require.NoError(t, p.HandleUEPolicyN1Response(other.ID, "sub-1",
		[]byte{tx.PTI, uepolicy.MessageTypeManageComplete}))
	require.Nil(t, stored)
	require.Nil(t, p.RefreshUEPolicyAssociation(other.ID))
	require.NotNil(t, stored)
	require.Equal(t, []string{upsi}, stored.Upsis)
	require.Equal(t, base64.StdEncoding.EncodeToString(local[13:]), stored.UePolicySections[upsi].UePolicySectionInfo)
	require.EqualValues(t, 4, amf.transfers.Load())
	stored.UePolicySections = set.UePolicySections
	require.Nil(t, p.RefreshUEPolicyAssociation(other.ID))
	require.EqualValues(t, 5, amf.transfers.Load(), "new UDR policy takes over without re-registration")
	require.Nil(t, p.DeleteUEPolicyAssociation(other.ID))

	// Provisioning between COMPLETE and refresh must win over the default.
	stored = nil
	missing.Supi = "imsi-001010000000003"
	other, _, problem = p.CreateUEPolicyAssociation(missing)
	require.Nil(t, problem)
	p.StartUEPolicyDelivery(other.ID)
	tx, _ = other.TransactionSnapshot()
	require.NotNil(t, tx)
	require.NoError(t, p.HandleUEPolicyN1Response(other.ID, "sub-1",
		[]byte{tx.PTI, uepolicy.MessageTypeManageComplete}))
	stored = &models.Udr_DR_UePolicySet{UePolicySections: set.UePolicySections}
	require.Nil(t, p.RefreshUEPolicyAssociation(other.ID))
	require.Equal(t, set.UePolicySections, stored.UePolicySections)
	require.Equal(t, []string{upsi}, stored.Upsis)
	require.EqualValues(t, 7, amf.transfers.Load())
	require.Nil(t, p.DeleteUEPolicyAssociation(other.ID))
}
