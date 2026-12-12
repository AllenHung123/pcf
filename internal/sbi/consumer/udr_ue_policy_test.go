package consumer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	pcf_context "github.com/free5gc/pcf/internal/context"
)

func TestUpdateUEPolicyUPSIsCanClearLastIdentifier(t *testing.T) {
	var payload map[string]any
	stored := map[string]any{
		"upsis":            []string{"Avg5AAE="},
		"uePolicySections": map[string]any{"section": map[string]any{"upsi": "section"}},
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/nudr-dr/v2/policy-data/ues/imsi-001010000000001/ue-policy-set", r.URL.Path)
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			require.NoError(t, json.NewEncoder(w).Encode(stored))
		case http.MethodPut:
			require.Equal(t, "application/json", r.Header.Get("Content-Type"))
			require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
			stored = payload
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	defer server.Close()
	consumer := newTestConsumer(t, &pcf_context.PCFContext{})
	pd, err := consumer.UpdateUEPolicyUPSIs(server.URL, "imsi-001010000000001", []string{})
	require.NoError(t, err)
	require.Nil(t, pd)
	require.NotContains(t, payload, "upsis")
	require.Contains(t, payload, "uePolicySections")
}

func TestUpdateUEPolicyUPSIsDetectsUDRPutThatKeepsOldIdentifiers(t *testing.T) {
	set := map[string]any{"upsis": []string{"Avg5AAE="}}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			require.NoError(t, json.NewEncoder(w).Encode(set))
		case http.MethodPut:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	defer server.Close()
	consumer := newTestConsumer(t, &pcf_context.PCFContext{})
	pd, err := consumer.UpdateUEPolicyUPSIs(server.URL, "imsi-001010000000001", nil)
	require.Nil(t, pd)
	require.ErrorContains(t, err, "did not remove")
}
