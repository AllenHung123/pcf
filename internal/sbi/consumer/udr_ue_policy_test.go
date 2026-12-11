package consumer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/stretchr/testify/require"
)

func TestUpdateUEPolicyUPSIsCanClearLastIdentifier(t *testing.T) {
	var payload map[string]any
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPatch, r.Method)
		require.Equal(t, "/policy-data/ues/imsi-001010000000001/ue-policy-set", r.URL.Path)
		require.NoError(t, json.NewDecoder(r.Body).Decode(&payload))
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	defer server.Close()
	consumer := newTestConsumer(t, &pcf_context.PCFContext{})
	pd, err := consumer.UpdateUEPolicyUPSIs(server.URL, "imsi-001010000000001", []string{})
	require.NoError(t, err)
	require.Nil(t, pd)
	require.Contains(t, payload, "upsis")
	require.Equal(t, []any{}, payload["upsis"])
}
