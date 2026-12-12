package sbi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"

	"github.com/free5gc/udr/pkg/factory"
	"github.com/free5gc/util/mongoapi"
)

func TestClearAgainstMongo(t *testing.T) {
	const db = "pcf_clear_test"
	const supi = "imsi-208930000009999"
	const collection = "policyData.ues.uePolicySet"
	router := setupHttpServer(t)
	factory.UdrConfig.Configuration.Mongodb.Name = db
	require.NoError(t, mongoapi.SetMongoDB(db, os.Getenv("TEST_MONGO_URL")))
	server := httptest.NewUnstartedServer(router)
	server.Config.Protocols = new(http.Protocols)
	server.Config.Protocols.SetHTTP1(true)
	server.Config.Protocols.SetUnencryptedHTTP2(true)
	server.Start()
	defer server.Close()

	url := server.URL + "/nudr-dr/v2/policy-data/ues/" + supi + "/ue-policy-set"
	put := func(body string, want int) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, url, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		require.Equal(t, want, resp.StatusCode)
	}
	read := func() bson.M {
		var doc bson.M
		err := mongoapi.Client.Database(db).Collection(collection).FindOne(t.Context(), bson.M{"ueId": supi}).Decode(&doc)
		require.NoError(t, err)
		return doc
	}
	put(`{"upsis":["Avg5AAE="],"suppFeat":"1"}`, http.StatusCreated)
	for _, body := range []string{
		"",
		`{"upsis":["Avg5AAE="],"suppFeat":"1","uePolicySections":{"Avg5AAE=":{"upsi":"Avg5AAE=","uePolicySectionInfo":"AAIBAA=="}}}`,
	} {
		if body != "" {
			put(body, http.StatusNoContent)
		}
		before := read()
		require.Equal(t, bson.A{"Avg5AAE="}, before["upsis"])
		cmd := exec.CommandContext(t.Context(), os.Getenv("TEST_PCF_BIN"), "-test.run=^TestClearAgainstUDR$")
		cmd.Env = append(os.Environ(), "TEST_UDR_URL="+server.URL, "TEST_SUPI="+supi)
		output, err := cmd.CombinedOutput()
		after := read()
		t.Logf("Mongo UPSIs before=%v after=%v; PCF: %s", before["upsis"], after["upsis"], output)
		require.NoError(t, err)
		delete(before, "upsis")
		require.Equal(t, before, after)
	}
}
