package consumer

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	pcf_context "github.com/free5gc/pcf/internal/context"
)

func TestClearAgainstUDR(t *testing.T) {
	client := newTestConsumer(t, &pcf_context.PCFContext{})
	pd, err := client.UpdateUEPolicyUPSIs(os.Getenv("TEST_UDR_URL"), os.Getenv("TEST_SUPI"), nil)
	require.NoError(t, err)
	require.Nil(t, pd)
}
