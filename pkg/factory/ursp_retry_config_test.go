package factory

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

func TestURSPTemporaryRejectRetryDefaultAndOverride(t *testing.T) {
	var nilConfig *URSPConfig
	require.Equal(t, DefaultTemporaryRejectRetry, nilConfig.TemporaryRejectRetryDuration())
	cfg := validURSPConfig()
	require.Equal(t, 2*time.Second, cfg.TemporaryRejectRetryDuration(), "omitted: default interval")
	cfg.TemporaryRejectRetry = 1500 * time.Millisecond
	require.NoError(t, cfg.Validate())
	require.Equal(t, 1500*time.Millisecond, cfg.TemporaryRejectRetryDuration())
	cfg.TemporaryRejectRetry = -time.Second
	require.ErrorContains(t, cfg.Validate(), "temporaryRejectRetry")
}

func TestURSPTemporaryRejectRetryYAML(t *testing.T) {
	var cfg URSPConfig
	require.NoError(t, yaml.Unmarshal([]byte("enabled: true\ntemporaryRejectRetry: 1s\n"), &cfg))
	require.Equal(t, time.Second, cfg.TemporaryRejectRetry)
	var omitted URSPConfig
	require.NoError(t, yaml.Unmarshal([]byte("enabled: true\n"), &omitted))
	require.Equal(t, DefaultTemporaryRejectRetry, omitted.TemporaryRejectRetryDuration())
}
