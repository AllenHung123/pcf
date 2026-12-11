package uepolicy

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecodeUEState(t *testing.T) {
	// PTI, UE STATE INDICATION, UPSI-list length, one PLMN/UPSC
	// sublist, then the mandatory one-octet UE policy classmark.
	wire := []byte{0x01, 0x04, 0, 7, 0, 5, 0x00, 0xf1, 0x10, 0, 1, 1, 0}
	state, err := DecodeUEState(base64.StdEncoding.EncodeToString(wire))
	require.NoError(t, err)
	require.Equal(t, byte(1), state.PTI)
	require.True(t, state.UPSIs[base64.StdEncoding.EncodeToString([]byte{0, 0xf1, 0x10, 0, 1})])

	for _, malformed := range [][]byte{
		wire[:6],
		{1, 3, 0, 0, 1, 0},
		{1, 4, 0, 7, 0, 4, 0, 0, 0, 0, 1, 1, 0},
	} {
		_, err := DecodeUEState(base64.StdEncoding.EncodeToString(malformed))
		require.Error(t, err)
	}
}
