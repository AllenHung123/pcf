package uepolicy

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/pcf/pkg/factory"
)

// Defence in depth behind configuration validation: the encoder never emits
// a mask other than four octets for an IPv4 remote address component.
func TestEncodeRejectsIPv4MappedIPv6DestinationPrefix(t *testing.T) {
	_, err := encodeTrafficDescriptor(factory.URSPTrafficDescriptorConfig{DestinationIPv4: "::ffff:10.100.210.0/120"})
	require.ErrorContains(t, err, "invalid destination IPv4 prefix")

	td, err := encodeTrafficDescriptor(factory.URSPTrafficDescriptorConfig{DestinationIPv4: "10.100.210.0/24"})
	require.NoError(t, err)
	require.Len(t, td, 1+4+4, "type, four address octets, four mask octets")
	require.Equal(t, []byte{255, 255, 255, 0}, td[5:])
}
