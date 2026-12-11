package uepolicy

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
)

// UEState is the UE STATE INDICATION defined by TS 24.501 D.5.4/D.6.4.
// UPSIs are stored in the same Base64 form used by Nudr UEPolicySet.
type UEState struct {
	PTI   byte
	UPSIs map[string]bool
}

func DecodeUEState(encoded string) (UEState, error) {
	var state UEState
	data, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(data) < 5 {
		return state, fmt.Errorf("invalid UE state indication encoding")
	}
	if data[1] != 0x04 {
		return state, fmt.Errorf("UE policy request is not a UE STATE INDICATION")
	}
	state.PTI = data[0]
	if state.PTI < 0x01 || state.PTI > 0x77 {
		return state, fmt.Errorf("invalid UE-initiated PTI %d", state.PTI)
	}
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if 4+length >= len(data) {
		return state, fmt.Errorf("truncated UPSI list")
	}
	state.UPSIs = make(map[string]bool)
	for remaining := data[4 : 4+length]; len(remaining) > 0; {
		if len(remaining) < 5 {
			return UEState{}, fmt.Errorf("truncated UPSI sublist")
		}
		n := int(binary.BigEndian.Uint16(remaining[:2]))
		if n < 5 || n+2 > len(remaining) || (n-3)%2 != 0 {
			return UEState{}, fmt.Errorf("invalid UPSI sublist length")
		}
		plmn := remaining[2:5]
		for i := 5; i < 2+n; i += 2 {
			upsi := append(append([]byte{}, plmn...), remaining[i:i+2]...)
			key := base64.StdEncoding.EncodeToString(upsi)
			if state.UPSIs[key] {
				return UEState{}, fmt.Errorf("duplicate UPSI")
			}
			state.UPSIs[key] = true
		}
		remaining = remaining[2+n:]
	}
	classmarkLength := int(data[4+length])
	if classmarkLength < 1 || classmarkLength > 3 || 5+length+classmarkLength > len(data) {
		return UEState{}, fmt.Errorf("invalid UE policy classmark length")
	}
	return state, nil
}
