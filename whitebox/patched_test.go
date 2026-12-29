//go:build naspatched

package whitebox

import (
	"strings"
	"testing"

	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
)

func TestPatchedRejectsMalformedLADNInfo(t *testing.T) {
	for _, data := range [][]byte{
		{0xff},             // DNN length wraps uint8 arithmetic
		{0x02, 0x01, 0x61}, // DNN with no TAI list after it
	} {
		if err := new(ie.LADNInfo).UnmarshalBinary(data); err == nil {
			t.Errorf("UnmarshalBinary(%x) accepted a malformed value", data)
		}
	}
}

// Run with `python3 campaign.py test-patched`, which applies patches/.
func TestPatchedRejectsTruncatedMaxDataRate(t *testing.T) {
	for _, data := range [][]byte{
		{0x2e, 0x30, 0x30, 0xc1},
		{0x2e, 0x05, 0x01, 0xc1, 0xff},
	} {
		_, err := message.Parse(data, nil)
		if err == nil || strings.Contains(err.Error(), "panic:") {
			t.Errorf("Parse(%x) error = %v, want an ordinary length error", data, err)
		}
	}
}
