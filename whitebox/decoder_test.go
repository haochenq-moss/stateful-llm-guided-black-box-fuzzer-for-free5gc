package whitebox

import (
	"strings"
	"testing"

	"github.com/free5gc/nas/message"
)

// These examples come from free5gc/nas v1.3.0 message package tests.
var validSeeds = [][]byte{
	{0x7e, 0x00, 0x43},
	{0x2e, 0x05, 0x01, 0xc1, 0xff, 0xff, 0x91, 0xa1},
	{0x2e, 0x01, 0x01, 0xd6, 0x32},
	{0x2e, 0x01, 0xbf, 0xd1, 0x59, 0x24},
}

func testDecode(t *testing.T, data []byte) {
	t.Helper()
	_, err := message.Parse(data, nil)
	// Parse catches internal panics and returns the stack as an error.
	if err != nil && strings.Contains(err.Error(), "(): panic:") {
		t.Fatalf("decoder recovered a panic (not a process crash): %v", err)
	}
}

func FuzzNASRaw(f *testing.F) {
	f.Add([]byte{})
	f.Fuzz(testDecode)
}

func FuzzNASSeeded(f *testing.F) {
	for _, seed := range validSeeds {
		f.Add(seed)
	}
	f.Fuzz(testDecode)
}

// FuzzNASCorpus has no built-in seeds: campaign.py supplies an external seed
// corpus (for example LLM-proposed seeds) under testdata/fuzz/FuzzNASCorpus.
func FuzzNASCorpus(f *testing.F) {
	f.Fuzz(testDecode)
}

func TestValidSeeds(t *testing.T) {
	for _, seed := range validSeeds {
		if _, err := message.Parse(seed, nil); err != nil {
			t.Errorf("upstream seed %x did not parse: %v", seed, err)
		}
	}
}
