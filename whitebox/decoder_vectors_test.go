package whitebox

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
)

func TestDecoderKnownVectors(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want message.Message
	}{
		{
			name: "registration complete",
			data: validSeeds[0],
			want: &message.RegComplete{},
		},
		{
			name: "PDU session establishment request",
			data: validSeeds[1],
			want: &message.PDUSessEstReq{},
		},
		{
			name: "5GSM status",
			data: validSeeds[2],
			want: &message.Status5GSM{},
		},
		{
			name: "PDU session release request",
			data: validSeeds[3],
			want: &message.PDUSessRelReq{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := message.Parse(tt.data, nil)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if reflect.TypeOf(got) != reflect.TypeOf(tt.want) {
				t.Fatalf("Parse() returned %T, want %T", got, tt.want)
			}

			switch msg := got.(type) {
			case *message.PDUSessEstReq:
				if msg.PDUSessId != 5 || msg.PTI != 1 {
					t.Errorf("session ID = %d, PTI = %d; want 5, 1", msg.PDUSessId, msg.PTI)
				}
			case *message.Status5GSM:
				if msg.PDUSessId != 1 || msg.PTI != 1 || msg.Cause5GSM == nil ||
					msg.Cause5GSM.Value != ie.Cause5GSM_PDUSessTypeIpv4OnlyAllowed {
					t.Errorf("unexpected 5GSM status: %+v", msg)
				}
			case *message.PDUSessRelReq:
				if msg.PDUSessId != 1 || msg.PTI != 191 || msg.Cause5GSM == nil ||
					msg.Cause5GSM.Value != ie.Cause5GSM_RegularDeactivation {
					t.Errorf("unexpected PDU session release request: %+v", msg)
				}
			}
		})
	}
}

func TestDecoderVectorRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{name: "registration complete", data: validSeeds[0]},
		{name: "5GSM status", data: validSeeds[2]},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decoded, err := message.Parse(tt.data, nil)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			encoded, err := decoded.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary() error = %v", err)
			}
			if !bytes.Equal(encoded, tt.data) {
				t.Errorf("round trip = %x, want %x", encoded, tt.data)
			}
		})
	}
}

func TestDecoderRejectsEmptyInput(t *testing.T) {
	if _, err := message.Parse([]byte{}, nil); err == nil {
		t.Fatal("Parse() accepted an empty input")
	}
}
