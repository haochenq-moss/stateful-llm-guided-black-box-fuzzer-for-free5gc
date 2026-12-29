package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const testIdentity = `{"mcc":"208","mnc":"93","msin":"0000000001"}`

func TestEncodeMatchesUpstreamIdentityVector(t *testing.T) {
	// fuzzMobileIdentity in free5GC AMF internal/nas/fuzz_test.go.
	const upstream = "0102f839f0ff000000000010"
	got := encode(request{
		Message: "IdentityResponse",
		Fields:  json.RawMessage(`{"identity":{"mcc":"208","mnc":"93","msin":"00000001"}}`),
	})
	if !got.OK || got.Hex != "7e005c000c"+upstream {
		t.Fatalf("got %+v", got)
	}
}

func TestEncodeSupportedMessages(t *testing.T) {
	tests := []struct{ message, fields, parsed string }{
		{"RegistrationRequest", `{"registration_type":1,"ngksi":7,"identity":` +
			testIdentity + `,"ea":[0],"ia":[2]}`, "RegReq"},
		{"IdentityResponse", `{"identity":` + testIdentity + `}`, "IdRsp"},
		{"AuthenticationResponse", `{"res_hex":"000102030405060708090a0b0c0d0e0f"}`, "AuthRsp"},
		{"AuthenticationFailure", `{"cause":21,"auts_hex":"000102030405060708090a0b0c0d"}`, "AuthFailure"},
		{"Status5GMM", `{"cause":111}`, "Status5GMM"},
		{"DeregistrationRequest", `{"access_type":1,"ngksi":7,"identity":` +
			testIdentity + `}`, "DeregReqUEOrig"},
	}
	for _, tt := range tests {
		got := encode(request{Message: tt.message, Fields: json.RawMessage(tt.fields)})
		if !got.OK || got.ParsedType != tt.parsed || !got.RoundTripEqual {
			t.Errorf("%s: %+v", tt.message, got)
		}
	}
}

func TestEncodeRejectsBadFields(t *testing.T) {
	for _, fields := range []string{
		`{"cause":300}`,
		`{"cause":1,"unexpected":true}`,
		`{"cause":1,"auts_hex":"00"}`,
	} {
		got := encode(request{Message: "AuthenticationFailure", Fields: json.RawMessage(fields)})
		if got.OK || got.Stage != "encode" {
			t.Errorf("%s: %+v", fields, got)
		}
	}
}

func TestCorpusBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "entry")
	content := "go test fuzz v1\n[]byte(\"~\\x00C\")\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got := handle(request{Op: "corpus", Path: path})
	if !got.OK || got.Hex != "7e0043" || got.ParsedType != "RegComplete" {
		t.Fatalf("got %+v", got)
	}
}
