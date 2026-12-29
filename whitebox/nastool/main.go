// Command nastool encodes structured uplink 5GMM messages with the pinned
// free5gc/nas library and reports how that library parses a byte string.
// It reads a JSON array of requests on stdin and writes one result per request.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
)

type request struct {
	Op      string          `json:"op"` // encode, parse, or corpus
	Message string          `json:"message,omitempty"`
	Fields  json.RawMessage `json:"fields,omitempty"`
	Hex     string          `json:"hex,omitempty"`
	Path    string          `json:"path,omitempty"`
}

type result struct {
	OK             bool   `json:"ok"`
	Hex            string `json:"hex,omitempty"`
	ParsedType     string `json:"parsed_type,omitempty"`
	RoundTripEqual bool   `json:"roundtrip_equal"`
	Stage          string `json:"stage,omitempty"`
	Error          string `json:"error,omitempty"`
	RecoveredPanic bool   `json:"recovered_panic"`
}

type identity struct {
	MCC  string `json:"mcc"`
	MNC  string `json:"mnc"`
	MSIN string `json:"msin"`
}

type fields struct {
	RegistrationType int       `json:"registration_type"`
	FollowOnRequest  bool      `json:"follow_on_request"`
	Ngksi            int       `json:"ngksi"`
	Identity         *identity `json:"identity"`
	EA               []int     `json:"ea"`
	IA               []int     `json:"ia"`
	ResHex           string    `json:"res_hex"`
	Cause            int       `json:"cause"`
	AutsHex          string    `json:"auts_hex"`
	SwitchOff        bool      `json:"switch_off"`
	AccessType       int       `json:"access_type"`
}

func digits(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum {
		return false
	}
	return strings.Trim(value, "0123456789") == ""
}

// suci builds a null-scheme, IMSI-format SUCI with routing indicator "0".
func suci(id *identity) (*ie.MobileId5GS, error) {
	if id == nil || !digits(id.MCC, 3, 3) || !digits(id.MNC, 2, 3) || !digits(id.MSIN, 1, 10) {
		return nil, fmt.Errorf("identity needs mcc (3 digits), mnc (2-3 digits), msin (1-10 digits)")
	}
	mobile := &ie.MobileId5GS{
		TypeOfId:           ie.IdType_5GS_SUCI,
		SUPIFormat:         uint8(ie.SupiIMSI),
		PlmnId:             ie.PlmnId{MCC: id.MCC, MNC: id.MNC},
		RoutingIndDigit:    [4]uint8{0, 0x0f, 0x0f, 0x0f},
		ProtectionSchemeId: ie.NullScheme,
		MSINLength:         len(id.MSIN),
	}
	for i, digit := range id.MSIN {
		mobile.MSINDigits[i] = uint8(digit - '0')
	}
	return mobile, nil
}

func keySet(value int) (*ie.NASKeySetId, error) {
	if value < 0 || value > 7 {
		return nil, fmt.Errorf("ngksi must be 0..7")
	}
	return &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: uint8(value)}, nil
}

func capability(ea, ia []int) (*ie.UESecCapability, error) {
	c := &ie.UESecCapability{Length: 2}
	eaBits := []*bool{&c.EA05G, &c.EA1_128_5G, &c.EA2_128_5G, &c.EA3_128_5G}
	iaBits := []*bool{&c.IA05G, &c.IA1_128_5G, &c.IA2_128_5G, &c.IA3_128_5G}
	for _, set := range []struct {
		values []int
		bits   []*bool
	}{{ea, eaBits}, {ia, iaBits}} {
		for _, value := range set.values {
			if value < 0 || value > 3 {
				return nil, fmt.Errorf("ea and ia entries must be 0..3")
			}
			*set.bits[value] = true
		}
	}
	return c, nil
}

func cause(value int) (*ie.Cause5GMM, error) {
	if value < 0 || value > 255 {
		return nil, fmt.Errorf("cause must be 0..255")
	}
	return &ie.Cause5GMM{Value: uint8(value)}, nil
}

func build(name string, f fields) (message.Message, error) {
	switch name {
	case "RegistrationRequest":
		if f.RegistrationType < 1 || f.RegistrationType > 7 {
			return nil, fmt.Errorf("registration_type must be 1..7")
		}
		ksi, err := keySet(f.Ngksi)
		if err != nil {
			return nil, err
		}
		mobile, err := suci(f.Identity)
		if err != nil {
			return nil, err
		}
		security, err := capability(f.EA, f.IA)
		if err != nil {
			return nil, err
		}
		return &message.RegReq{
			RegType5GS: &ie.RegType5GS{
				FOR_Pending: f.FollowOnRequest, Value: uint8(f.RegistrationType),
			},
			Ngksi:           ksi,
			MobileId5GS:     mobile,
			UESecCapability: security,
		}, nil
	case "IdentityResponse":
		mobile, err := suci(f.Identity)
		if err != nil {
			return nil, err
		}
		return &message.IdRsp{MobileId: mobile}, nil
	case "AuthenticationResponse":
		res, err := hex.DecodeString(f.ResHex)
		if err != nil || len(res) < 4 || len(res) > 16 {
			return nil, fmt.Errorf("res_hex must encode 4..16 bytes")
		}
		return &message.AuthRsp{AuthRspParam: &ie.AuthRspParam{Res: res}}, nil
	case "AuthenticationFailure":
		value, err := cause(f.Cause)
		if err != nil {
			return nil, err
		}
		msg := &message.AuthFailure{Cause5GMM: value}
		if f.AutsHex != "" {
			auts, err := hex.DecodeString(f.AutsHex)
			if err != nil || len(auts) != 14 {
				return nil, fmt.Errorf("auts_hex must encode exactly 14 bytes")
			}
			msg.AuthFailureParam = &ie.AuthFailureParam{Value: auts}
		}
		return msg, nil
	case "Status5GMM":
		value, err := cause(f.Cause)
		if err != nil {
			return nil, err
		}
		return &message.Status5GMM{Cause5GMM: value}, nil
	case "DeregistrationRequest":
		if f.AccessType < 1 || f.AccessType > 3 {
			return nil, fmt.Errorf("access_type must be 1..3")
		}
		ksi, err := keySet(f.Ngksi)
		if err != nil {
			return nil, err
		}
		mobile, err := suci(f.Identity)
		if err != nil {
			return nil, err
		}
		return &message.DeregReqUEOrig{
			DeregType:   &ie.DeregType{Switchoff: f.SwitchOff, AccessType: uint8(f.AccessType)},
			Ngksi:       ksi,
			MobileId5GS: mobile,
		}, nil
	}
	return nil, fmt.Errorf("unsupported message %q", name)
}

// parse reports the decoder outcome for data.
func parse(data []byte) (out result) {
	out.Hex = hex.EncodeToString(data)
	out.Stage = "parse"
	decoded, err := message.Parse(data, nil)
	if err != nil {
		out.Error = err.Error()
		out.RecoveredPanic = strings.Contains(out.Error, "(): panic:")
		if len(out.Error) > 600 {
			out.Error = out.Error[:600]
		}
		return out
	}
	out.OK = true
	out.Stage = ""
	out.ParsedType = strings.TrimPrefix(fmt.Sprintf("%T", decoded), "*message.")
	// Re-encoding can panic on unusual parsed values; that only affects this flag.
	defer func() { _ = recover() }()
	if encoded, err := decoded.MarshalBinary(); err == nil {
		out.RoundTripEqual = bytes.Equal(encoded, data)
	}
	return out
}

func encode(req request) result {
	var f fields
	decoder := json.NewDecoder(bytes.NewReader(req.Fields))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&f); err != nil {
		return result{Stage: "encode", Error: "fields: " + err.Error()}
	}
	msg, err := build(req.Message, f)
	if err != nil {
		return result{Stage: "encode", Error: err.Error()}
	}
	data, err := msg.MarshalBinary()
	if err != nil {
		return result{Stage: "encode", Error: err.Error()}
	}
	return parse(data)
}

// corpusBytes reads a Go fuzz corpus file holding a single []byte argument.
func corpusBytes(path string) ([]byte, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimRight(string(content), "\n"), "\n")
	if len(lines) != 2 || lines[0] != "go test fuzz v1" ||
		!strings.HasPrefix(lines[1], "[]byte(") || !strings.HasSuffix(lines[1], ")") {
		return nil, fmt.Errorf("not a single-[]byte Go fuzz corpus file")
	}
	value, err := strconv.Unquote(lines[1][len("[]byte(") : len(lines[1])-1])
	return []byte(value), err
}

func handle(req request) result {
	switch req.Op {
	case "encode":
		return encode(req)
	case "parse":
		data, err := hex.DecodeString(req.Hex)
		if err != nil {
			return result{Stage: "input", Error: err.Error()}
		}
		return parse(data)
	case "corpus":
		data, err := corpusBytes(req.Path)
		if err != nil {
			return result{Stage: "input", Error: err.Error()}
		}
		return parse(data)
	}
	return result{Stage: "input", Error: "unknown op " + req.Op}
}

func run(in io.Reader, out io.Writer) error {
	var requests []request
	if err := json.NewDecoder(in).Decode(&requests); err != nil {
		return err
	}
	results := make([]result, 0, len(requests))
	for _, req := range requests {
		results = append(results, handle(req))
	}
	return json.NewEncoder(out).Encode(results)
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "nastool:", err)
		os.Exit(1)
	}
}
