// Package whitebox holds AMF fuzz targets. campaign.py copies this file into a
// temporary copy of the pinned AMF module (internal/whitebox); it is not built
// from this directory.
//
// NRF, NSSF and SMF are a loopback stub with canned replies. Reaching the stub
// shows that AMF sent a request, not how a real NF would handle it.
package whitebox

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	amf_nas "github.com/free5gc/amf/internal/nas"
	"github.com/free5gc/amf/internal/sbi/consumer"
	"github.com/free5gc/amf/pkg/factory"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
)

const (
	access      = models.AccessType_3_GPP_ACCESS
	hangTimeout = 10 * time.Second
)

var (
	tai    = models.Tai{PlmnId: &models.PlmnId{Mcc: "208", Mnc: "93"}, Tac: "000001"}
	snssai = models.Snssai{Sst: 1, Sd: "010203"}
	// Fixed test keys; they protect nothing outside this process.
	knasInt = [16]uint8{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17}
	knasEnc = [16]uint8{0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27}

	once     sync.Once
	setupErr error
	stub     = &stubCore{}
	ran      *amf_context.AmfRan

	// trace_test.go replaces these three for the scheduling experiment; without
	// it the targets below behave as before.
	extraNF      func(w http.ResponseWriter, r *http.Request) (operation string, handled bool)
	configureRan = func(*amf_context.AmfRan) {}
	fuzzedStep   = func(tb testing.TB, ranUe *amf_context.RanUe, procedure int64,
		_, sent []byte, initial bool,
	) {
		tb.Helper()
		handle(tb, ranUe, procedure, sent, initial)
	}
)

type stubRequest struct {
	operation string
	body      []byte
}

type stubCore struct {
	mu       sync.Mutex
	requests []stubRequest
	url      string
}

func (s *stubCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	reply := func(status int, contentType, content string) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, content)
	}
	const contexts = "/nsmf-pdusession/v1/sm-contexts"
	operation := r.Method + " " + r.URL.Path
	if extraNF != nil {
		if name, handled := extraNF(w, r); handled {
			s.record(name, body)
			return
		}
	}
	switch {
	case r.URL.Path == "/nnrf-disc/v1/nf-instances":
		target := r.URL.Query().Get("target-nf-type")
		operation = "NRF.SearchNFInstances " + target
		instances := ""
		if target == "SMF" {
			instances = fmt.Sprintf(`{"nfInstanceId":"smf-stub","nfType":"SMF",`+
				`"nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"1",`+
				`"serviceName":"nsmf-pdusession","scheme":"http",`+
				`"versions":[{"apiVersionInUri":"v1","apiFullVersion":"1.0.0"}],`+
				`"nfServiceStatus":"REGISTERED","apiPrefix":%q}]}`, s.url)
		}
		// Without an NSSF, SelectSmf retries forever for an unknown slice.
		if target == "NSSF" && os.Getenv("WHITEBOX_AMF_NO_NSSF") == "" {
			instances = fmt.Sprintf(`{"nfInstanceId":"nssf-stub","nfType":"NSSF",`+
				`"nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"1",`+
				`"serviceName":"nnssf-nsselection","scheme":"http",`+
				`"versions":[{"apiVersionInUri":"v2","apiFullVersion":"2.0.0"}],`+
				`"nfServiceStatus":"REGISTERED","apiPrefix":%q}]}`, s.url)
		}
		reply(http.StatusOK, "application/json",
			`{"validityPeriod":100,"nfInstances":[`+instances+`]}`)
	case r.URL.Path == "/nnssf-nsselection/v2/network-slice-information":
		operation = "NSSF.NSSelectionGet"
		reply(http.StatusOK, "application/json", fmt.Sprintf(
			`{"nsiInformation":{"nrfId":%q,"nsiId":"2"}}`, s.url+"/nnrf-nfm/v1/nf-instances"))
	case r.URL.Path == contexts:
		operation = "SMF.PostSmContexts"
		w.Header().Set("Location", s.url+contexts+"/stub")
		reply(http.StatusCreated, "application/json", "{}")
	case strings.HasPrefix(r.URL.Path, contexts) && strings.HasSuffix(r.URL.Path, "/modify"):
		operation = "SMF.UpdateSmContext"
		reply(http.StatusOK, "application/json", "{}")
	case strings.HasPrefix(r.URL.Path, contexts) && strings.HasSuffix(r.URL.Path, "/release"):
		operation = "SMF.ReleaseSmContext"
		w.WriteHeader(http.StatusNoContent)
	default:
		reply(http.StatusNotFound, "application/problem+json", `{"status":404}`)
	}
	s.record(operation, body)
}

func (s *stubCore) record(operation string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) < 1024 {
		s.requests = append(s.requests, stubRequest{operation, body})
	}
}

func (s *stubCore) take() []stubRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	taken := s.requests
	s.requests = nil
	return taken
}

// app is the minimum the AMF consumer needs from the application object.
type app struct{ config *factory.Config }

func (app) SetLogEnable(bool)                {}
func (app) SetLogLevel(string)               {}
func (app) SetReportCaller(bool)             {}
func (app) Start()                           {}
func (app) Terminate()                       {}
func (app) Context() *amf_context.AMFContext { return amf_context.GetSelf() }
func (a app) Config() *factory.Config        { return a.config }

// sink accepts downlink NGAP writes so that send paths run without a gNB.
type sink struct{ net.Conn }

func (sink) Write(b []byte) (int, error) { return len(b), nil }
func (sink) Close() error                { return nil }
func (sink) RemoteAddr() net.Addr        { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

func setup(tb testing.TB) {
	tb.Helper()
	once.Do(func() {
		if os.Getenv("WHITEBOX_AMF_LOG") == "" {
			logger.Log.SetLevel(logrus.PanicLevel)
		}
		config, err := factory.ReadConfig("amfcfg.yaml")
		if err != nil {
			setupErr = err
			return
		}
		factory.AmfConfig = config
		self := amf_context.GetSelf()
		amf_context.InitAmfContext(self)
		server := httptest.NewServer(h2c.NewHandler(stub, &http2.Server{}))
		stub.url = server.URL
		self.NrfUri = server.URL
		if _, setupErr = consumer.NewConsumer(app{config}); setupErr != nil {
			return
		}
		ran = &amf_context.AmfRan{AnType: access, Log: logger.NgapLog, Conn: sink{}}
		configureRan(ran)
	})
	if setupErr != nil {
		tb.Fatalf("harness setup: %v", setupErr)
	}
}

// reset removes every UE, so one input cannot change the next one's state.
func reset(owned ...*amf_context.AmfUe) {
	self := amf_context.GetSelf()
	ues := map[*amf_context.AmfUe]bool{}
	for _, ue := range owned {
		ues[ue] = true
	}
	self.UePool.Range(func(key, value any) bool {
		ues[value.(*amf_context.AmfUe)] = true
		self.UePool.Delete(key)
		return true
	})
	self.RanUePool.Range(func(_, value any) bool {
		if ue := value.(*amf_context.RanUe).AmfUe; ue != nil {
			ues[ue] = true
		}
		return true
	})
	for ue := range ues {
		if ue != nil {
			ue.Remove() // also stops NAS timers
		}
	}
	self.RanUePool.Range(func(key, value any) bool {
		_ = value.(*amf_context.RanUe).Remove()
		self.RanUePool.Delete(key)
		return true
	})
	stub.take()
}

// newUE links a fresh UE context to a fresh RAN UE. The cleanup must run after
// every input.
func newUE(tb testing.TB, supi string) (*amf_context.RanUe, *amf_context.AmfUe, func()) {
	tb.Helper()
	stub.take()
	ranUe, err := ran.NewRanUe(1)
	if err != nil {
		tb.Fatalf("NewRanUe: %v", err)
	}
	ranUe.Tai = tai
	ue := amf_context.GetSelf().NewAmfUe(supi)
	ue.AttachRanUe(ranUe)
	return ranUe, ue, func() { reset(ue, ranUe.AmfUe) }
}

// handle runs HandleNAS and fails the input if it panics or does not return.
func handle(tb testing.TB, ranUe *amf_context.RanUe, procedure int64, data []byte, initial bool) {
	tb.Helper()
	outcome := make(chan string, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				outcome <- fmt.Sprintf("panic: %v\n%s", p, debug.Stack())
				return
			}
			outcome <- ""
		}()
		amf_nas.HandleNAS(ranUe, procedure, data, initial)
	}()
	select {
	case failure := <-outcome:
		if failure != "" {
			tb.Fatal(failure)
		}
	case <-time.After(hangTimeout):
		tb.Fatalf("hang: HandleNAS did not return within %s for %x", hangTimeout, data)
	}
}

func marshal(tb testing.TB, msg message.Message) []byte {
	tb.Helper()
	data, err := msg.MarshalBinary()
	if err != nil {
		tb.Fatalf("marshal seed %T: %v", msg, err)
	}
	return data
}

func identity(tb testing.TB) *ie.MobileId5GS {
	tb.Helper()
	// fuzzMobileIdentity in the AMF's internal/nas/fuzz_test.go.
	id := new(ie.MobileId5GS)
	if err := id.UnmarshalBinary([]byte{
		0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
	}); err != nil {
		tb.Fatalf("identity: %v", err)
	}
	return id
}

func registrationRequest(tb testing.TB) []byte {
	tb.Helper()
	return marshal(tb, &message.RegReq{
		RegType5GS:      &ie.RegType5GS{FOR_Pending: true, Value: ie.RegType_InitialReg},
		Ngksi:           &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: ie.NASKeyNA},
		MobileId5GS:     identity(tb),
		UESecCapability: &ie.UESecCapability{Length: 2, EA05G: true, IA2_128_5G: true},
	})
}

func registrationSeeds(tb testing.TB) [][]byte {
	tb.Helper()
	service := marshal(tb, &message.SvcReq{
		Ngksi:   &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative},
		SvcType: &ie.SvcType{Value: ie.SvcType_Signalling}, //nolint:misspell
		TMSI5GS: &ie.MobileId5GS{TypeOfId: ie.IdType_5GS_TMSI},
	})
	header := []byte{
		byte(message.Epd5GSMobilityMgmtMsg), byte(message.SecHdrTypeIntegrityProtected),
		0, 0, 0, 0, 0,
	}
	return [][]byte{
		registrationRequest(tb),
		marshal(tb, &message.DeregReqUEOrig{
			DeregType:   &ie.DeregType{AccessType: ie.AccessType_3gpp},
			Ngksi:       &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: ie.NASKeyNA},
			MobileId5GS: identity(tb),
		}),
		append(header, service...),
	}
}

func authenticationSeeds(tb testing.TB) [][]byte {
	tb.Helper()
	return [][]byte{
		marshal(tb, &message.IdRsp{MobileId: identity(tb)}),
		marshal(tb, &message.AuthRsp{AuthRspParam: &ie.AuthRspParam{Res: make([]byte, 16)}}),
		marshal(tb, &message.AuthFailure{
			Cause5GMM:        &ie.Cause5GMM{Value: ie.Cause5GMM_SynchFailure},
			AuthFailureParam: &ie.AuthFailureParam{Value: make([]byte, 14)},
		}),
		marshal(tb, &message.Status5GMM{
			Cause5GMM: &ie.Cause5GMM{Value: ie.Cause5GMM_ProtError},
		}),
	}
}

// uplinkNASTransport carries a 5GSM message; requestType 0 omits the IE.
func uplinkNASTransport(tb testing.TB, session uint8, requestType ie.ConstReqType, sm []byte) []byte {
	tb.Helper()
	msg := &message.ULNASTransport{
		PayloadCntrType: &ie.PayloadCntrType{Value: ie.PayloadCntrType_N1SMInfo},
		PayloadCntr:     &ie.PayloadCntr{Pct: ie.PayloadCntrType_N1SMInfo, Contents: sm},
		PDUSessID:       &ie.PDUSessId2{Value: session},
	}
	if requestType != 0 {
		msg.ReqType = &ie.ReqType{Value: requestType}
		msg.SNSSAI = &ie.SNSSAI{SST: uint8(snssai.Sst), SD: snssai.Sd}
		msg.DNN = &ie.DNN{Value: "internet"}
	}
	return marshal(tb, msg)
}

// PDU session establishment and release requests from free5gc/nas tests.
var (
	establishment = []byte{0x2e, 0x05, 0x01, 0xc1, 0xff, 0xff, 0x91, 0xa1}
	release       = []byte{0x2e, 0x01, 0xbf, 0xd1, 0x59, 0x24}
)

func sessionSeeds(tb testing.TB) [][]byte {
	tb.Helper()
	return [][]byte{
		uplinkNASTransport(tb, 1, 0, release),
		uplinkNASTransport(tb, 5, ie.ReqType_InitialReq, establishment),
		uplinkNASTransport(tb, 1, ie.ReqType_InitialReq, establishment),
		otherSlice(tb),
		marshal(tb, &message.DeregReqUEOrig{
			DeregType:   &ie.DeregType{AccessType: ie.AccessType_3gpp},
			Ngksi:       &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: 1},
			MobileId5GS: identity(tb),
		}),
		marshal(tb, &message.Status5GMM{
			Cause5GMM: &ie.Cause5GMM{Value: ie.Cause5GMM_ProtError},
		}),
	}
}

// protect applies the UE side of 128-NIA2/128-NEA2 to a plain 5GMM message with
// uplink NAS COUNT 0, so that mutated content gets past the MAC check.
func protect(plain []byte) ([]byte, error) {
	enc, integrity := knasEnc, knasInt
	sc := message.NewSecCtx(message.UESide, message.Bearer3GPP,
		message.AlgCiphering128NEA2, message.AlgIntegrity128NIA2, enc[:], integrity[:])
	packet := append([]byte{byte(message.Epd5GSMobilityMgmtMsg),
		byte(message.SecHdrTypeIntegrityProtectedAndCiphered), 0, 0, 0, 0, 0}, plain...)
	ciphered, err := sc.NASEncrypt(message.DirectionUplink, packet[7:])
	if err != nil {
		return nil, err
	}
	copy(packet[7:], ciphered)
	mac, err := sc.NASMacCalculate(message.DirectionUplink, packet[6:])
	if err != nil {
		return nil, err
	}
	copy(packet[2:6], mac)
	return packet, nil
}

// newSessionUE is a registered UE with a NAS security context and one PDU
// session (ID 1) whose SMF is the stub.
func newSessionUE(tb testing.TB) (*amf_context.RanUe, *amf_context.AmfUe, func()) {
	tb.Helper()
	ranUe, ue, cleanup := newUE(tb, "imsi-208930000000001")
	ue.Suci = "suci-0-208-93-0000-0-0-0000000001"
	ue.PlmnId = *tai.PlmnId
	ue.Tai = tai
	ue.Location = models.UserLocation{NrLocation: &models.NrLocation{
		Tai:  &tai,
		Ncgi: &models.Ncgi{PlmnId: tai.PlmnId, NrCellId: "000000010"},
	}}
	ue.SecurityContextAvailable = true
	ue.NgKsi = models.Amf_Comm_NgKsi{Tsc: models.Amf_Comm_ScType_NATIVE, Ksi: 1}
	ue.IntegrityAlg = uint8(message.AlgIntegrity128NIA2)
	ue.CipheringAlg = uint8(message.AlgCiphering128NEA2)
	ue.KnasInt, ue.KnasEnc = knasInt, knasEnc
	ue.State[access].Set(amf_context.Registered)
	ue.AllowedNssai[access] = []models.Nssf_NSSel_AllowedSnssai{{
		AllowedSnssai:      &snssai,
		NsiInformationList: []models.Nssf_NSSel_NsiInformation{{NrfId: stub.url, NsiId: "1"}},
	}}
	session := amf_context.NewSmContext(1)
	session.SetAccessType(access)
	session.SetSnssai(snssai)
	session.SetDnn("internet")
	session.SetSmfUri(stub.url)
	session.SetSmContextRef("urn:uuid:stub")
	ue.StoreSmContext(1, session)
	return ranUe, ue, cleanup
}

func runRegistration(tb testing.TB, data []byte) []stubRequest {
	tb.Helper()
	ranUe, _, cleanup := newUE(tb, "")
	defer cleanup()
	fuzzedStep(tb, ranUe, ngapMessage.ProcedureCodeInitialUEMessage, data, data, true)
	return stub.take()
}

func runAuthentication(tb testing.TB, data []byte) []stubRequest {
	tb.Helper()
	ranUe, _, cleanup := newUE(tb, "")
	defer cleanup()
	handle(tb, ranUe, ngapMessage.ProcedureCodeInitialUEMessage, registrationRequest(tb), true)
	ue := ranUe.AmfUe
	if ue == nil {
		return nil
	}
	// With an AUSF stub the AMF gets here itself; otherwise set the state.
	if !ue.State[access].Is(amf_context.Authentication) {
		ue.State[access].Set(amf_context.Authentication)
		ue.RequestIdentityType = ie.IdType_5GS_SUCI
		ue.AuthenticationCtx = &models.Ausf_UEAU_UEAuthenticationCtx{
			AuthType: models.Ausf_UEAU_AuthType_5_G_AKA,
		}
	}
	fuzzedStep(tb, ranUe, ngapMessage.ProcedureCodeUplinkNASTransport, data, data, false)
	return stub.take()
}

func runSession(tb testing.TB, plain []byte) []stubRequest {
	tb.Helper()
	ranUe, _, cleanup := newSessionUE(tb)
	defer cleanup()
	packet, err := protect(plain)
	if err != nil {
		return nil
	}
	fuzzedStep(tb, ranUe, ngapMessage.ProcedureCodeUplinkNASTransport, plain, packet, false)
	return stub.take()
}

func fuzz(f *testing.F, seeds func(testing.TB) [][]byte, run func(testing.TB, []byte) []stubRequest) {
	f.Helper()
	setup(f)
	for _, seed := range seeds(f) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) { run(t, data) })
}

func FuzzIsoRegistration(f *testing.F)   { fuzz(f, registrationSeeds, runRegistration) }
func FuzzIsoAuthentication(f *testing.F) { fuzz(f, authenticationSeeds, runAuthentication) }
func FuzzIsoSession(f *testing.F)        { fuzz(f, sessionSeeds, runSession) }

func operations(requests []stubRequest) string {
	names := []string{}
	for _, r := range requests {
		names = append(names, r.operation)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func TestSessionSeedsReachStubSMF(t *testing.T) {
	setup(t)
	seeds := sessionSeeds(t)
	for name, tt := range map[string]struct {
		seed      []byte
		operation string
		n1        []byte
	}{
		"existing session": {seeds[0], "SMF.UpdateSmContext", release},
		"new session":      {seeds[1], "SMF.PostSmContexts", establishment},
		"duplicate id":     {seeds[2], "SMF.UpdateSmContext", nil},
	} {
		requests := runSession(t, tt.seed)
		found := false
		for _, r := range requests {
			if r.operation == tt.operation && (tt.n1 == nil || bytes.Contains(r.body, tt.n1)) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %s carrying the 5GSM bytes; stub saw [%s]",
				name, tt.operation, operations(requests))
		}
	}
}

// otherSlice asks for a new session on a slice the UE has no NSI information
// for, which makes SelectSmf look for an NSSF.
func otherSlice(tb testing.TB) []byte {
	tb.Helper()
	seed := uplinkNASTransport(tb, 6, ie.ReqType_InitialReq, establishment)
	return bytes.Replace(seed, []byte{0x01, 0x02, 0x03}, []byte{0x00, 0x00, 0x01}, 1)
}

func TestSliceWithoutRoutingInfoReturns(t *testing.T) {
	setup(t)
	got := operations(runSession(t, otherSlice(t)))
	if !strings.Contains(got, "NSSF.NSSelectionGet") {
		t.Errorf("expected an NSSF selection request; stub saw [%s]", got)
	}
}

func TestCorruptedMACDoesNotReachSMF(t *testing.T) {
	setup(t)
	packet, err := protect(sessionSeeds(t)[0])
	if err != nil {
		t.Fatal(err)
	}
	packet[2] ^= 0xff
	ranUe, _, cleanup := newSessionUE(t)
	defer cleanup()
	handle(t, ranUe, ngapMessage.ProcedureCodeUplinkNASTransport, packet, false)
	if got := operations(stub.take()); got != "" {
		t.Errorf("a bad MAC still produced requests: %s", got)
	}
}

func TestInputsLeaveNoStateAndRepeat(t *testing.T) {
	setup(t)
	self := amf_context.GetSelf()
	count := func() (ues, ranUes int) {
		self.UePool.Range(func(_, _ any) bool { ues++; return true })
		self.RanUePool.Range(func(_, _ any) bool { ranUes++; return true })
		return ues, ranUes
	}
	for name, target := range map[string]struct {
		seeds func(testing.TB) [][]byte
		run   func(testing.TB, []byte) []stubRequest
	}{
		"registration":   {registrationSeeds, runRegistration},
		"authentication": {authenticationSeeds, runAuthentication},
		"session":        {sessionSeeds, runSession},
	} {
		for i, seed := range target.seeds(t) {
			first := operations(target.run(t, seed))
			second := operations(target.run(t, seed))
			if first != second {
				t.Errorf("%s seed %d: first [%s], second [%s]", name, i, first, second)
			}
			if ues, ranUes := count(); ues != 0 || ranUes != 0 {
				t.Fatalf("%s seed %d left %d UEs and %d RAN UEs", name, i, ues, ranUes)
			}
		}
	}
}
