// Ordered NAS traces for the scheduling experiment (experiment.py).
//
// A trace is a sequence of messages handled in one fresh UE context. The AMF
// makes every state transition itself: this file answers AUSF, UDM and PCF with
// canned loopback replies and plays the UE. It never sets AMF state. It reads
// the NAS keys the AMF derived, in place of running the UE side of the key
// derivation, and protects each uplink message with them.
//
// None of the replies says how a real NF would behave.
package whitebox

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	amf_context "github.com/free5gc/amf/internal/context"
	"github.com/free5gc/amf/internal/logger"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	ngapMessage "github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/util/fsm"
)

const (
	maxSteps = 8
	stubSupi = "imsi-208930000000001"
	maxPaths = 5000
)

// A 5GSM PDU session modification request for session 1.
var modification = []byte{0x2e, 0x01, 0x02, 0xc9}

// stepLimit is 1 for the single-message arm, which otherwise shares targets,
// prefixes and fixtures with the trace arms.
var stepLimit = maxSteps

// Fixed 5G-AKA test values served by the AUSF stub.
var (
	stubRand  = []byte("whitebox-rand-16")
	stubAutn  = []byte("whitebox-autn-16")
	stubRes   = []byte("whitebox-res*-16")
	stubKseaf = strings.Repeat("5a", 32)
)

// advertiseSlice gives the fake gNB the TA and slice an NG Setup would.
func advertiseSlice(r *amf_context.AmfRan) {
	r.SupportedTAList = []amf_context.SupportedTAI{{Tai: tai, SNssaiList: []models.Snssai{snssai}}}
}

func init() {
	// Lets the single-message targets run against the same stub core.
	if os.Getenv("WHITEBOX_AMF_CORE") == "1" {
		extraNF, configureRan = coreStubs, advertiseSlice
	}
	if limit, err := strconv.Atoi(os.Getenv("WHITEBOX_MAX_STEPS")); err == nil && limit > 0 {
		stepLimit = min(limit, maxSteps)
	}
	if dir := os.Getenv("WHITEBOX_TRACE_LOG"); dir != "" {
		record = newRecorder(dir)
		fuzzedStep = func(tb testing.TB, ranUe *amf_context.RanUe, procedure int64,
			plain, sent []byte, initial bool,
		) {
			tb.Helper()
			watchHandlers()
			step := observeStep(tb, ranUe, procedure, plain, sent, initial)
			record.add([]stepRecord{step})
		}
	}
}

func nfProfile(nfType string, services ...string) string {
	list := []string{}
	for i, name := range services {
		list = append(list, fmt.Sprintf(`{"serviceInstanceId":"%d","serviceName":%q,`+
			`"scheme":"http","versions":[{"apiVersionInUri":"v1","apiFullVersion":"1.0.0"}],`+
			`"nfServiceStatus":"REGISTERED","apiPrefix":%q}`, i+1, name, stub.url))
	}
	return fmt.Sprintf(`{"validityPeriod":100,"nfInstances":[{"nfInstanceId":"%s-stub",`+
		`"nfType":%q,"nfStatus":"REGISTERED","nfServices":[%s]}]}`,
		strings.ToLower(nfType), nfType, strings.Join(list, ","))
}

// coreStubs answers what initial registration needs beyond NRF, NSSF and SMF.
func coreStubs(w http.ResponseWriter, r *http.Request) (string, bool) {
	reply := func(status int, content string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, content)
	}
	path := r.URL.Path
	switch {
	case path == "/nnrf-disc/v1/nf-instances":
		target := r.URL.Query().Get("target-nf-type")
		services := map[string][]string{
			"AUSF": {"nausf-auth"},
			"UDM":  {"nudm-uecm", "nudm-sdm"},
			"PCF":  {"npcf-am-policy-control"},
		}[target]
		if services == nil {
			return "", false
		}
		reply(http.StatusOK, nfProfile(target, services...))
		return "NRF.SearchNFInstances " + target, true
	case path == "/nausf-auth/v1/ue-authentications":
		hxres := sha256.Sum256(append(slices.Clone(stubRand), stubRes...))
		link := stub.url + path + "/ctx1/5g-aka-confirmation"
		w.Header().Set("Location", stub.url+path+"/ctx1")
		reply(http.StatusCreated, fmt.Sprintf(`{"authType":"5G_AKA",`+
			`"5gAuthData":{"rand":"%x","autn":"%x","hxresStar":"%x"},`+
			`"_links":{"5g-aka":[{"href":%q}]},`+
			`"servingNetworkName":"5G:mnc093.mcc208.3gppnetwork.org"}`,
			stubRand, stubAutn, hxres[16:], link))
		return "AUSF.Authenticate", true
	case strings.HasSuffix(path, "/5g-aka-confirmation"):
		reply(http.StatusOK, fmt.Sprintf(
			`{"authResult":"AUTHENTICATION_SUCCESS","supi":%q,"kseaf":%q}`, stubSupi, stubKseaf))
		return "AUSF.Confirm", true
	case strings.HasPrefix(path, "/nudm-uecm/"):
		if r.Method == http.MethodPut {
			w.Header().Set("Location", stub.url+path)
			reply(http.StatusCreated, `{"amfInstanceId":"00000000-0000-0000-0000-000000000000",`+
				`"deregCallbackUri":"http://127.0.0.1/dereg","guami":{"plmnId":{"mcc":"208","mnc":"93"},`+
				`"amfId":"cafe00"},"ratType":"NR"}`)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
		return "UDM.UECM " + r.Method, true
	case strings.HasPrefix(path, "/nudm-sdm/"):
		resource := path[strings.LastIndex(path, "/")+1:]
		switch {
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case resource == "sdm-subscriptions":
			w.Header().Set("Location", stub.url+path+"/1")
			reply(http.StatusCreated, `{"nfInstanceId":"00000000-0000-0000-0000-000000000000",`+
				`"callbackReference":"http://127.0.0.1/sdm","monitoredResourceUris":["x"],`+
				`"subscriptionId":"1"}`)
		case resource == "nssai":
			reply(http.StatusOK, `{"defaultSingleNssais":[{"sst":1,"sd":"010203"}]}`)
		case resource == "smf-select-data":
			reply(http.StatusOK, `{"subscribedSnssaiInfos":{"01010203":`+
				`{"dnnInfos":[{"dnn":"internet","defaultDnnIndicator":true}]}}}`)
		default:
			reply(http.StatusOK, `{}`)
		}
		return "UDM.SDM " + r.Method + " " + resource, true
	case strings.HasPrefix(path, "/npcf-am-policy-control/"):
		if r.Method == http.MethodPost {
			w.Header().Set("Location", stub.url+strings.TrimSuffix(path, "/")+"/"+stubSupi+"-1")
			reply(http.StatusCreated, `{"suppFeat":"0"}`)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
		return "PCF.AMPolicy " + r.Method, true
	}
	return "", false
}

func (s *stubCore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

func (s *stubCore) since(n int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := []string{}
	for _, request := range s.requests[min(n, len(s.requests)):] {
		names = append(names, request.operation)
	}
	return names
}

// handlerRan is set when an AMF GMM handler logs that it started.
var (
	handlerRan atomic.Bool
	watchOnce  sync.Once
)

type handlerHook struct{}

func (handlerHook) Levels() []logrus.Level { return []logrus.Level{logrus.InfoLevel} }
func (handlerHook) Fire(e *logrus.Entry) error {
	if (strings.HasPrefix(e.Message, "Handle ") && !strings.HasPrefix(e.Message, "Handle NAS Error")) ||
		strings.HasPrefix(e.Message, "Transport 5GSM") {
		handlerRan.Store(true)
	}
	return nil
}

type discard struct{}

func (discard) Format(*logrus.Entry) ([]byte, error) { return nil, nil }

// watchHandlers must run after setup, which silences the AMF logger.
func watchHandlers() {
	watchOnce.Do(func() {
		if os.Getenv("WHITEBOX_AMF_LOG") == "" {
			logger.Log.SetOutput(io.Discard)
			logger.Log.SetFormatter(discard{})
		}
		logger.Log.AddHook(handlerHook{})
		logger.Log.SetLevel(logrus.InfoLevel)
	})
}

type ueView struct {
	state    string
	secured  bool
	sessions map[int32]bool
}

func view(ue *amf_context.AmfUe) ueView {
	v := ueView{state: "none", sessions: map[int32]bool{}}
	if ue == nil {
		return v
	}
	v.state = string(ue.State[access].Current())
	v.secured = ue.SecurityContextAvailable
	ue.SmContextList.Range(func(key, _ any) bool {
		v.sessions[key.(int32)] = true
		return true
	})
	return v
}

// stepRecord is what one uplink message was observed to do.
type stepRecord struct {
	From, Message, To string
	Handled           bool
	Operations        []string
	Sessions          []string // PDU session (AMF SM context) transitions
	Secured           [2]bool
	SM                string // 5GSM message type carried by UL NAS TRANSPORT
}

// milestones names the lifecycle stages this step completed, as the AMF saw
// them. PDU session stages mean the AMF forwarded to the stub SMF; no real SMF
// session exists.
func (s stepRecord) milestones() []string {
	found := []string{}
	add := func(ok bool, name string) {
		if ok {
			found = append(found, name)
		}
	}
	gone := s.To == "Deregistered" || s.To == "Released"
	add(s.Message == "0x41" && s.Handled, "registration_requested")
	add(s.From != "Authentication" && s.To == "Authentication", "authentication_started")
	add(s.From == "Authentication" && s.To == "SecurityMode", "authentication_succeeded")
	add(s.From == "Authentication" && gone, "authentication_failed")
	add(s.From == "SecurityMode" && s.To == "ContextSetup", "security_mode_completed")
	add(s.From == "SecurityMode" && gone, "security_mode_failed")
	add(s.From == "ContextSetup" && s.To == "Registered", "registration_completed")
	add(s.From == "Registered" && s.Message == "0x45" && s.Handled, "deregistration")
	add(slices.Contains(s.Operations, "SMF.PostSmContexts"), "pdu_establishment_forwarded")
	updated := slices.Contains(s.Operations, "SMF.UpdateSmContext")
	add(updated && s.SM == "0xc9", "pdu_modification_forwarded")
	add(updated && s.SM == "0xd1" || slices.Contains(s.Operations, "SMF.ReleaseSmContext"),
		"pdu_release_forwarded")
	return found
}

// transition is empty when the message had no observed effect on 5GMM.
func (s stepRecord) transition() string {
	if !s.Handled && s.From == s.To && s.Secured[0] == s.Secured[1] {
		return ""
	}
	key := s.From + " -" + s.Message + "-> " + s.To
	if s.Secured[0] != s.Secured[1] {
		key += fmt.Sprintf(" [security %t>%t]", s.Secured[0], s.Secured[1])
	}
	return key
}

func released(ranUe *amf_context.RanUe) bool {
	_, present := amf_context.GetSelf().RanUePool.Load(ranUe.AmfUeNgapId)
	return !present || ranUe.AmfUe == nil
}

func observeStep(tb testing.TB, ranUe *amf_context.RanUe, procedure int64,
	plain, sent []byte, initial bool,
) stepRecord {
	tb.Helper()
	label, session, sm := "other", int32(-1), ""
	if len(plain) >= 3 && plain[0] == byte(message.Epd5GSMobilityMgmtMsg) && plain[1] == 0 {
		label = fmt.Sprintf("0x%02x", plain[2])
		if parsed, err := message.Parse(plain, nil); err == nil {
			if transport, ok := parsed.(*message.ULNASTransport); ok {
				if transport.PDUSessID != nil {
					session = int32(transport.PDUSessID.Value)
				}
				if c := transport.PayloadCntr; c != nil && len(c.Contents) >= 4 &&
					c.Contents[0] == byte(message.Epd5GSSessMgmtMsg) {
					sm = fmt.Sprintf("0x%02x", c.Contents[3])
				}
			}
		}
	}
	ue := ranUe.AmfUe
	before, requests := view(ue), stub.count()
	handlerRan.Store(false)
	handle(tb, ranUe, procedure, sent, initial)
	if ue == nil {
		ue = ranUe.AmfUe
	}
	after := view(ue)
	step := stepRecord{
		From: before.state, Message: label, To: after.state,
		Handled: handlerRan.Load(), Operations: stub.since(requests),
		Secured: [2]bool{before.secured, after.secured},
		SM:      sm,
	}
	if released(ranUe) {
		step.To = "Released"
	}
	step.Sessions = sessionTransitions(label, session, before, after, step.Operations)
	return step
}

func sessionTransitions(label string, session int32, before, after ueView, operations []string) []string {
	smf := []string{}
	for _, operation := range operations {
		if name, ok := strings.CutPrefix(operation, "SMF."); ok && !slices.Contains(smf, name) {
			smf = append(smf, name)
		}
	}
	ids := map[int32]bool{}
	for id := range before.sessions {
		ids[id] = true
	}
	for id := range after.sessions {
		ids[id] = true
	}
	if session >= 0 {
		ids[session] = true
	}
	name := map[bool]string{false: "none", true: "context"}
	result := []string{}
	for id := range ids {
		was, is := before.sessions[id], after.sessions[id]
		if was == is && (id != session || len(smf) == 0) {
			continue
		}
		psi := fmt.Sprint(id)
		if id < 1 || id > 15 {
			psi = "out-of-range"
		}
		result = append(result, fmt.Sprintf("psi=%s %s -%s/%s-> %s",
			psi, name[was], label, strings.Join(smf, "+"), name[is]))
	}
	sort.Strings(result)
	return result
}

// recorder keeps one summary file per fuzz process; experiment.py merges them.
// Context holds, for each first observation, the messages this UE had sent.
type recorder struct {
	mu            sync.Mutex
	path          string
	written       time.Time
	Traces        int64              `json:"traces"`
	HandledTraces int64              `json:"handled_traces"`
	Steps         int64              `json:"steps"`
	HandledSteps  int64              `json:"handled_steps"`
	GMM           map[string]float64 `json:"gmm"`
	PDU           map[string]float64 `json:"pdu"`
	Lifecycle     map[string]float64 `json:"lifecycle"`
	// Paths are distinct sequences of effective 5GMM transitions in one UE
	// context, capped at maxPaths per process.
	Paths   map[string]float64 `json:"paths"`
	Context map[string]string  `json:"context"`
}

var record *recorder

func newRecorder(dir string) *recorder {
	return &recorder{
		path: filepath.Join(dir, fmt.Sprintf("%d.json", os.Getpid())),
		GMM:  map[string]float64{}, PDU: map[string]float64{},
		Lifecycle: map[string]float64{}, Paths: map[string]float64{},
		Context: map[string]string{},
	}
}

// add counts one trace. It writes when something new appears, and otherwise at
// most every 250 ms, so a killed worker loses only the latest counters.
func (r *recorder) add(steps []stepRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := float64(time.Now().UnixMicro()) / 1e6
	fresh, handled := false, false
	history, path := []string{}, []string{}
	note := func(seen map[string]float64, key string) {
		if _, ok := seen[key]; !ok && key != "" {
			seen[key], fresh = now, true
			r.Context[key] = "fuzzed messages: " + strings.Join(history, " ")
		}
	}
	for _, step := range steps {
		r.Steps++
		if step.Handled {
			r.HandledSteps++
			handled = true
		}
		label := step.Message
		if step.SM != "" {
			label += "/" + step.SM
		}
		history = append(history, label)
		transition := step.transition()
		note(r.GMM, transition)
		if transition != "" {
			path = append(path, transition)
		}
		for _, key := range step.Sessions {
			note(r.PDU, key)
		}
		for _, key := range step.milestones() {
			note(r.Lifecycle, key)
		}
	}
	if key := strings.Join(path, "; "); len(r.Paths) < maxPaths && key != "" {
		if _, ok := r.Paths[key]; !ok {
			r.Paths[key], fresh = now, true
		}
	}
	r.Traces++
	if handled {
		r.HandledTraces++
	}
	if !fresh && time.Since(r.written) < 250*time.Millisecond {
		return
	}
	data, err := json.Marshal(r)
	if err == nil && os.WriteFile(r.path+".tmp", data, 0o644) == nil {
		_ = os.Rename(r.path+".tmp", r.path)
		r.written = time.Now()
	}
}

// A trace is encoded as records of a 2-byte big-endian length and a message.
func encodeTrace(messages ...[]byte) []byte {
	data := []byte{}
	for _, m := range messages {
		data = binary.BigEndian.AppendUint16(data, uint16(len(m)))
		data = append(data, m...)
	}
	return data
}

// decodeTrace accepts any bytes: a short last record is truncated.
func decodeTrace(data []byte) [][]byte {
	messages := [][]byte{}
	for len(data) >= 2 && len(messages) < stepLimit {
		n := min(int(binary.BigEndian.Uint16(data)), len(data)-2)
		if n > 0 {
			messages = append(messages, data[2:2+n])
		}
		data = data[2+n:]
	}
	return messages
}

// traceUE is the UE side of one trace: its context and uplink NAS COUNT.
type traceUE struct {
	ranUe *amf_context.RanUe
	count uint32
	sent  int
}

// packet protects plain with the AMF's current NAS context, if there is one.
func (u *traceUE) packet(plain []byte) ([]byte, error) {
	ue := u.ranUe.AmfUe
	if ue == nil || !ue.SecurityContextAvailable {
		return plain, nil
	}
	header := message.SecHdrTypeIntegrityProtectedAndCiphered
	if len(plain) >= 3 && plain[2] == byte(message.MsgTypeSecModeComplete) {
		header = message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx
		u.count = 0
	}
	enc, integrity := ue.KnasEnc, ue.KnasInt
	sc := message.NewSecCtx(message.UESide, message.Bearer3GPP,
		ie.AlgCiphering(ue.CipheringAlg), ie.AlgIntegrity(ue.IntegrityAlg), enc[:], integrity[:])
	sc.UplinkCount.Count = u.count
	u.count++
	packet := append([]byte{byte(message.Epd5GSMobilityMgmtMsg), byte(header),
		0, 0, 0, 0, sc.UplinkCount.SQN()}, plain...)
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

// step sends one message; ok is false once the AMF released the UE.
func (u *traceUE) step(tb testing.TB, plain []byte) (stepRecord, bool) {
	tb.Helper()
	if u.sent > 0 && released(u.ranUe) {
		return stepRecord{}, false
	}
	data, err := u.packet(plain)
	if err != nil {
		return stepRecord{}, false
	}
	procedure, initial := ngapMessage.ProcedureCodeUplinkNASTransport, false
	if u.sent == 0 {
		procedure, initial = ngapMessage.ProcedureCodeInitialUEMessage, true
	}
	u.sent++
	return observeStep(tb, u.ranUe, procedure, plain, data, initial), true
}

// runTrace executes the prefix, which must reach state, then the fuzzed trace
// in the same UE context. Only the fuzzed steps are returned and recorded.
func runTrace(tb testing.TB, prefix [][]byte, state fsm.StateType, data []byte) []stepRecord {
	tb.Helper()
	ranUe, _, cleanup := newUE(tb, "")
	defer cleanup()
	u := &traceUE{ranUe: ranUe}
	for _, plain := range prefix {
		u.step(tb, plain)
	}
	if len(prefix) > 0 && (ranUe.AmfUe == nil || !ranUe.AmfUe.State[access].Is(state)) {
		tb.Fatalf("harness prefix did not reach %s", state)
	}
	steps := []stepRecord{}
	for _, plain := range decodeTrace(data) {
		step, ok := u.step(tb, plain)
		if !ok {
			break
		}
		steps = append(steps, step)
	}
	if record != nil {
		record.add(steps)
	}
	return steps
}

type messagePool struct {
	registration, authentication, session [][]byte
	named                                 map[string][]byte
}

// pool holds the verified messages. Single-message targets and trace targets get
// the same ones, alone or in an order.
func pool(tb testing.TB) messagePool {
	tb.Helper()
	imeisv := new(ie.MobileId5GS)
	if err := imeisv.UnmarshalBinary([]byte{0x45, 0x73, 0x80, 0x61, 0x52, 0x18, 0x16, 0x15, 0xf1}); err != nil {
		tb.Fatalf("IMEISV: %v", err)
	}
	named := map[string][]byte{
		// Carries the 5GMM capability that initial registration requires.
		"registration": marshal(tb, &message.RegReq{
			RegType5GS:     &ie.RegType5GS{FOR_Pending: true, Value: ie.RegType_InitialReg},
			Ngksi:          &ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: ie.NASKeyNA},
			MobileId5GS:    identity(tb),
			Capability5GMM: &ie.Capability5GMM{Length: 1, S1Mode: true},
			UESecCapability: &ie.UESecCapability{
				Length: 2, EA05G: true, EA2_128_5G: true, IA2_128_5G: true,
			},
		}),
		"authResponse":         marshal(tb, &message.AuthRsp{AuthRspParam: &ie.AuthRspParam{Res: stubRes}}),
		"securityModeComplete": marshal(tb, &message.SecModeComplete{IMEISV: imeisv}),
		"securityModeReject": marshal(tb, &message.SecModeRej{
			Cause5GMM: &ie.Cause5GMM{Value: ie.Cause5GMM_SecModeRejected},
		}),
		"registrationComplete": marshal(tb, &message.RegComplete{}),
	}
	registration := registrationSeeds(tb)
	authentication := authenticationSeeds(tb)
	session := sessionSeeds(tb)
	named["deregistration"], named["authFailure"] = registration[1], authentication[2]
	named["status"] = authentication[3]
	named["release"], named["establish5"] = session[0], session[1]
	named["establish1"], named["sessionDeregistration"] = session[2], session[4]
	named["modify1"] = uplinkNASTransport(tb, 1, 0, modification)
	named["identityResponse"] = authentication[0]
	// Appended after sessionSeeds so that its indices stay as above.
	session = append(session, named["modify1"])
	return messagePool{
		registration: append(slices.Clone(registration), named["registration"]),
		authentication: append(slices.Clone(authentication), named["authResponse"],
			named["securityModeComplete"], named["securityModeReject"], named["registrationComplete"]),
		session: session,
		named:   named,
	}
}

func (p messagePool) trace(names ...string) []byte {
	messages := [][]byte{}
	for _, name := range names {
		messages = append(messages, p.named[name])
	}
	return encodeTrace(messages...)
}

type family struct {
	target   string
	prefix   []string
	state    fsm.StateType
	messages func(messagePool) [][]byte
	flows    [][]string
}

var registeredPrefix = []string{"registration", "authResponse", "securityModeComplete", "registrationComplete"}

// One target per GMM state the UE can be left in before fuzzing starts.
var families = []family{
	{
		target: "FuzzTraceRegistration", state: amf_context.Deregistered,
		messages: func(p messagePool) [][]byte { return p.registration },
		flows: [][]string{
			{"registration", "authResponse", "securityModeComplete", "registrationComplete"},
			{"registration", "authFailure"},
			{"registration", "authResponse", "securityModeReject"},
		},
	},
	{
		target: "FuzzTraceAuthentication",
		prefix: registeredPrefix[:1], state: amf_context.Authentication,
		messages: func(p messagePool) [][]byte { return p.authentication },
		flows: [][]string{
			{"authResponse", "securityModeComplete", "registrationComplete"},
			{"status", "authResponse"},
			{"authFailure", "authResponse"},
		},
	},
	{
		target: "FuzzTraceSession",
		prefix: registeredPrefix, state: amf_context.Registered,
		messages: func(p messagePool) [][]byte { return p.session },
		flows: [][]string{
			{"establish1", "release"},
			{"establish1", "establish1"},
			{"establish1", "modify1", "release"},
			{"establish5", "sessionDeregistration"},
		},
	},
	{
		target: "FuzzTraceSecurityMode",
		prefix: registeredPrefix[:2], state: amf_context.SecurityMode,
		messages: func(p messagePool) [][]byte {
			return [][]byte{p.named["securityModeComplete"], p.named["securityModeReject"], p.named["status"]}
		},
		flows: [][]string{
			{"securityModeComplete", "registrationComplete"},
			{"status", "securityModeComplete"},
		},
	},
	{
		target: "FuzzTraceContextSetup",
		prefix: registeredPrefix[:3], state: amf_context.ContextSetup,
		messages: func(p messagePool) [][]byte {
			return [][]byte{p.named["registrationComplete"], p.named["identityResponse"], p.named["status"]}
		},
		flows: [][]string{
			{"registrationComplete", "establish1"},
			{"identityResponse", "registrationComplete"},
		},
	},
}

func (f family) prefixMessages(p messagePool) [][]byte {
	messages := [][]byte{}
	for _, name := range f.prefix {
		messages = append(messages, p.named[name])
	}
	return messages
}

// seeds are every message alone, then the ordered flows.
func (f family) seeds(p messagePool) [][]byte {
	seeds := [][]byte{}
	for _, m := range f.messages(p) {
		seeds = append(seeds, encodeTrace(m))
	}
	for _, flow := range f.flows {
		seeds = append(seeds, p.trace(flow...))
	}
	return seeds
}

func traceSetup(tb testing.TB) {
	tb.Helper()
	extraNF = coreStubs
	setup(tb)
	advertiseSlice(ran)
	watchHandlers()
}

func fuzzTrace(f *testing.F, index int) {
	f.Helper()
	traceSetup(f)
	fam, p := families[index], pool(f)
	seeds := fam.seeds(p)
	if stepLimit == 1 {
		seeds = seeds[:len(fam.messages(p))]
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	prefix := fam.prefixMessages(p)
	// The prefix always runs in full; stepLimit bounds only the fuzzed part.
	f.Fuzz(func(t *testing.T, data []byte) { runTrace(t, prefix, fam.state, data) })
}

func FuzzTraceRegistration(f *testing.F)   { fuzzTrace(f, 0) }
func FuzzTraceAuthentication(f *testing.F) { fuzzTrace(f, 1) }
func FuzzTraceSession(f *testing.F)        { fuzzTrace(f, 2) }
func FuzzTraceSecurityMode(f *testing.F)   { fuzzTrace(f, 3) }
func FuzzTraceContextSetup(f *testing.F)   { fuzzTrace(f, 4) }

// familyDump is what experiment.py needs to know about one target.
type familyDump struct {
	State    string   `json:"state"`
	Messages []string `json:"messages"` // one-message traces
	Seeds    []string `json:"seeds"`    // one-message traces and ordered flows
	Prefix   []string `json:"prefix"`   // plain NAS messages
}

// TestDumpExperimentSeeds tells experiment.py what each target is seeded with.
func TestDumpExperimentSeeds(t *testing.T) {
	path := os.Getenv("WHITEBOX_SEED_DUMP")
	if path == "" {
		t.Skip("WHITEBOX_SEED_DUMP is not set")
	}
	p := pool(t)
	hexes := func(values [][]byte) []string {
		result := []string{}
		for _, v := range values {
			result = append(result, hex.EncodeToString(v))
		}
		return result
	}
	dump := map[string]familyDump{}
	for _, f := range families {
		seeds := f.seeds(p)
		state := f.state
		if state == "" {
			state = amf_context.Deregistered
		}
		dump[f.target] = familyDump{
			State: string(state), Messages: hexes(seeds[:len(f.messages(p))]),
			Seeds: hexes(seeds), Prefix: hexes(f.prefixMessages(p)),
		}
	}
	data, err := json.MarshalIndent(dump, "", "  ")
	if err == nil {
		err = os.WriteFile(path, data, 0o644)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// withCore enables the extra stubs for one test only, as the older tests expect
// the smaller core.
func withCore(t *testing.T) messagePool {
	t.Helper()
	setup(t)
	previous, supported := extraNF, ran.SupportedTAList
	traceSetup(t)
	t.Cleanup(func() { extraNF, ran.SupportedTAList = previous, supported })
	return pool(t)
}

func states(steps []stepRecord) []string {
	result := []string{}
	for _, step := range steps {
		result = append(result, step.To)
	}
	return result
}

// TestPrefixOnly runs one target's fixed prefix and nothing else, so that its
// coverage can be told apart from that of fuzzed messages.
func TestPrefixOnly(t *testing.T) {
	target := os.Getenv("WHITEBOX_PREFIX")
	if target == "" {
		t.Skip("WHITEBOX_PREFIX is not set")
	}
	p := withCore(t)
	for _, f := range families {
		if f.target == target {
			runTrace(t, f.prefixMessages(p), f.state, nil)
		}
	}
}

func TestTraceRegistersThroughRealAMFStates(t *testing.T) {
	p := withCore(t)
	steps := runTrace(t, nil, "",
		p.trace("registration", "authResponse", "securityModeComplete", "registrationComplete"))
	want := []string{"Authentication", "SecurityMode", "ContextSetup", "Registered"}
	if got := states(steps); !slices.Equal(got, want) {
		t.Fatalf("states %v, want %v (steps %+v)", got, want, steps)
	}
	for _, step := range steps {
		if !step.Handled {
			t.Errorf("no handler observed for %+v", step)
		}
	}
	ues := 0
	amf_context.GetSelf().UePool.Range(func(_, _ any) bool { ues++; return true })
	if ues != 0 {
		t.Errorf("trace left %d UEs", ues)
	}
}

func TestTraceWrongResponseIsRejectedByAMF(t *testing.T) {
	p := withCore(t)
	wrong := slices.Clone(p.named["authResponse"])
	wrong[len(wrong)-1] ^= 0xff
	steps := runTrace(t, [][]byte{p.named["registration"]}, amf_context.Authentication,
		encodeTrace(wrong, p.named["securityModeComplete"]))
	if got := states(steps); !slices.Equal(got, []string{"Released"}) {
		t.Fatalf("states %v, want the UE released and the trace stopped", got)
	}
}

func TestTraceMilestonesFollowOneUE(t *testing.T) {
	p := withCore(t)
	reached := []string{}
	for _, step := range runTrace(t, nil, "", p.trace("registration", "authResponse",
		"securityModeComplete", "registrationComplete", "establish1", "modify1", "release",
		"sessionDeregistration")) {
		reached = append(reached, step.milestones()...)
	}
	want := []string{"registration_requested", "authentication_started", "authentication_succeeded",
		"security_mode_completed", "registration_completed", "pdu_establishment_forwarded",
		"pdu_modification_forwarded", "pdu_release_forwarded", "deregistration",
		"pdu_release_forwarded"}
	if !slices.Equal(reached, want) {
		t.Fatalf("milestones %v, want %v", reached, want)
	}
}

func TestTraceStepLimitBoundsOnlyFuzzedMessages(t *testing.T) {
	p := withCore(t)
	previous := stepLimit
	stepLimit = 1
	defer func() { stepLimit = previous }()
	context := families[4]
	steps := runTrace(t, context.prefixMessages(p), context.state,
		p.trace("registrationComplete", "establish1"))
	if got := states(steps); !slices.Equal(got, []string{"Registered"}) {
		t.Fatalf("states %v, want only the first fuzzed message after the full prefix", got)
	}
}

func TestTracePDUSessionLifecycleIsObserved(t *testing.T) {
	p := withCore(t)
	session := families[2]
	steps := runTrace(t, session.prefixMessages(p), session.state,
		p.trace("establish1", "release", "sessionDeregistration"))
	if len(steps) != 3 {
		t.Fatalf("steps %+v", steps)
	}
	for i, want := range []string{
		"psi=1 none -0x67/PostSmContexts-> context",
		"psi=1 context -0x67/UpdateSmContext-> context",
	} {
		if !slices.Contains(steps[i].Sessions, want) {
			t.Errorf("step %d: sessions %q lack %q", i, steps[i].Sessions, want)
		}
	}
	if steps[2].From != "Registered" || !slices.Contains(steps[2].Operations, "SMF.ReleaseSmContext") {
		t.Errorf("deregistration did not release the session: %+v", steps[2])
	}
}

func TestTraceDecodingAcceptsAnyBytes(t *testing.T) {
	got := decodeTrace([]byte{0, 1, 7, 0, 0, 0xff, 0xff, 1, 2, 9})
	if len(got) != 2 || len(got[0]) != 1 || len(got[1]) != 3 {
		t.Fatalf("decoded %v", got)
	}
	if n := len(decodeTrace(encodeTrace(make([][]byte, 20)...))); n != 0 {
		t.Fatalf("empty records decoded to %d messages", n)
	}
}

// Every seed must run, since a failing seed would stop its target at once.
func TestTraceSeedsRunAndLeaveNoState(t *testing.T) {
	p := withCore(t)
	self := amf_context.GetSelf()
	for _, f := range families {
		for i, seed := range f.seeds(p) {
			runTrace(t, f.prefixMessages(p), f.state, seed)
			left := 0
			self.UePool.Range(func(_, _ any) bool { left++; return true })
			self.RanUePool.Range(func(_, _ any) bool { left++; return true })
			if left != 0 {
				t.Fatalf("%s seed %d left state behind", f.target, i)
			}
		}
	}
}
