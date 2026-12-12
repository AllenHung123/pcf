package processor

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi"
	multipart "github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	pcf_context "github.com/free5gc/pcf/internal/context"
	"github.com/free5gc/pcf/internal/sbi/consumer"
	"github.com/free5gc/pcf/internal/uepolicy"
	"github.com/free5gc/pcf/pkg/factory"
)

type deliveryTimer struct {
	callback func()
	stopped  atomic.Bool
	delay    time.Duration
}

func (t *deliveryTimer) Stop() bool { return !t.stopped.Swap(true) }

type deliveryClock struct {
	mu     sync.Mutex
	timers []*deliveryTimer
}

func (c *deliveryClock) after(d time.Duration, f func()) pcf_context.UEPolicyTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &deliveryTimer{callback: f, delay: d}
	c.timers = append(c.timers, t)
	return t
}

func (c *deliveryClock) last(t *testing.T) *deliveryTimer {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	require.NotEmpty(t, c.timers)
	return c.timers[len(c.timers)-1]
}
func (c *deliveryClock) count() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.timers) }

type policyAMF struct {
	server          *httptest.Server
	subscriptions   atomic.Int32
	transfers       atomic.Int32
	unsubscribes    atomic.Int32
	reject          atomic.Bool
	retrySeconds    atomic.Int32
	subscribeFail   atomic.Bool // N1N2MessageSubscribe answers 500 without an ID
	noErrInfo       atomic.Bool // 409 without the optional errInfo (no retryAfter at all)
	deleteStatus    atomic.Int32
	deleteEntered   chan struct{}
	deleteRelease   chan struct{}
	mu              sync.Mutex
	commands        [][]byte
	callback        string
	failureCallback string
}

func newPolicyAMF(t *testing.T) *policyAMF {
	t.Helper()
	m := &policyAMF{}
	m.deleteStatus.Store(204)
	m.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "/nf-instances"):
			fmt.Fprintf(w, `{"nfInstances":[{"nfInstanceId":"00000000-0000-4000-8000-000000000001","nfType":"AMF","nfStatus":"REGISTERED","nfServices":[{"serviceInstanceId":"comm","serviceName":"namf-comm","nfServiceStatus":"REGISTERED","scheme":"http","apiPrefix":%q}]}]}`, m.server.URL)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/subscriptions"):
			m.subscriptions.Add(1)
			if m.subscribeFail.Load() {
				w.WriteHeader(500)
				if _, err := io.WriteString(w, `{"status":500,"cause":"SYSTEM_FAILURE"}`); err != nil {
					t.Error(err)
				}
				return
			}
			var body models.Amf_Comm_UeN1N2InfoSubscriptionCreateData
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			if body.N1MessageClass != models.Amf_Comm_N1MessageClass_UPDP {
				t.Error("subscription is not UPDP")
			}
			m.mu.Lock()
			m.callback = body.N1NotifyCallbackUri
			m.mu.Unlock()
			w.Header().Set("Location", m.server.URL+r.URL.Path+"/sub-1")
			w.WriteHeader(201)
			io.WriteString(w, `{"n1n2NotifySubscriptionId":"sub-1"}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/n1-n2-messages"):
			m.transfers.Add(1)
			_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			var body models.N1N2MessageTransferRequestBody
			if err = multipart.Unmarshal(params["boundary"], raw, &body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			if body.JsonData == nil || body.BinaryDataN1Message == nil || body.JsonData.N1MessageContainer == nil {
				t.Error("missing N1 data")
				w.WriteHeader(400)
				return
			}
			if body.JsonData.N1MessageContainer.N1MessageContent.ContentId != body.BinaryDataN1Message.ContentID {
				t.Error("content ID mismatch")
			}
			m.mu.Lock()
			m.commands = append(m.commands, append([]byte(nil), body.BinaryDataN1Message.Content...))
			m.failureCallback = body.JsonData.N1n2FailureTxfNotifURI
			m.mu.Unlock()
			if m.reject.Load() && m.noErrInfo.Load() {
				w.WriteHeader(409)
				problem := `{"error":{"status":409,"cause":"TEMPORARY_REJECT_REGISTRATION_ONGOING"}}`
				if _, err := io.WriteString(w, problem); err != nil {
					t.Error(err)
				}
			} else if m.reject.Load() {
				w.WriteHeader(409)
				fmt.Fprintf(w, `{"error":{"status":409,"cause":"TEMPORARY_REJECT_REGISTRATION_ONGOING"},"errInfo":{"retryAfter":%d}}`, m.retrySeconds.Load())
			} else {
				w.Header().Set("Location", m.server.URL+"/messages/1")
				io.WriteString(w, `{"cause":"N1_N2_TRANSFER_INITIATED"}`)
			}
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/sub-1"):
			m.unsubscribes.Add(1)
			if m.deleteEntered != nil {
				m.deleteEntered <- struct{}{}
				<-m.deleteRelease
			}
			status := int(m.deleteStatus.Load())
			w.WriteHeader(status)
			if status != 204 {
				fmt.Fprintf(w, `{"status":%d,"cause":"TEST_FAILURE"}`, status)
			}
		default:
			t.Errorf("unexpected AMF request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	m.server.Config.Protocols = protocols
	m.server.Start()
	t.Cleanup(m.server.Close)
	return m
}

func deliveryFixture(t *testing.T) (*Processor, *pcf_context.UEPolicyAssociation, *policyAMF, *deliveryClock) {
	t.Helper()
	p, ctx := uePolicyProcessor(t)
	amf := newPolicyAMF(t)
	app := p.PCF.(*uePolicyTestPCF)
	ctx.NrfUri = amf.server.URL
	ssc := uint8(1)
	app.cfg.Configuration.URSP = &factory.URSPConfig{
		Source: "local", Enabled: true, PlmnID: factory.PLMNConfig{MCC: "001", MNC: "01"}, UPSC: 1, T3501: time.Minute,
		Rules: []factory.URSPRuleConfig{{
			TrafficDescriptor: factory.URSPTrafficDescriptorConfig{MatchAll: true},
			RouteSelectionDescriptors: []factory.RouteSelectionDescriptorConfig{
				{SSCMode: &ssc, PduSessionType: "IPV4"},
			},
		}},
	}
	var err error
	app.consumer, err = consumer.NewConsumer(app)
	require.NoError(t, err)
	a, response, problem := p.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.Empty(t, response.UePolicy)
	require.Zero(t, amf.subscriptions.Load(), "Create must not call AMF")
	clock := &deliveryClock{}
	a.SetTimerFactory(clock.after)
	t.Cleanup(func() { amf.deleteStatus.Store(204); p.DeleteUEPolicyAssociation(a.ID) })
	return p, a, amf, clock
}

func TestUEPolicyDeleteFlushesPendingUPSIs(t *testing.T) {
	p, a, _, _ := deliveryFixture(t)
	var writes atomic.Int32
	udr := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPatch, r.Method)
		require.Equal(t, "/nudr-dr/v2/policy-data/ues/"+a.Request.Supi+"/ue-policy-set", r.URL.Path)
		writes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	udr.Config.Protocols = new(http.Protocols)
	udr.Config.Protocols.SetUnencryptedHTTP2(true)
	udr.Start()
	defer udr.Close()
	a.SetUDRPolicySet(udr.URL, &models.Udr_DR_UePolicySet{})
	p.StartUEPolicyDelivery(a.ID)
	tx, _ := a.TransactionSnapshot()
	require.NotNil(t, tx)
	p.uePolicyConfig().Source = "udr"
	// A refresh may already hold deliveryMu while waiting on the UDR.
	a.LockDelivery()
	done := make(chan error, 1)
	go func() {
		done <- p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{tx.PTI, uepolicy.MessageTypeManageComplete})
	}()
	select {
	case err := <-done:
		a.UnlockDelivery()
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		a.UnlockDelivery()
		t.Fatal("N1 response blocked on delivery")
	}
	require.Zero(t, writes.Load())
	keys, _, queued := a.PendingUPSIs()
	require.True(t, queued)
	require.NotEmpty(t, keys)
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
	require.EqualValues(t, 1, writes.Load())
	_, _, pending := a.PendingUPSIs()
	require.False(t, pending)
}

func TestUEPolicyResultDoesNotRestoreUnreportedUPSI(t *testing.T) {
	p, a, _, _ := deliveryFixture(t)
	config := p.uePolicyConfig()
	command, err := uepolicy.EncodeManageCommand(0x80, *config)
	require.NoError(t, err)
	instructions, err := uepolicy.CommandInstructions(command)
	require.NoError(t, err)
	require.Len(t, instructions, 1)
	current := instructions[0].UPSI
	staleBytes, err := base64.StdEncoding.DecodeString(current)
	require.NoError(t, err)
	staleBytes[len(staleBytes)-1]++
	stale := base64.StdEncoding.EncodeToString(staleBytes)
	a.SetUDRPolicySet("", &models.Udr_DR_UePolicySet{Upsis: []string{current, stale}})
	config.Source = "udr"
	p.recordUEPolicyResult(a, &pcf_context.UEPolicyTransaction{Command: command},
		&uepolicy.Response{Type: uepolicy.MessageTypeManageComplete})
	keys, seq, pending := a.PendingUPSIs()
	require.True(t, pending)
	require.Equal(t, []string{current}, keys)
	a.ClearPendingUPSIs(seq)
}

func rejectFor(pti byte) []byte { return []byte{pti, 3, 0, 9, 1, 0, 0xf1, 0x10, 0, 1, 0, 1, 0x6f} }

func TestUEPolicyRegistrationDeferralReusesAssociationAndSubscription(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	amf.reject.Store(true)
	p.StartUEPolicyDelivery(a.ID)
	pending, attempts, detail := a.DeliveryState()
	require.True(t, pending, "a 409 without retryAfter is retried after the default interval")
	require.EqualValues(t, 1, attempts)
	require.Contains(t, detail, "REGISTRATION_ONGOING")
	require.Contains(t, detail, "no retryAfter")
	require.Equal(t, 1, clock.count(), "one deferred retry, no T3501 on rejected transport")
	require.Equal(t, factory.DefaultTemporaryRejectRetry, clock.last(t).delay)
	active, old := a.TransactionSnapshot()
	require.Nil(t, active)
	require.Equal(t, pcf_context.UEPolicyTransactionFailed, old.Status)
	same, _, problem := p.CreateUEPolicyAssociation(validUEPolicyRequest())
	require.Nil(t, problem)
	require.Same(t, a, same)
	amf.reject.Store(false)
	// A later AMF UE policy request starts a new bounded procedure.
	p.ResumeUEPolicyDelivery(a.ID, models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{UePolReq: "AQ=="})
	active, _ = a.TransactionSnapshot()
	require.NotNil(t, active)
	require.NotEqual(t, old.PTI, active.PTI)
	require.EqualValues(t, 1, amf.subscriptions.Load())
	require.EqualValues(t, 2, amf.transfers.Load())
	p.StartUEPolicyDelivery(a.ID)
	require.EqualValues(t, 2, amf.transfers.Load())
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{old.PTI, 2}))
	current, _ := a.TransactionSnapshot()
	require.Equal(t, active.PTI, current.PTI)
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{active.PTI, 2}))
	require.True(t, clock.last(t).stopped.Load())
	p.ResumeUEPolicyDelivery(a.ID, models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{UePolReq: "AQ=="})
	newActive, _ := a.TransactionSnapshot()
	require.NotNil(t, newActive)
	require.NotEqual(t, active.PTI, newActive.PTI)
	require.EqualValues(t, 3, amf.transfers.Load())
	require.EqualValues(t, 1, amf.subscriptions.Load())
	amf.mu.Lock()
	defer amf.mu.Unlock()
	require.Contains(t, amf.callback, "/"+a.ID+"/n1-message-notify")
	require.Contains(t, amf.failureCallback, fmt.Sprintf("transaction=%d", newActive.Generation))
}

func TestUEPolicyAMFRetryTimerIsBoundedAndCannotBeBypassed(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	amf.reject.Store(true)
	amf.retrySeconds.Store(7)
	p.StartUEPolicyDelivery(a.ID)
	first := clock.last(t)
	require.Equal(t, 7*time.Second, first.delay)
	p.StartUEPolicyDelivery(a.ID)
	require.EqualValues(t, 1, amf.transfers.Load())
	for i := 0; i < 4; i++ {
		clock.last(t).callback()
	}
	require.EqualValues(t, 5, amf.transfers.Load())
	first.callback()
	clock.last(t).callback()
	p.StartUEPolicyDelivery(a.ID)
	require.EqualValues(t, 5, amf.transfers.Load())
}

func TestUEPolicyDeleteCancelsDeferredRetry(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	amf.reject.Store(true)
	amf.retrySeconds.Store(7)
	p.StartUEPolicyDelivery(a.ID)
	timer := clock.last(t)
	require.False(t, timer.stopped.Load())
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
	require.True(t, timer.stopped.Load())

	// Simulate a callback that had already been queued when Stop returned.
	timer.callback()
	require.EqualValues(t, 1, amf.transfers.Load())
	active, _ := a.TransactionSnapshot()
	require.Nil(t, active)
}

func TestConcurrentUEPolicyDeleteDoesNotRecreateCleanup(t *testing.T) {
	p, a, amf, _ := deliveryFixture(t)
	p.StartUEPolicyDelivery(a.ID)
	amf.deleteEntered = make(chan struct{}, 1)
	amf.deleteRelease = make(chan struct{})
	results := make(chan *models.ProblemDetails, 2)
	go func() { results <- p.DeleteUEPolicyAssociation(a.ID) }()
	<-amf.deleteEntered
	go func() { results <- p.DeleteUEPolicyAssociation(a.ID) }()
	close(amf.deleteRelease)
	require.Nil(t, <-results)
	require.Nil(t, <-results)
	require.EqualValues(t, 1, amf.unsubscribes.Load())
	_, cleanup := p.Context().UEPolicyCleanup(a.ID)
	require.False(t, cleanup)
}

func TestUEPolicyCompletionRejectAndDeleteWinOverCapturedExpiry(t *testing.T) {
	for _, terminal := range []string{"complete", "reject", "delete"} {
		t.Run(terminal, func(t *testing.T) {
			p, a, amf, clock := deliveryFixture(t)
			p.StartUEPolicyDelivery(a.ID)
			tx, _ := a.TransactionSnapshot()
			timer := clock.last(t)
			command, retry, _ := a.ExpireT3501(tx.PTI, time.Minute)
			require.True(t, retry)
			switch terminal {
			case "complete":
				require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{tx.PTI, 2}))
			case "reject":
				require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", rejectFor(tx.PTI)))
			case "delete":
				require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
			}
			require.Nil(t, p.transferUEPolicyCommand(a, tx.PTI, command, *p.uePolicyConfig()))
			timer.callback()
			require.EqualValues(t, 1, amf.transfers.Load())
		})
	}
}

func TestUEPolicyT3501FourIdenticalRetransmissionsThenAbort(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	p.StartUEPolicyDelivery(a.ID)
	for i := 0; i < 5; i++ {
		clock.last(t).callback()
	}
	require.EqualValues(t, 5, amf.transfers.Load())
	active, last := a.TransactionSnapshot()
	require.Nil(t, active)
	require.Equal(t, pcf_context.UEPolicyTransactionTimedOut, last.Status)
	amf.mu.Lock()
	defer amf.mu.Unlock()
	for _, command := range amf.commands {
		require.Equal(t, amf.commands[0], command)
	}
}

func TestUEPolicyDeleteFailureRetainsCompensationWithoutLiveTransaction(t *testing.T) {
	for _, status := range []int32{404, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			p, a, amf, clock := deliveryFixture(t)
			p.StartUEPolicyDelivery(a.ID)
			timer := clock.last(t)
			amf.deleteStatus.Store(status)
			problem := p.DeleteUEPolicyAssociation(a.ID)
			_, live := p.Context().GetUEPolicyAssociation(a.ID)
			require.False(t, live)
			active, _ := a.TransactionSnapshot()
			require.Nil(t, active)
			_, pending := p.Context().UEPolicyCleanup(a.ID)
			if status == 404 {
				require.Nil(t, problem)
				require.False(t, pending)
			} else {
				require.Equal(t, "AMF_CLEANUP_PENDING", problem.Cause)
				require.True(t, pending)
				_, _, detail := a.DeliveryState()
				require.Contains(t, detail, "unsubscribe pending")
				// The pending compensation no longer blocks a new association.
				fresh, _, createProblem := p.CreateUEPolicyAssociation(validUEPolicyRequest())
				require.Nil(t, createProblem)
				require.NotEqual(t, a.ID, fresh.ID)
				_, pending = p.Context().UEPolicyCleanup(a.ID)
				require.True(t, pending, "the old compensation stays addressable by its ID")
				t.Cleanup(func() { _ = p.DeleteUEPolicyAssociation(fresh.ID) })
				amf.deleteStatus.Store(204)
				require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
				_, pending = p.Context().UEPolicyCleanup(a.ID)
				require.False(t, pending)
			}
			timer.callback()
			require.EqualValues(t, 1, amf.transfers.Load())
			require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
		})
	}
}

func TestUEPolicyRejectValidationDoesNotMutateTransaction(t *testing.T) {
	p, a, _, _ := deliveryFixture(t)
	p.StartUEPolicyDelivery(a.ID)
	tx, _ := a.TransactionSnapshot()
	for _, tc := range []struct {
		name   string
		change func([]byte) []byte
	}{
		{"PLMN", func(b []byte) []byte { b[5] = 0x10; return b }},
		{"UPSC", func(b []byte) []byte { b[9] = 2; return b }},
		{"order", func(b []byte) []byte { b[11] = 2; return b }},
		{"zero order", func(b []byte) []byte { b[11] = 0; return b }},
		{"empty", func(b []byte) []byte { return []byte{b[0], 3, 0, 0} }},
		{"duplicate", func(b []byte) []byte { b[3] = 14; b[4] = 2; return append(b, b[8:]...) }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Error(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", tc.change(rejectFor(tx.PTI))))
			active, _ := a.TransactionSnapshot()
			require.Equal(t, tx.PTI, active.PTI)
		})
	}
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "wrong-sub", rejectFor(tx.PTI)))
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{tx.PTI + 1, 2}))
	active, _ := a.TransactionSnapshot()
	require.Equal(t, tx.PTI, active.PTI)
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", rejectFor(tx.PTI)))
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{tx.PTI, 2}))
	active, last := a.TransactionSnapshot()
	require.Nil(t, active)
	require.Equal(t, pcf_context.UEPolicyTransactionRejected, last.Status)
}

func TestUEPolicyStaleFailureAndAssociationGeneration(t *testing.T) {
	p, a, amf, _ := deliveryFixture(t)
	p.StartUEPolicyDelivery(a.ID)
	tx, _ := a.TransactionSnapshot()
	notification := models.Amf_Comm_N1N2MsgTxfrFailureNotification{N1n2MsgDataUri: amf.server.URL + "/messages/1", Cause: "UE_NOT_RESPONDING"}
	p.HandleUEPolicyTransferFailure(a.ID, tx.Generation+1, notification)
	p.handleT3501Expiry(a.ID, a.Generation+1, tx.PTI, *p.uePolicyConfig())
	require.EqualValues(t, 1, amf.transfers.Load())
	active, _ := a.TransactionSnapshot()
	require.NotNil(t, active)
	require.NoError(t, p.HandleUEPolicyN1Response(a.ID, "sub-1", []byte{tx.PTI, uepolicy.MessageTypeManageComplete}))
	newer, err := a.BeginTransaction([]uint16{1}, func(pti byte) ([]byte, error) { return uepolicy.EncodeManageCommand(pti, *p.uePolicyConfig()) })
	require.NoError(t, err)
	a.SetTransferURI(newer.PTI, notification.N1n2MsgDataUri)
	p.HandleUEPolicyTransferFailure(a.ID, tx.Generation, notification)
	active, _ = a.TransactionSnapshot()
	require.Equal(t, newer.PTI, active.PTI)
	notification.N1n2MsgDataUri = ""
	p.HandleUEPolicyTransferFailure(a.ID, newer.Generation, notification)
	active, _ = a.TransactionSnapshot()
	require.NotNil(t, active)
}

func TestUEPolicyDisconnectStopsT3501AndDeleteRemovesAssociation(t *testing.T) {
	p, a, amf, clock := deliveryFixture(t)
	p.StartUEPolicyDelivery(a.ID)
	tx, _ := a.TransactionSnapshot()
	require.NotNil(t, tx)
	uri := amf.server.URL + "/messages/1"
	if tx.TransferURI != "" {
		uri = tx.TransferURI
	}
	timer := clock.last(t)
	p.HandleUEPolicyTransferFailure(a.ID, tx.Generation,
		models.Amf_Comm_N1N2MsgTxfrFailureNotification{
			N1n2MsgDataUri: uri,
			Cause:          models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING,
		})
	require.True(t, timer.stopped.Load())
	active, last := a.TransactionSnapshot()
	require.Nil(t, active)
	require.Equal(t, pcf_context.UEPolicyTransactionFailed, last.Status)
	timer.callback() // callback already queued when the AMF reported failure
	require.EqualValues(t, 1, amf.transfers.Load())
	require.Nil(t, p.DeleteUEPolicyAssociation(a.ID))
	_, live := p.Context().GetUEPolicyAssociation(a.ID)
	require.False(t, live)
	require.EqualValues(t, 1, amf.unsubscribes.Load())
}

func TestUEPolicyNegotiatedConnectivityTriggerResumesDeferredDelivery(t *testing.T) {
	p, unused, amf, clock := deliveryFixture(t)
	require.Nil(t, p.DeleteUEPolicyAssociation(unused.ID))

	features, err := openapi.NewSupportedFeature("4")
	require.NoError(t, err)
	p.Context().PcfSuppFeats[models.Nrf_NFMgmt_ServiceName_NPCF_UE_POLICY_CONTROL] = features
	request := validUEPolicyRequest()
	request.SuppFeat = "4"
	a, response, problem := p.CreateUEPolicyAssociation(request)
	require.Nil(t, problem)
	require.Equal(t, []models.Pcf_UEPolCtrl_RequestTrigger{
		models.Pcf_UEPolCtrl_RequestTrigger_CON_STATE_CH,
	}, response.Triggers)
	a.SetTimerFactory(clock.after)
	t.Cleanup(func() { _ = p.DeleteUEPolicyAssociation(a.ID) })

	amf.reject.Store(true)
	p.StartUEPolicyDelivery(a.ID)
	update := models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest{
		Triggers:     []models.Pcf_UEPolCtrl_RequestTrigger{models.Pcf_UEPolCtrl_RequestTrigger_CON_STATE_CH},
		ConnectState: models.Amf_EvtExpos_CmState_IDLE,
	}
	_, problem = p.UpdateUEPolicyAssociation(a.ID, update)
	require.Nil(t, problem)
	p.ResumeUEPolicyDelivery(a.ID, update)
	require.EqualValues(t, 1, amf.transfers.Load())

	amf.reject.Store(false)
	update.ConnectState = models.Amf_EvtExpos_CmState_CONNECTED
	_, problem = p.UpdateUEPolicyAssociation(a.ID, update)
	require.Nil(t, problem)
	p.ResumeUEPolicyDelivery(a.ID, update)
	require.EqualValues(t, 2, amf.transfers.Load())
	p.ResumeUEPolicyDelivery(a.ID, update)
	require.EqualValues(t, 2, amf.transfers.Load())
	require.EqualValues(t, 1, amf.subscriptions.Load())
}
