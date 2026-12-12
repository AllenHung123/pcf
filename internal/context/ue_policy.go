package context

import (
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/free5gc/openapi/models"
)

var ErrNoUEPolicyPTI = errors.New("no PTI is available in this association")

// PTI range of PCF-initiated UE policy delivery procedures. TS 24.501
// V17.15.0 D.1.2: "When the UE initiates a procedure, the UE shall use a PTI
// value in range between 01H and 77H. When the PCF initiates a procedure, the
// PCF shall use a PTI value in range between 80H and FEH."
const (
	UEPolicyPTIFirst byte = 0x80
	UEPolicyPTILast  byte = 0xFE
)

// UEPolicyTimer permits deterministic expiry tests without sleeping.
type UEPolicyTimer interface{ Stop() bool }
type UEPolicyTimerFactory func(time.Duration, func()) UEPolicyTimer

type UEPolicyTransactionStatus string

const (
	UEPolicyTransactionPending  UEPolicyTransactionStatus = "PENDING"
	UEPolicyTransactionComplete UEPolicyTransactionStatus = "COMPLETE"
	UEPolicyTransactionRejected UEPolicyTransactionStatus = "REJECTED"
	UEPolicyTransactionFailed   UEPolicyTransactionStatus = "FAILED"
	UEPolicyTransactionTimedOut UEPolicyTransactionStatus = "TIMED_OUT"
)

// UEPolicyTransaction contains the state that must remain at the PCF while an
// Annex D command is in flight. Transport acceptance and UE policy success are
// deliberately represented separately.
type UEPolicyTransaction struct {
	PTI             byte
	UPSCs           []uint16
	Command         []byte
	RetryCount      uint8
	Status          UEPolicyTransactionStatus
	TransferURI     string
	LastError       string
	StartedAt       time.Time
	UpdatedAt       time.Time
	T3501           UEPolicyTimer
	Generation      uint64
	TimerGeneration uint64
	AssociationGen  uint64
	FailedResults   []UEPolicyInstructionResult
}

type UEPolicyInstructionResult struct {
	UPSC                   uint16
	FailedInstructionOrder uint16
	Cause                  byte
}

// UEPolicyAssociation is a dedicated UE policy context. It is not stored in a
// UE's AMPolicyData or SmPolicyData maps.
type UEPolicyAssociation struct {
	mu sync.RWMutex
	// sendMu linearizes a transport dispatch against terminal transitions.
	sendMu                sync.Mutex
	deliveryMu            sync.Mutex
	deleted               bool
	transactionGeneration uint64
	timerFactory          UEPolicyTimerFactory
	nextPTI               byte
	usedPTI               map[byte]bool
	subscriptionUncertain bool
	deliveryError         string
	deliveryPending       bool
	deliveryAttempts      uint8
	deliveryTimer         UEPolicyTimer
	deliveryGeneration    uint64

	ID               string
	Generation       uint64
	Request          models.Pcf_UEPolCtrl_PolicyAssociationRequest
	SuppFeat         string
	Triggers         []models.Pcf_UEPolCtrl_RequestTrigger
	Pras             map[string]models.PresenceInfo
	SubscriptionURI  string
	SubscriptionID   string
	AMFURI           string
	CreatedAt        time.Time
	UpdatedAt        time.Time
	Transaction      *UEPolicyTransaction
	LastTransaction  *UEPolicyTransaction
	UDRPolicySet     *models.Udr_DR_UePolicySet
	UDRURI           string
	UEStateKnown     bool
	UEUPSIs          map[string]bool
	ForceUPSIs       map[string]bool
	pendingUPSIs     []string
	pendingUPSISeq   uint64
	pendingUPSIWrite bool
	ptiCooldown      map[byte]time.Time
}

func (a *UEPolicyAssociation) SetUDRPolicySet(uri string, set *models.Udr_DR_UePolicySet) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.UDRURI = uri
	a.UDRPolicySet = set
}

func (a *UEPolicyAssociation) GetUDRPolicySet() *models.Udr_DR_UePolicySet {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.UDRPolicySet
}

// UpdateUDRURI changes the endpoint independently of in-flight policy sections.
func (a *UEPolicyAssociation) UpdateUDRURI(previous, uri string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.deleted && a.UDRURI == previous {
		a.UDRURI = uri
	}
}

func (a *UEPolicyAssociation) GetUDRURI() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.UDRURI
}

func (a *UEPolicyAssociation) SetUEUPSIs(upsis map[string]bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.UEUPSIs = make(map[string]bool, len(upsis))
	for key, present := range upsis {
		if present {
			a.UEUPSIs[key] = true
		}
	}
	a.UEStateKnown = true
}

func (a *UEPolicyAssociation) GetUEUPSIs() (map[string]bool, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	snapshot := make(map[string]bool, len(a.UEUPSIs))
	for key, present := range a.UEUPSIs {
		snapshot[key] = present
	}
	return snapshot, a.UEStateKnown
}

func (a *UEPolicyAssociation) MarkForceUPSIs(keys []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ForceUPSIs == nil {
		a.ForceUPSIs = make(map[string]bool)
	}
	for _, key := range keys {
		a.ForceUPSIs[key] = true
	}
}

func (a *UEPolicyAssociation) GetForceUPSIs() map[string]bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	snapshot := make(map[string]bool, len(a.ForceUPSIs))
	for key, value := range a.ForceUPSIs {
		snapshot[key] = value
	}
	return snapshot
}

func (a *UEPolicyAssociation) ClearForceUPSIs(keys []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, key := range keys {
		delete(a.ForceUPSIs, key)
	}
}

func (a *UEPolicyAssociation) SetPendingUPSIs(upsis []string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pendingUPSISeq++
	a.pendingUPSIs = append([]string(nil), upsis...)
	a.pendingUPSIWrite = true
	return a.pendingUPSISeq
}

func (a *UEPolicyAssociation) PendingUPSIs() ([]string, uint64, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]string(nil), a.pendingUPSIs...), a.pendingUPSISeq, a.pendingUPSIWrite
}

func (a *UEPolicyAssociation) ClearPendingUPSIs(seq uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pendingUPSISeq == seq {
		a.pendingUPSIWrite = false
		a.pendingUPSIs = nil
	}
}

func (a *UEPolicyAssociation) SetAMFSubscription(amfURI, location, id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.AMFURI = amfURI
	a.SubscriptionURI = location
	a.SubscriptionID = id
	if id != "" {
		// A known subscription ID resolves an earlier unknown outcome.
		a.subscriptionUncertain = false
	}
	a.UpdatedAt = time.Now()
}

func (a *UEPolicyAssociation) SUPI() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.Request.Supi
}

func (a *UEPolicyAssociation) AMFSubscription() (amfURI, id, supi, servingNFID string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.AMFURI, a.SubscriptionID, a.Request.Supi, a.Request.ServingNfId
}

func (a *UEPolicyAssociation) MatchesSubscription(id string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return !a.deleted && id != "" && id == a.SubscriptionID
}

// FindUEPolicyAssociation uses the same subscriber and serving domain as Create.
func (c *PCFContext) FindUEPolicyAssociation(
	req models.Pcf_UEPolCtrl_PolicyAssociationRequest,
) *UEPolicyAssociation {
	var existing *UEPolicyAssociation
	c.UEPolicyAssociationPool.Range(func(_, value any) bool {
		candidate := value.(*UEPolicyAssociation)
		stored := candidate.PolicyAssociation().Request
		if stored.Supi == req.Supi && reflect.DeepEqual(stored.ServingPlmn, req.ServingPlmn) {
			existing = candidate
			return false
		}
		return true
	})
	return existing
}

func (c *PCFContext) NewUEPolicyAssociation(
	req models.Pcf_UEPolCtrl_PolicyAssociationRequest,
	suppFeat string,
) *UEPolicyAssociation {
	c.uePolicyAssociationMu.Lock()
	defer c.uePolicyAssociationMu.Unlock()
	// An association belongs to a SUPI and serving PLMN/SNPN. Concurrent
	// 3GPP and non-3GPP access to the same PLMN uses the same AMF and
	// association; different PLMNs can have separate associations.
	// Only a live association of the same domain is reused. A deleted one that
	// still waits for AMF unsubscribe compensation (UEPolicyCleanupPool) does
	// not block a new association: the compensation stays addressable by its
	// own ID, and notifications for its subscription reach a removed ID and
	// are acknowledged as stale.
	existing := c.FindUEPolicyAssociation(req)
	if existing != nil {
		return existing
	}
	now := time.Now()
	association := &UEPolicyAssociation{
		ID:          uuid.NewString(),
		Generation:  c.uePolicyGeneration.Add(1),
		Request:     req,
		SuppFeat:    suppFeat,
		CreatedAt:   now,
		UpdatedAt:   now,
		ptiCooldown: make(map[byte]time.Time),
		nextPTI:     UEPolicyPTIFirst,
		usedPTI:     make(map[byte]bool),
	}
	c.UEPolicyAssociationPool.Store(association.ID, association)
	return association
}

func (a *UEPolicyAssociation) MatchesRequest(req models.Pcf_UEPolCtrl_PolicyAssociationRequest) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	stored := a.Request
	// The generated Rel-17 model has one accessType field. TS 29.525 allows
	// the same AMF to establish one association for both accesses; compare
	// the remaining request fields and let MergeAccessType record both.
	stored.AccessType, req.AccessType = "", ""
	stored.UePolReq, req.UePolReq = "", ""
	stored.RatType, req.RatType = "", ""
	stored.UserLoc, req.UserLoc = nil, nil
	stored.TimeZone, req.TimeZone = "", ""
	return reflect.DeepEqual(stored, req)
}

func (a *UEPolicyAssociation) MergeAccessType(access models.AccessType) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.deleted && a.Request.AccessType != access {
		a.Request.AccessType = "" // both or unknown in the Rel-17 model
	}
}

func (a *UEPolicyAssociation) IsDeleted() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.deleted
}

// BeginTransaction allocates a non-zero PTI and stores the complete command
// before it can be sent. This makes a fast UE response safe to correlate.
func (a *UEPolicyAssociation) BeginTransaction(
	upscs []uint16,
	buildCommand func(pti byte) ([]byte, error),
) (*UEPolicyTransaction, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deleted {
		return nil, fmt.Errorf("association is deleted")
	}
	if a.Transaction != nil && a.Transaction.Status == UEPolicyTransactionPending {
		return nil, fmt.Errorf("a UE policy transaction is already in progress")
	}
	now := time.Now()
	// PTI is the only wire correlation within an association. Never reuse it
	// in that association; a recreated association has a distinct callback ID.
	// Allocation cycles through 80H-FEH (TS 24.501 D.1.2) and skips used values,
	// so an association can run at most 127 procedures.
	var pti byte
	for i := 0; i <= int(UEPolicyPTILast-UEPolicyPTIFirst); i++ {
		pti = a.nextPTI
		if pti < UEPolicyPTIFirst || pti > UEPolicyPTILast {
			pti = UEPolicyPTIFirst
		}
		a.nextPTI = pti + 1
		if !a.usedPTI[pti] {
			break
		}
		pti = 0
	}
	if pti == 0 {
		return nil, ErrNoUEPolicyPTI
	}
	command, err := buildCommand(pti)
	if err != nil {
		return nil, err
	}
	a.usedPTI[pti] = true
	a.transactionGeneration++
	transaction := &UEPolicyTransaction{
		Generation: a.transactionGeneration,
		PTI:        pti, UPSCs: append([]uint16(nil), upscs...), Command: append([]byte(nil), command...),
		Status: UEPolicyTransactionPending, StartedAt: now, UpdatedAt: now, AssociationGen: a.Generation,
	}
	a.Transaction = transaction
	return cloneTransaction(transaction), nil
}

func (a *UEPolicyAssociation) ArmT3501(pti byte, duration time.Duration, onExpiry func()) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deleted || a.Transaction == nil || a.Transaction.PTI != pti || a.Transaction.Status != UEPolicyTransactionPending {
		return false
	}
	if a.Transaction.T3501 != nil {
		a.Transaction.T3501.Stop()
	}
	a.Transaction.TimerGeneration++
	txGen, timerGen := a.Transaction.Generation, a.Transaction.TimerGeneration
	a.Transaction.T3501 = a.afterFunc(duration, func() {
		a.mu.Lock()
		t := a.Transaction
		valid := !a.deleted && t != nil && t.Generation == txGen && t.TimerGeneration == timerGen
		if valid {
			t.TimerGeneration++
		} // consume this callback only once
		a.mu.Unlock()
		if valid {
			onExpiry()
		}
	})
	return true
}

// ExpireT3501 returns the exact command snapshot to retransmit on expiries
// one through four. The fifth expiry aborts the procedure and releases the PTI
// into a cooldown period.
func (a *UEPolicyAssociation) ExpireT3501(pti byte, cooldown time.Duration) (
	command []byte, retransmit, aborted bool,
) {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	transaction := a.Transaction
	if a.deleted || transaction == nil || transaction.PTI != pti || transaction.Status != UEPolicyTransactionPending {
		return nil, false, false
	}
	if transaction.T3501 != nil {
		transaction.T3501.Stop()
	}
	transaction.TimerGeneration++
	transaction.T3501 = nil
	if transaction.RetryCount < 4 {
		transaction.RetryCount++
		transaction.UpdatedAt = time.Now()
		return append([]byte(nil), transaction.Command...), true, false
	}
	transaction.Status = UEPolicyTransactionTimedOut
	transaction.UpdatedAt = time.Now()
	a.ptiCooldown[pti] = time.Now().Add(cooldown)
	a.LastTransaction = cloneTransaction(transaction)
	a.Transaction = nil
	return nil, false, true
}

func (a *UEPolicyAssociation) SetTransferURI(pti byte, uri string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deleted || a.Transaction == nil || a.Transaction.PTI != pti || a.Transaction.Status != UEPolicyTransactionPending {
		return false
	}
	a.Transaction.TransferURI = uri
	a.Transaction.UpdatedAt = time.Now()
	return true
}

func (a *UEPolicyAssociation) FinishTransaction(
	pti byte,
	status UEPolicyTransactionStatus,
	failed []UEPolicyInstructionResult,
	detail string,
	cooldown time.Duration,
) bool {
	return a.FinishTransactionWithResult(pti, status, failed, detail, cooldown, nil)
}

// FinishTransactionWithResult keeps StopDelivery from returning before the
// winning response publishes its pending UPSIs. record must not perform I/O
// or acquire deliveryMu, which Delete holds while waiting for sendMu.
func (a *UEPolicyAssociation) FinishTransactionWithResult(
	pti byte, status UEPolicyTransactionStatus, failed []UEPolicyInstructionResult,
	detail string, cooldown time.Duration, record func(),
) bool {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if !a.finishTransaction(pti, status, failed, detail, cooldown) {
		return false
	}
	if record != nil {
		record()
	}
	return true
}

func (a *UEPolicyAssociation) finishTransaction(pti byte, status UEPolicyTransactionStatus,
	failed []UEPolicyInstructionResult, detail string, cooldown time.Duration) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	transaction := a.Transaction
	if a.deleted || transaction == nil || transaction.PTI != pti || transaction.Status != UEPolicyTransactionPending {
		return false
	}
	if transaction.T3501 != nil {
		transaction.T3501.Stop()
		transaction.T3501 = nil
	}
	transaction.Status = status
	transaction.FailedResults = append([]UEPolicyInstructionResult(nil), failed...)
	transaction.LastError = detail
	transaction.UpdatedAt = time.Now()
	a.ptiCooldown[pti] = time.Now().Add(cooldown)
	a.LastTransaction = cloneTransaction(transaction)
	a.Transaction = nil
	return true
}

func (a *UEPolicyAssociation) TransactionSnapshot() (*UEPolicyTransaction, *UEPolicyTransaction) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return cloneTransaction(a.Transaction), cloneTransaction(a.LastTransaction)
}

func cloneTransaction(transaction *UEPolicyTransaction) *UEPolicyTransaction {
	if transaction == nil {
		return nil
	}
	clone := *transaction
	clone.Command = append([]byte(nil), transaction.Command...)
	clone.UPSCs = append([]uint16(nil), transaction.UPSCs...)
	clone.FailedResults = append([]UEPolicyInstructionResult(nil), transaction.FailedResults...)
	clone.T3501 = nil
	return &clone
}

func (c *PCFContext) GetUEPolicyAssociation(id string) (*UEPolicyAssociation, bool) {
	value, ok := c.UEPolicyAssociationPool.Load(id)
	if !ok {
		return nil, false
	}
	association, ok := value.(*UEPolicyAssociation)
	return association, ok
}

func (c *PCFContext) DeleteUEPolicyAssociation(id string) bool {
	c.uePolicyAssociationMu.Lock()
	value, ok := c.UEPolicyAssociationPool.LoadAndDelete(id)
	association, isAssociation := value.(*UEPolicyAssociation)
	if ok && isAssociation {
		association.markDeleted()
	}
	c.uePolicyAssociationMu.Unlock()
	if !ok {
		return false
	}
	if isAssociation {
		// May wait for an in-flight Namf transfer; see RetireUEPolicyAssociation.
		association.StopDelivery()
	}
	return true
}

func (a *UEPolicyAssociation) PolicyAssociation() models.Pcf_UEPolCtrl_PolicyAssociation {
	a.mu.RLock()
	defer a.mu.RUnlock()
	request := a.Request
	return models.Pcf_UEPolCtrl_PolicyAssociation{
		Request:  &request,
		Triggers: append([]models.Pcf_UEPolCtrl_RequestTrigger(nil), a.Triggers...),
		Pras:     clonePresenceInfo(a.Pras),
		SuppFeat: a.SuppFeat,
	}
}

func (a *UEPolicyAssociation) IsRoaming() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.Request.HPcfId != ""
}

func (a *UEPolicyAssociation) ApplyUpdate(update models.Pcf_UEPolCtrl_PolicyAssociationUpdateRequest) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deleted {
		return false
	}
	if update.NotificationUri != "" {
		a.Request.NotificationUri = update.NotificationUri
	}
	if update.AltNotifIpv4Addrs != nil {
		a.Request.AltNotifIpv4Addrs = append([]string(nil), update.AltNotifIpv4Addrs...)
	}
	if update.AltNotifIpv6Addrs != nil {
		a.Request.AltNotifIpv6Addrs = append([]string(nil), update.AltNotifIpv6Addrs...)
	}
	if update.AltNotifFqdns != nil {
		a.Request.AltNotifFqdns = append([]string(nil), update.AltNotifFqdns...)
	}
	if update.UserLoc != nil {
		a.Request.UserLoc = update.UserLoc
	}
	if update.Guami != nil {
		a.Request.Guami = update.Guami
	}
	if update.ServingNfId != "" {
		a.Request.ServingNfId = update.ServingNfId
	}
	if update.PlmnId != nil {
		a.Request.ServingPlmn = update.PlmnId
	}
	if update.GroupIds != nil {
		a.Request.GroupIds = append([]string(nil), update.GroupIds...)
	}
	if update.ProSeCapab != nil {
		a.Request.ProSeCapab = append([]models.Pcf_UEPolCtrl_ProSeCapability(nil), update.ProSeCapab...)
	}
	if update.UePolReq != "" {
		a.Request.UePolReq = update.UePolReq
	}
	// update.Triggers reports observed events. It must not overwrite the
	// triggers requested by the PCF in the association response.
	if update.PraStatuses != nil {
		a.Pras = clonePresenceInfo(update.PraStatuses)
	}
	a.UpdatedAt = time.Now()
	return true
}

func (a *UEPolicyAssociation) RequestConnectivityUpdates() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, trigger := range a.Triggers {
		if trigger == models.Pcf_UEPolCtrl_RequestTrigger_CON_STATE_CH {
			return
		}
	}
	a.Triggers = append(a.Triggers, models.Pcf_UEPolCtrl_RequestTrigger_CON_STATE_CH)
}

func (a *UEPolicyAssociation) HasConnectivityTrigger() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, trigger := range a.Triggers {
		if trigger == models.Pcf_UEPolCtrl_RequestTrigger_CON_STATE_CH {
			return true
		}
	}
	return false
}

func clonePresenceInfo(in map[string]models.PresenceInfo) map[string]models.PresenceInfo {
	if in == nil {
		return nil
	}
	out := make(map[string]models.PresenceInfo, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

// LockDelivery serializes discovery/subscription and compensating cleanup.
func (a *UEPolicyAssociation) LockDelivery()   { a.deliveryMu.Lock() }
func (a *UEPolicyAssociation) UnlockDelivery() { a.deliveryMu.Unlock() }

// Dispatch checks validity again after an expiry has released its snapshot.
// Finish and Delete wait for already-dispatched (bounded) HTTP operations;
// once a terminal transition returns no later dispatch can start.
func (a *UEPolicyAssociation) Dispatch(pti byte, send func()) bool {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	a.mu.RLock()
	valid := !a.deleted && a.Transaction != nil && a.Transaction.PTI == pti && a.Transaction.Status == UEPolicyTransactionPending
	a.mu.RUnlock()
	if !valid {
		return false
	}
	send()
	return true
}

func (a *UEPolicyAssociation) StopDelivery() {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.deleted = true
	a.deliveryGeneration++
	a.deliveryPending = false
	if a.deliveryTimer != nil {
		a.deliveryTimer.Stop()
		a.deliveryTimer = nil
	}
	if a.Transaction != nil {
		if a.Transaction.T3501 != nil {
			a.Transaction.T3501.Stop()
		}
		a.Transaction.Status = UEPolicyTransactionFailed
		a.Transaction.LastError = "association deleted"
		a.LastTransaction = cloneTransaction(a.Transaction)
		a.Transaction = nil
	}
}

func (a *UEPolicyAssociation) afterFunc(d time.Duration, f func()) UEPolicyTimer {
	if a.timerFactory != nil {
		return a.timerFactory(d, f)
	}
	return time.AfterFunc(d, f)
}

// SetTimerFactory must be called before starting delivery.
func (a *UEPolicyAssociation) SetTimerFactory(f UEPolicyTimerFactory) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.timerFactory = f
}

func (a *UEPolicyAssociation) DeliveryState() (pending bool, attempts uint8, detail string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.deliveryPending, a.deliveryAttempts, a.deliveryError
}

func (a *UEPolicyAssociation) SetDeliveryError(detail string, pending bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.deliveryError = detail
	a.deliveryPending = pending && !a.deleted
}

// QueueDelivery starts a new delivery procedure only when no transaction is
// active. A UE policy request resets the bounded attempt counter; connectivity
// recovery continues the already pending procedure without resetting it.
func (a *UEPolicyAssociation) QueueDelivery(newProcedure bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deleted || a.Transaction != nil {
		return false
	}
	if newProcedure {
		a.deliveryAttempts = 0
		if a.deliveryTimer != nil {
			a.deliveryTimer.Stop()
			a.deliveryTimer = nil
		}
	}
	a.deliveryPending = true
	return true
}

// ClaimDelivery is called with deliveryMu held. Only a queued or deferred
// delivery may be retried, at most five attempts per procedure.
func (a *UEPolicyAssociation) ClaimDelivery() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deleted || a.deliveryTimer != nil || a.deliveryAttempts >= 5 || (a.deliveryAttempts > 0 && !a.deliveryPending) {
		return false
	}
	a.deliveryAttempts++
	a.deliveryPending = false
	a.deliveryGeneration++
	if a.deliveryTimer != nil {
		a.deliveryTimer.Stop()
		a.deliveryTimer = nil
	}
	return true
}

// ScheduleDelivery arms a deferred delivery attempt. It reports whether a
// retry was actually scheduled (false once five attempts were used).
func (a *UEPolicyAssociation) ScheduleDelivery(delay time.Duration, retry func()) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.deleted || !a.deliveryPending || a.deliveryAttempts >= 5 || delay <= 0 {
		return false
	}
	a.deliveryGeneration++
	gen := a.deliveryGeneration
	a.deliveryTimer = a.afterFunc(delay, func() {
		a.mu.Lock()
		valid := !a.deleted && a.deliveryPending && a.deliveryGeneration == gen
		if valid {
			a.deliveryGeneration++
			a.deliveryTimer = nil
		}
		a.mu.Unlock()
		if valid {
			retry()
		}
	})
	return true
}

// Retire removes the live association first, but keeps compensation metadata
// separately until unsubscribe succeeds (or confirms the resource is absent).
//
// The context-wide lock only covers the pool move and the deleted mark, which
// already stops every later Dispatch, timer callback and transition.
// StopDelivery then waits (sendMu) for a transfer that is already in flight,
// e.g. a T3501 retransmission bounded by the 10 s Namf timeout; that wait must
// not hold the context-wide lock, or Create and Delete of every other SUPI
// would stall behind one slow AMF call.
func (c *PCFContext) RetireUEPolicyAssociation(a *UEPolicyAssociation) {
	c.uePolicyAssociationMu.Lock()
	a.markDeleted()
	c.UEPolicyCleanupPool.Store(a.ID, a)
	c.UEPolicyAssociationPool.Delete(a.ID)
	c.uePolicyAssociationMu.Unlock()
	a.StopDelivery()
}

// markDeleted needs only a.mu, which is never held across a network call.
func (a *UEPolicyAssociation) markDeleted() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.deleted = true
}
func (c *PCFContext) UEPolicyCleanup(id string) (*UEPolicyAssociation, bool) {
	value, ok := c.UEPolicyCleanupPool.Load(id)
	if !ok {
		return nil, false
	}
	a, ok := value.(*UEPolicyAssociation)
	return a, ok
}

// StopUEPolicyDelivery invalidates all live and compensating UE policy work.
// StopDelivery is idempotent, so an association present in either pool is safe.
func (c *PCFContext) StopUEPolicyDelivery() {
	c.UEPolicyAssociationPool.Range(func(_, value any) bool {
		if association, ok := value.(*UEPolicyAssociation); ok {
			association.StopDelivery()
		}
		return true
	})
	c.UEPolicyCleanupPool.Range(func(_, value any) bool {
		if association, ok := value.(*UEPolicyAssociation); ok {
			association.StopDelivery()
		}
		return true
	})
}

// FinishTransferFailure also works if the notification arrived before the
// transfer response: wait for the dispatch to publish its resource URI first.
func (a *UEPolicyAssociation) FinishTransferFailure(generation uint64, uri, detail string, cooldown time.Duration) bool {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	active, _ := a.TransactionSnapshot()
	if active == nil || active.Generation != generation || uri == "" ||
		(active.TransferURI != "" && active.TransferURI != uri) {
		return false
	}
	return a.finishTransaction(active.PTI, UEPolicyTransactionFailed, nil, detail, cooldown)
}

func (a *UEPolicyAssociation) SetSubscriptionUncertain() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.subscriptionUncertain = true
}
func (a *UEPolicyAssociation) SubscriptionUncertain() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.subscriptionUncertain
}
