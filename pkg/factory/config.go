/*
 * PCF Configuration Factory
 */

package factory

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/google/uuid"

	"github.com/free5gc/pcf/internal/logger"
	"github.com/free5gc/util/nfheartbeat"
)

const (
	PcfTimeFormatLayout          = "2006-01-02 15:04:05"
	PcfDefaultTLSKeyLogPath      = "./log/pcfsslkey.log"
	PcfDefaultCertPemPath        = "./cert/pcf.pem"
	PcfDefaultPrivateKeyPath     = "./cert/pcf.key"
	PcfDefaultConfigPath         = "./config/pcfcfg.yaml"
	PcfDefaultNfInstanceIdEnvVar = "PCF_NF_INSTANCE_ID"
	PcfSbiDefaultIPv4            = "127.0.0.7"
	PcfSbiDefaultPort            = 8000
	PcfSbiDefaultScheme          = "https"
	PcfMetricsDefaultEnabled     = false
	PcfMetricsDefaultPort        = 9091
	PcfMetricsDefaultScheme      = "https"
	PcfMetricsDefaultNamespace   = "free5gc"
	PcfDefaultNrfUri             = "https://127.0.0.10:8000"
	PcfPolicyAuthResUriPrefix    = "/npcf-policyauthorization/v1"
	PcfAMpolicyCtlResUriPrefix   = "/npcf-am-policy-control/v1"
	PcfCallbackResUriPrefix      = "/npcf-callback/v1"
	PcfSMpolicyCtlResUriPrefix   = "/npcf-smpolicycontrol/v1"
	PcfBdtPolicyCtlResUriPrefix  = "/npcf-bdtpolicycontrol/v1"
	PcfOamResUriPrefix           = "/npcf-oam/v1"
	PcfUePolicyCtlResUriPrefix   = "/npcf-ue-policy-control/v1/"
)

type Config struct {
	Info          *Info          `yaml:"info" valid:"required"`
	Configuration *Configuration `yaml:"configuration" valid:"required"`
	Logger        *Logger        `yaml:"logger" valid:"required"`
	sync.RWMutex
}

func (c *Config) Validate() (bool, error) {
	govalidator.TagMap["scheme"] = func(str string) bool {
		return str == "https" || str == "http"
	}

	if configuration := c.Configuration; configuration != nil {
		if result, err := configuration.validate(); err != nil {
			return result, err
		}
	}

	result, err := govalidator.ValidateStruct(c)
	return result, appendInvalid(err)
}

type Info struct {
	Version     string `yaml:"version,omitempty" valid:"required,in(1.0.2)"`
	Description string `yaml:"description,omitempty" valid:"type(string)"`
}

type Configuration struct {
	ReadIdleTimeout *time.Duration `yaml:"readIdleTimeout,omitempty" valid:"optional"`
	PingTimeout     *time.Duration `yaml:"pingTimeout,omitempty" valid:"optional"`
	IdleTimeout     *time.Duration `yaml:"idleTimeout,omitempty" valid:"optional"`
	PcfName         string         `yaml:"pcfName,omitempty" valid:"required, type(string)"`
	NfInstanceId    string         `yaml:"nfInstanceId,omitempty" valid:"optional,uuidv4"`
	Sbi             *Sbi           `yaml:"sbi,omitempty" valid:"required"`
	Metrics         *Metrics       `yaml:"metrics,omitempty" valid:"optional"`
	TimeFormat      string         `yaml:"timeFormat,omitempty" valid:"required"`
	DefaultBdtRefId string         `yaml:"defaultBdtRefId,omitempty" valid:"required, type(string)"`
	NrfUri          string         `yaml:"nrfUri,omitempty" valid:"required, url"`
	NrfCertPem      string         `yaml:"nrfCertPem,omitempty" valid:"optional"`
	Bsf             *Bsf           `yaml:"bsf,omitempty" valid:"optional"`
	ServiceList     []Service      `yaml:"serviceList,omitempty" valid:"required"`
	Mongodb         *Mongodb       `yaml:"mongodb" valid:"required"`
	Locality        string         `yaml:"locality,omitempty" valid:"-"`
	URSP            *URSPConfig    `yaml:"ursp,omitempty" valid:"-"`
	// NfHeartBeatTimer is the fallback heartbeat interval in seconds, from 1 to
	// 3600 as the NRF accepts. The interval the NRF assigns always wins.
	NfHeartBeatTimer int32 `yaml:"nfHeartBeatTimer,omitempty" valid:"optional,range(1|3600)"`
}

type Logger struct {
	Enable       bool   `yaml:"enable" valid:"type(bool)"`
	Level        string `yaml:"level" valid:"required,in(trace|debug|info|warn|error|fatal|panic)"`
	ReportCaller bool   `yaml:"reportCaller" valid:"type(bool)"`
}

type Bsf struct {
	Enable bool `yaml:"enable" valid:"type(bool)"`
}

func (c *Configuration) validate() (bool, error) {
	if c.NfInstanceId == "" {
		c.NfInstanceId = uuid.New().String()
	}

	if c.Sbi != nil {
		if _, err := c.Sbi.validate(); err != nil {
			return false, err
		}
	}

	if c.Metrics != nil {
		if _, err := c.Metrics.validate(); err != nil {
			return false, err
		}

		if c.Sbi != nil && c.Metrics.Port == c.Sbi.Port && c.Sbi.BindingIPv4 == c.Metrics.BindingIPv4 {
			var errs govalidator.Errors
			err := fmt.Errorf("sbi and metrics bindings IPv4: %s and port: %d cannot be the same, "+
				"please provide at least another port for the metrics", c.Sbi.BindingIPv4, c.Sbi.Port)
			errs = append(errs, err)
			return false, error(errs)
		}
	}

	if result := govalidator.IsTime(c.TimeFormat, PcfTimeFormatLayout); !result {
		err := fmt.Errorf("invalid TimeFormat: %s, should be in 2019-01-02 15:04:05 format", c.TimeFormat)
		return false, err
	}

	if c.ServiceList != nil {
		var errs govalidator.Errors
		for _, v := range c.ServiceList {
			if _, err := v.validate(); err != nil {
				errs = append(errs, err)
			}
		}
		if len(errs) > 0 {
			return false, error(errs)
		}
	}

	if c.Mongodb != nil {
		if _, err := c.Mongodb.validate(); err != nil {
			return false, err
		}
	}

	if c.URSP != nil {
		if err := c.URSP.Validate(); err != nil {
			return false, err
		}
	}

	if _, err := govalidator.ValidateStruct(c); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

// URSPConfig is the deliberately small, fixed-policy subset supported by the
// first UE policy control implementation. New traffic and route components
// must be added explicitly; unsupported input is never widened to match-all.
type URSPConfig struct {
	Enabled bool `yaml:"enabled"`
	// Source overrides the default inferred from Rules.
	Source string        `yaml:"source,omitempty"`
	PlmnID PLMNConfig    `yaml:"plmnId"`
	UPSC   uint16        `yaml:"upsc"`
	T3501  time.Duration `yaml:"t3501,omitempty"`
	// RefreshInterval controls UDR polling for live UE policy associations.
	// Zero uses DefaultURSPRefreshInterval.
	RefreshInterval time.Duration    `yaml:"refreshInterval,omitempty"`
	Rules           []URSPRuleConfig `yaml:"rules"`
	Fallback        *URSPFallback    `yaml:"fallback,omitempty"`
	// TemporaryRejectRetry is the delay before the PCF retries an
	// N1N2MessageTransfer that the AMF rejected with a temporary 409 cause
	// but without errInfo.retryAfter. Zero means DefaultTemporaryRejectRetry.
	TemporaryRejectRetry time.Duration `yaml:"temporaryRejectRetry,omitempty"`
}

const DefaultT3501 = 30 * time.Second

const DefaultURSPRefreshInterval = 30 * time.Second

func (c *URSPConfig) RefreshIntervalDuration() time.Duration {
	if c == nil || c.RefreshInterval == 0 {
		return DefaultURSPRefreshInterval
	}
	return c.RefreshInterval
}

// DefaultTemporaryRejectRetry is the local retry interval used when an AMF
// rejects a transfer as temporary (e.g. TEMPORARY_REJECT_REGISTRATION_ONGOING)
// without a retryAfter value (TS 29.518 6.1.6.2.32: retryAfter is optional).
const DefaultTemporaryRejectRetry = 2 * time.Second

func (c *URSPConfig) T3501Duration() time.Duration {
	if c == nil || c.T3501 == 0 {
		return DefaultT3501
	}
	return c.T3501
}

func (c *URSPConfig) TemporaryRejectRetryDuration() time.Duration {
	if c == nil || c.TemporaryRejectRetry <= 0 {
		return DefaultTemporaryRejectRetry
	}
	return c.TemporaryRejectRetry
}

type PLMNConfig struct {
	MCC string `yaml:"mcc"`
	MNC string `yaml:"mnc"`
}

type URSPRuleConfig struct {
	Precedence                uint8                            `yaml:"precedence"`
	TrafficDescriptor         URSPTrafficDescriptorConfig      `yaml:"trafficDescriptor"`
	RouteSelectionDescriptors []RouteSelectionDescriptorConfig `yaml:"routeSelectionDescriptors"`
}

type URSPTrafficDescriptorConfig struct {
	MatchAll             bool             `yaml:"matchAll"`
	DestinationIPv4      string           `yaml:"destinationIPv4,omitempty"`
	Protocol             string           `yaml:"protocol,omitempty"`
	DestinationPort      *uint16          `yaml:"destinationPort,omitempty"`
	DestinationPortRange *PortRangeConfig `yaml:"destinationPortRange,omitempty"`
}

type PortRangeConfig struct {
	Low  uint16 `yaml:"low"`
	High uint16 `yaml:"high"`
}

type RouteSelectionDescriptorConfig struct {
	Precedence     uint8         `yaml:"precedence"`
	SSCMode        *uint8        `yaml:"sscMode,omitempty"`
	SNSSAI         *SNSSAIConfig `yaml:"snssai,omitempty"`
	DNN            string        `yaml:"dnn,omitempty"`
	PduSessionType string        `yaml:"pduSessionType,omitempty"`
}

type SNSSAIConfig struct {
	SST uint8  `yaml:"sst"`
	SD  string `yaml:"sd,omitempty"`
}

var (
	plmnDigits = regexp.MustCompile(`^[0-9]+$`)
	sdHex      = regexp.MustCompile(`^[0-9A-Fa-f]{6}$`)
	dnnLabel   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// URSPFallback applies only to known subscribers without a UE policy document.
type URSPFallback struct {
	UPSC  uint16           `yaml:"upsc"`
	Rules []URSPRuleConfig `yaml:"rules"`
}

// UsesLocalRules preserves legacy configurations that specified rules before
// source was introduced. An explicit source always takes precedence.
func (c *URSPConfig) UsesLocalRules() bool {
	return c.Source == "local" || (c.Source == "" && len(c.Rules) > 0)
}

func (c *URSPConfig) Validate() error {
	if c == nil || !c.Enabled {
		return nil
	}
	if len(c.PlmnID.MCC) != 3 || !plmnDigits.MatchString(c.PlmnID.MCC) {
		return fmt.Errorf("invalid URSP PLMN MCC %q: expected three digits", c.PlmnID.MCC)
	}
	if (len(c.PlmnID.MNC) != 2 && len(c.PlmnID.MNC) != 3) || !plmnDigits.MatchString(c.PlmnID.MNC) {
		return fmt.Errorf("invalid URSP PLMN MNC %q: expected two or three digits", c.PlmnID.MNC)
	}
	if c.Source != "" && c.Source != "udr" && c.Source != "local" {
		return fmt.Errorf("invalid URSP source %q: expected udr or local", c.Source)
	}
	if !c.UsesLocalRules() {
		if len(c.Rules) != 0 || c.UPSC != 0 {
			return fmt.Errorf("URSP rules and UPSC must be stored in UDR when source is udr")
		}
	} else if len(c.Rules) == 0 {
		return fmt.Errorf("local URSP source requires rules")
	}
	if f := c.Fallback; f != nil {
		if c.UsesLocalRules() {
			return fmt.Errorf("URSP fallback requires UDR mode")
		}
		local := URSPConfig{Enabled: true, Source: "local", PlmnID: c.PlmnID, UPSC: f.UPSC, Rules: f.Rules}
		if err := local.Validate(); err != nil {
			return fmt.Errorf("invalid URSP fallback: %w", err)
		}
	}
	if c.T3501 < 0 {
		return fmt.Errorf("URSP T3501 must be positive")
	}
	if c.RefreshInterval < 0 {
		return fmt.Errorf("URSP refreshInterval must be positive")
	}
	if c.TemporaryRejectRetry < 0 {
		return fmt.Errorf("URSP temporaryRejectRetry must be positive")
	}
	if !c.UsesLocalRules() {
		return nil
	}

	rulePrecedence := make(map[uint8]struct{}, len(c.Rules))
	matchAllCount := 0
	matchAllPrecedence := uint8(0)
	for i, rule := range c.Rules {
		if _, exists := rulePrecedence[rule.Precedence]; exists {
			return fmt.Errorf("duplicate URSP rule precedence %d", rule.Precedence)
		}
		rulePrecedence[rule.Precedence] = struct{}{}
		if err := rule.TrafficDescriptor.validate(); err != nil {
			return fmt.Errorf("URSP rule %d traffic descriptor: %w", i, err)
		}
		if rule.TrafficDescriptor.MatchAll {
			matchAllCount++
			matchAllPrecedence = rule.Precedence
			if matchAllCount > 1 {
				return fmt.Errorf("URSP contains more than one match-all traffic descriptor")
			}
		}
		if len(rule.RouteSelectionDescriptors) == 0 {
			return fmt.Errorf("URSP rule %d has no route selection descriptor", i)
		}

		rsdPrecedence := make(map[uint8]struct{}, len(rule.RouteSelectionDescriptors))
		for j, rsd := range rule.RouteSelectionDescriptors {
			if _, exists := rsdPrecedence[rsd.Precedence]; exists {
				return fmt.Errorf("URSP rule %d has duplicate route selection precedence %d", i, rsd.Precedence)
			}
			rsdPrecedence[rsd.Precedence] = struct{}{}
			if err := rsd.validate(); err != nil {
				return fmt.Errorf("URSP rule %d route selection descriptor %d: %w", i, j, err)
			}
		}
	}
	if matchAllCount == 1 {
		for i, rule := range c.Rules {
			if !rule.TrafficDescriptor.MatchAll && rule.Precedence >= matchAllPrecedence {
				return fmt.Errorf("URSP match-all rule precedence %d must be lower priority than rule %d precedence %d",
					matchAllPrecedence, i, rule.Precedence)
			}
		}
	}
	return nil
}

func (t URSPTrafficDescriptorConfig) validate() error {
	hasIPv4 := t.DestinationIPv4 != ""
	hasProtocol := t.Protocol != ""
	hasPort := t.DestinationPort != nil
	hasPortRange := t.DestinationPortRange != nil
	hasIPDescriptor := hasIPv4 || hasProtocol || hasPort || hasPortRange

	if t.MatchAll {
		if hasIPDescriptor {
			return fmt.Errorf("match-all cannot be combined with IP, protocol, or port components")
		}
		return nil
	}
	if !hasIPDescriptor {
		return fmt.Errorf("no supported traffic descriptor component is configured")
	}
	if hasIPv4 {
		ip, network, err := net.ParseCIDR(t.DestinationIPv4)
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("invalid destination IPv4 prefix %q", t.DestinationIPv4)
		}
		// TS 24.526 Table 5.2.1 encodes a four octet address and a four octet
		// mask. An IPv4-mapped IPv6 prefix such as ::ffff:192.0.2.0/120 also
		// has an IPv4 address but a 16 octet mask, so only a.b.c.d/n is valid.
		if len(network.Mask) != net.IPv4len {
			return fmt.Errorf("destination IPv4 prefix %q must be written as a.b.c.d/n, "+
				"not as an IPv4-mapped IPv6 prefix", t.DestinationIPv4)
		}
		if !ip.Equal(network.IP) {
			return fmt.Errorf("destination IPv4 prefix %q has host bits set", t.DestinationIPv4)
		}
	}
	if hasProtocol {
		switch strings.ToUpper(t.Protocol) {
		case "TCP", "UDP":
		default:
			return fmt.Errorf("unsupported protocol %q: only TCP and UDP are supported", t.Protocol)
		}
	}
	if hasPort && hasPortRange {
		return fmt.Errorf("destinationPort and destinationPortRange are mutually exclusive")
	}
	if hasPort && *t.DestinationPort == 0 {
		return fmt.Errorf("destination port must be between 1 and 65535")
	}
	if hasPortRange {
		if t.DestinationPortRange.Low == 0 || t.DestinationPortRange.High == 0 {
			return fmt.Errorf("destination port range limits must be between 1 and 65535")
		}
		if t.DestinationPortRange.Low >= t.DestinationPortRange.High {
			return fmt.Errorf("destination port range low limit must be less than high limit")
		}
	}
	return nil
}

func (r RouteSelectionDescriptorConfig) validate() error {
	if r.SSCMode == nil && r.SNSSAI == nil && r.DNN == "" && r.PduSessionType == "" {
		return fmt.Errorf("at least one component is required")
	}
	if r.SSCMode != nil && (*r.SSCMode < 1 || *r.SSCMode > 3) {
		return fmt.Errorf("SSC mode must be 1, 2, or 3")
	}
	if r.SNSSAI != nil && r.SNSSAI.SD != "" && !sdHex.MatchString(r.SNSSAI.SD) {
		return fmt.Errorf("S-NSSAI SD %q must contain six hexadecimal digits", r.SNSSAI.SD)
	}
	if r.DNN != "" {
		if len(r.DNN) > 100 {
			return fmt.Errorf("DNN exceeds 100 octets")
		}
		for _, label := range strings.Split(r.DNN, ".") {
			if !dnnLabel.MatchString(label) {
				return fmt.Errorf("invalid DNN %q", r.DNN)
			}
		}
	}
	switch strings.ToUpper(r.PduSessionType) {
	case "", "IPV4", "IPV6", "IPV4V6", "UNSTRUCTURED", "ETHERNET":
	default:
		return fmt.Errorf("unsupported PDU session type %q", r.PduSessionType)
	}
	return nil
}

type Service struct {
	ServiceName string `yaml:"serviceName" valid:"required, service"`
	SuppFeat    string `yaml:"suppFeat,omitempty" valid:"-"`
}

func (s *Service) validate() (bool, error) {
	govalidator.TagMap["service"] = govalidator.Validator(func(str string) bool {
		switch str {
		case "npcf-am-policy-control":
		case "npcf-smpolicycontrol":
		case "npcf-bdtpolicycontrol":
		case "npcf-policyauthorization":
		case "npcf-eventexposure":
		case "npcf-ue-policy-control":
		case "npcf-callback":
		default:
			return false
		}
		return true
	})

	switch s.ServiceName {
	case "npcf-smpolicycontrol":
		if sf, e := strconv.ParseUint(s.SuppFeat, 16, 40); e != nil {
			err := fmt.Errorf("invalid SuppFeat: %s, range of the value should be 0~3fff", s.SuppFeat)
			return false, err
		} else {
			if sf2, e := strconv.ParseUint("3fff", 16, 20); e == nil {
				if sf > sf2 {
					err := fmt.Errorf("invalid SuppFeat: %s, range of the value should be 0~3fff", s.SuppFeat)
					return false, err
				}
			}
		}
	case "npcf-policyauthorization":
		if s.SuppFeat != "0" && s.SuppFeat != "1" && s.SuppFeat != "2" && s.SuppFeat != "3" {
			err := fmt.Errorf("invalid SuppFeat: %s, range of the value should be 0~3", s.SuppFeat)
			return false, err
		}
	}

	if _, err := govalidator.ValidateStruct(s); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

// GetNfHeartBeatTimer returns the fallback heartbeat interval in seconds.
func (c *Config) GetNfHeartBeatTimer() int32 {
	c.RLock()
	defer c.RUnlock()

	if c.Configuration != nil && c.Configuration.NfHeartBeatTimer > 0 {
		return c.Configuration.NfHeartBeatTimer
	}
	return nfheartbeat.DefaultTimer
}

func (c *Config) GetNfInstanceId() string {
	c.RLock()
	defer c.RUnlock()

	var nfInstanceId string

	logger.CfgLog.Debugf("Fetching nfInstanceId from env var \"%s\"", PcfDefaultNfInstanceIdEnvVar)

	if nfInstanceId = os.Getenv(PcfDefaultNfInstanceIdEnvVar); nfInstanceId == "" {
		logger.CfgLog.Debugf("No value found for \"%s\" env, fallback on config nfInstanceId : %s",
			PcfDefaultNfInstanceIdEnvVar, c.Configuration.NfInstanceId)
		return c.Configuration.NfInstanceId
	}

	if err := uuid.Validate(nfInstanceId); err != nil {
		logger.CfgLog.Errorf("Env var \"%s\" is not a valid uuid, "+
			"fallback on configuration nfInstanceId : %s", PcfDefaultNfInstanceIdEnvVar, c.Configuration.NfInstanceId)
		return c.Configuration.NfInstanceId
	}

	logger.CfgLog.Debugf("nfInstanceId from %s : %s", PcfDefaultNfInstanceIdEnvVar, nfInstanceId)

	return nfInstanceId
}

type Sbi struct {
	Scheme       string `yaml:"scheme" valid:"required,scheme"`
	RegisterIPv4 string `yaml:"registerIPv4,omitempty" valid:"required,host"` // IP that is registered at NRF.
	// IPv6Addr  string `yaml:"ipv6Addr,omitempty"`
	BindingIPv4 string `yaml:"bindingIPv4,omitempty" valid:"required,host"` // IP used to run the server in the node.
	Port        int    `yaml:"port,omitempty" valid:"required,port"`
	Tls         *Tls   `yaml:"tls,omitempty" valid:"optional"`
}

func (s *Sbi) validate() (bool, error) {
	if tls := s.Tls; tls != nil {
		if result, err := tls.validate(); err != nil {
			return result, err
		}
	}

	if _, err := govalidator.ValidateStruct(s); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

type Tls struct {
	Verify bool   `yaml:"verify,omitempty" valid:"type(bool)"`
	Pem    string `yaml:"pem,omitempty" valid:"type(string),minstringlength(1),required"`
	Key    string `yaml:"key,omitempty" valid:"type(string),minstringlength(1),required"`
}

func (t *Tls) validate() (bool, error) {
	result, err := govalidator.ValidateStruct(t)
	return result, err
}

type Metrics struct {
	Enable      bool   `yaml:"enable" valid:"optional"`
	Scheme      string `yaml:"scheme" valid:"required,scheme"`
	BindingIPv4 string `yaml:"bindingIPv4,omitempty" valid:"required,host"` // IP used to run the server in the node.
	Port        int    `yaml:"port,omitempty" valid:"optional,port"`
	Tls         *Tls   `yaml:"tls,omitempty" valid:"optional"`
	Namespace   string `yaml:"namespace" valid:"optional"`
}

// This function is the mirror of the SBI one, I decided not to factor the code as it could in the future diverge.
// And it will reduce the cognitive overload when reading the function by not hiding the logic elsewhere.
func (m *Metrics) validate() (bool, error) {
	var errs govalidator.Errors

	if tls := m.Tls; tls != nil {
		if _, err := tls.validate(); err != nil {
			errs = append(errs, err)
		}
	}

	if _, err := govalidator.ValidateStruct(m); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return false, error(errs)
	}
	return true, nil
}

type Mongodb struct {
	Name string `yaml:"name" valid:"required, type(string)"`
	Url  string `yaml:"url" valid:"required"`
}

func (m *Mongodb) validate() (bool, error) {
	pattern := `[-a-zA-Z0-9@:%._\+~#=]{1,256}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)`
	if result := govalidator.StringMatches(m.Url, pattern); !result {
		err := fmt.Errorf("invalid Url: %s", m.Url)
		return false, err
	}
	if _, err := govalidator.ValidateStruct(m); err != nil {
		return false, appendInvalid(err)
	}

	return true, nil
}

func appendInvalid(err error) error {
	var errs govalidator.Errors

	if err == nil {
		return nil
	}

	es := err.(govalidator.Errors).Errors()
	for _, e := range es {
		errs = append(errs, fmt.Errorf("invalid %w", e))
	}

	return error(errs)
}

func (c *Config) GetSbiBindingIP() string {
	c.RLock()
	defer c.RUnlock()
	bindIP := "0.0.0.0"
	if c.Configuration == nil || c.Configuration.Sbi == nil {
		return bindIP
	}
	if c.Configuration.Sbi.BindingIPv4 != "" {
		if bindIP = os.Getenv(c.Configuration.Sbi.BindingIPv4); bindIP != "" {
			logger.CfgLog.Infof("Parsing ServerIPv4 [%s] from ENV Variable", bindIP)
		} else {
			bindIP = c.Configuration.Sbi.BindingIPv4
		}
	}
	return bindIP
}

func (c *Config) GetSbiPort() int {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.Port != 0 {
		return c.Configuration.Sbi.Port
	}
	return PcfSbiDefaultPort
}

func (c *Config) GetSbiBindingAddr() string {
	c.RLock()
	defer c.RUnlock()
	return c.GetSbiBindingIP() + ":" + strconv.Itoa(c.GetSbiPort())
}

func (c *Config) GetSbiScheme() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Sbi != nil && c.Configuration.Sbi.Scheme != "" {
		return c.Configuration.Sbi.Scheme
	}
	return PcfSbiDefaultScheme
}

func (c *Config) GetCertPemPath() string {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.Sbi.Tls.Pem
}

func (c *Config) GetCertKeyPath() string {
	c.RLock()
	defer c.RUnlock()
	return c.Configuration.Sbi.Tls.Key
}

func (c *Config) GetVersion() string {
	c.RLock()
	defer c.RUnlock()

	if c.Info.Version != "" {
		return c.Info.Version
	}
	return ""
}

func (c *Config) SetLogEnable(enable bool) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Enable: enable,
			Level:  "info",
		}
	} else {
		c.Logger.Enable = enable
	}
}

func (c *Config) SetLogLevel(level string) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level: level,
		}
	} else {
		c.Logger.Level = level
	}
}

func (c *Config) SetLogReportCaller(reportCaller bool) {
	c.Lock()
	defer c.Unlock()

	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		c.Logger = &Logger{
			Level:        "info",
			ReportCaller: reportCaller,
		}
	} else {
		c.Logger.ReportCaller = reportCaller
	}
}

func (c *Config) GetLogEnable() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return false
	}
	return c.Logger.Enable
}

func (c *Config) GetLogLevel() string {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return "info"
	}
	return c.Logger.Level
}

func (c *Config) GetLogReportCaller() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Logger == nil {
		logger.CfgLog.Warnf("Logger should not be nil")
		return false
	}
	return c.Logger.ReportCaller
}

func (c *Config) AreMetricsEnabled() bool {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil {
		return c.Configuration.Metrics.Enable
	}
	return PcfMetricsDefaultEnabled
}

func (c *Config) GetMetricsScheme() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Scheme != "" {
		return c.Configuration.Metrics.Scheme
	}
	return PcfMetricsDefaultScheme
}

func (c *Config) GetMetricsPort() int {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration != nil && c.Configuration.Metrics != nil && c.Configuration.Metrics.Port != 0 {
		return c.Configuration.Metrics.Port
	}
	return PcfMetricsDefaultPort
}

func (c *Config) GetMetricsBindingIP() string {
	c.RLock()
	defer c.RUnlock()
	bindIP := "0.0.0.0"

	if c.Configuration == nil || c.Configuration.Metrics == nil {
		return bindIP
	}

	if c.Configuration.Metrics.BindingIPv4 != "" {
		if bindIP = os.Getenv(c.Configuration.Metrics.BindingIPv4); bindIP != "" {
			logger.CfgLog.Infof("Parsing ServerIPv4 [%s] from ENV Variable", bindIP)
		} else {
			bindIP = c.Configuration.Metrics.BindingIPv4
		}
	}
	return bindIP
}

func (c *Config) GetMetricsBindingAddr() string {
	c.RLock()
	defer c.RUnlock()
	return c.GetMetricsBindingIP() + ":" + strconv.Itoa(c.GetMetricsPort())
}

func (c *Config) GetMetricsCertPemPath() string {
	// We can see if there is a benefit to factor this tls key/pem with the sbi ones
	c.RLock()
	defer c.RUnlock()

	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Tls != nil {
		return c.Configuration.Metrics.Tls.Pem
	}
	return ""
}

func (c *Config) GetMetricsCertKeyPath() string {
	c.RLock()
	defer c.RUnlock()

	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Tls != nil {
		return c.Configuration.Metrics.Tls.Key
	}
	return ""
}

func (c *Config) GetMetricsNamespace() string {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration.Metrics != nil && c.Configuration.Metrics.Namespace != "" {
		return c.Configuration.Metrics.Namespace
	}
	return PcfMetricsDefaultNamespace
}

// GetIdleTimeout returns the HTTP server idle timeout. Omitted values preserve
// the previous 1ms timeout; an explicit zero disables the timeout.
func (c *Config) GetIdleTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.IdleTimeout == nil {
		return time.Millisecond
	}
	return *c.Configuration.IdleTimeout
}

// GetReadIdleTimeout returns the HTTP/2 client health-check timeout.
func (c *Config) GetReadIdleTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.ReadIdleTimeout == nil {
		return time.Second
	}
	return *c.Configuration.ReadIdleTimeout
}

// GetPingTimeout returns the HTTP/2 client health-check timeout.
func (c *Config) GetPingTimeout() time.Duration {
	c.RLock()
	defer c.RUnlock()
	if c.Configuration == nil || c.Configuration.PingTimeout == nil {
		return 2 * time.Second
	}
	return *c.Configuration.PingTimeout
}

// GetTLSVerify controls outgoing SBI server certificate verification.
// Configuration is read before traffic starts; omitted verify retains false.
func (c *Config) GetTLSVerify() bool {
	if c == nil {
		return false
	}
	c.RLock()
	defer c.RUnlock()
	return c.Configuration != nil && c.Configuration.Sbi != nil &&
		c.Configuration.Sbi.Tls != nil && c.Configuration.Sbi.Tls.Verify
}
