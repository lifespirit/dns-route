package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sync/singleflight"
)

const (
	cacheCleanupInterval       = time.Minute
	listenerRetryInterval      = 3 * time.Second
	mainRouteTable             = 254
	routeErrorHistoryLen       = 100
	upstreamFailureThreshold   = 2
	upstreamCircuitBaseBackoff = 30 * time.Second
	upstreamCircuitMaxBackoff  = 5 * time.Minute
	routeOperationTimeout      = 15 * time.Second
	shutdownTimeout            = 10 * time.Second
	httpReadHeaderTimeout      = 5 * time.Second
	httpReadTimeout            = 30 * time.Second
	httpWriteTimeout           = 30 * time.Second
	httpIdleTimeout            = 2 * time.Minute
	ipv6FreeBind               = 78
)

//go:embed templates/*.tmpl static/bootstrap.min.css static/admin.css static/bootstrap.LICENSE
var templateFS embed.FS

var templates = template.Must(template.ParseFS(
	templateFS,
	"templates/*.tmpl",
))

type cacheEntry struct {
	msg        *dns.Msg
	storedAt   time.Time
	expiration time.Time
}

type upstreamCircuitState string

const (
	upstreamCircuitClosed   upstreamCircuitState = "closed"
	upstreamCircuitOpen     upstreamCircuitState = "open"
	upstreamCircuitHalfOpen upstreamCircuitState = "half_open"
)

type upstreamCircuit struct {
	RTT             time.Duration // EWMA of successful DNS exchanges
	RawAddr         string
	ConfiguredProto string
	Proto           string

	State               upstreamCircuitState
	ConsecutiveFailures uint64
	BackoffLevel        uint
	OpenUntil           time.Time
	ProbeInFlight       bool
	Generation          uint64

	Successes      uint64
	Failures       uint64
	DNSFailures    uint64
	Skipped        uint64
	OpenEvents     uint64
	Recoveries     uint64
	HalfOpenProbes uint64

	LastSuccess time.Time
	LastFailure time.Time
	LastError   string
}

type upstreamCircuitAttempt struct {
	Key        string
	Generation uint64
	HalfOpen   bool
}

type upstreamCircuitSnapshot struct {
	RTT                 time.Duration
	RawAddr             string
	ConfiguredProto     string
	Proto               string
	State               upstreamCircuitState
	ConsecutiveFailures uint64
	OpenUntil           time.Time
	Successes           uint64
	Failures            uint64
	DNSFailures         uint64
	Skipped             uint64
	OpenEvents          uint64
	Recoveries          uint64
	HalfOpenProbes      uint64
	LastSuccess         time.Time
	LastFailure         time.Time
	LastError           string
}

type LocalRecord struct {
	IP     net.IP
	TTL    uint32
	NoData bool
}

type upstreamTarget struct {
	Addr     string
	Proto    string
	Priority int
}

type ForwardZoneUpstream struct {
	ID       int64
	Addr     string
	Proto    string
	Priority int
}

type ForwardZone struct {
	ID        int64
	Domain    string
	Upstreams []ForwardZoneUpstream
}

type forwardPolicy struct {
	Key       string
	Domain    string
	CacheKey  string
	Upstreams []upstreamTarget
}

type Config struct {
	performance                  *performanceSettings
	compiledRouteTables          []int
	compiledIPSetBases           []string
	ListenAddrs                  []string
	DoHListen                    string
	ListenerFreeBind             bool
	Upstreams                    []string
	UpstreamProto                map[string]string
	UpstreamPriority             map[string]int
	ForwardZones                 []ForwardZone
	forwardPolicies              map[string]forwardPolicy
	defaultPolicy                forwardPolicy
	compiledSummary              *configSummaryView
	SpecialDomains               map[string]struct{}
	SpecialDomainMatcher         *SpecialDomainMatcher
	DomainPolicies               map[string]DomainPolicy
	DefaultIPSet                 string
	SpecialDomainSources         []SpecialDomainSourceState
	SpecialDomainSourceSnapshots []SpecialDomainSourceSnapshot
	DNSRecordSources             []DNSRecordSourceState
	DNSRecordIndex               *DNSRecordWebIndex
	LocalA                       map[string][]LocalRecord
	LocalAAAA                    map[string][]LocalRecord
	WGGatewayV4                  string
	WGGatewayV6                  string
	WGInterface                  string
	RouteMode                    RouteMode
	RouteTable                   int
	RouteIPv4                    bool
	RouteIPv6                    bool
	BGP                          BGPSettings
	DefaultTTL                   uint32
	LookupCIDR                   bool
	IPSetLookupCIDR              bool
	ReplyBeforeRoute             bool
}

type listenerSpec struct {
	Net  string
	Addr string
}

func (s listenerSpec) Key() string { return s.Net + "|" + s.Addr }

type managedListener struct {
	Server    listenerServer
	Spec      listenerSpec
	FreeBind  bool
	StartedAt time.Time
}

type pendingListener struct {
	Spec        listenerSpec
	FreeBind    bool
	Attempts    uint64
	LastAttempt time.Time
	LastError   string
}

type listenerView struct {
	Net         string
	Addr        string
	State       string
	FreeBind    bool
	Attempts    uint64
	StartedAt   string
	LastAttempt string
	LastError   string
}

type RouteState string

const (
	StatePending RouteState = "pending"
	StateApplied RouteState = "applied"
	StateFailed  RouteState = "failed"
)

type routeCacheEntry struct {
	State     RouteState
	CIDR      string
	UpdatedAt time.Time
}

type routeErrorDiagnostic struct {
	Time                    string   `json:"time"`
	Backend                 string   `json:"backend"`
	IP                      string   `json:"ip"`
	CIDR                    string   `json:"cidr"`
	Family                  string   `json:"family"`
	Table                   int      `json:"table"`
	Interface               string   `json:"interface"`
	LinkIndex               int      `json:"link_index,omitempty"`
	LinkType                string   `json:"link_type,omitempty"`
	LinkFlags               string   `json:"link_flags,omitempty"`
	LinkOperState           string   `json:"link_oper_state,omitempty"`
	Gateway                 string   `json:"gateway,omitempty"`
	Error                   string   `json:"error"`
	ErrorType               string   `json:"error_type"`
	Errno                   int      `json:"errno,omitempty"`
	ErrnoText               string   `json:"errno_text,omitempty"`
	InterfaceAddresses      []string `json:"interface_addresses,omitempty"`
	DestinationRoutes       []string `json:"destination_routes,omitempty"`
	GatewayRoutes           []string `json:"gateway_routes,omitempty"`
	RouteListError          string   `json:"route_list_error,omitempty"`
	LinkLookupError         string   `json:"link_lookup_error,omitempty"`
	AddressListError        string   `json:"address_list_error,omitempty"`
	SnapshotReloadError     string   `json:"snapshot_reload_error,omitempty"`
	RoutePresentAfterReload bool     `json:"route_present_after_reload"`
}

type routeWork struct {
	ip         string
	generation uint64
}

type RouteManager struct {
	app             *App
	ctx             context.Context
	cancel          context.CancelFunc
	prefixResolver  PrefixResolver
	backends        []RouteBackend
	backendMu       sync.RWMutex
	observedMu      sync.Mutex
	prioritySyncMu  sync.Mutex
	observedRoutes  map[observedRouteKey]RouteIntent
	cacheGeneration uint64

	ipMu    sync.RWMutex
	ipCache map[string]routeCacheEntry

	cidrMu    sync.RWMutex
	cidrCache map[string]routeCacheEntry

	applyGroup   singleflight.Group
	processGroup singleflight.Group

	resetMu         sync.Mutex
	resetAfterApply map[string]bool

	operationSlots chan struct{}
	queue          chan routeWork
	wg             sync.WaitGroup
}

type App struct {
	performance                                      *performanceRuntime
	dnsMaxInflight                                   int64
	forwardGate, routingGate                         *admissionGate
	hedgeSlots                                       chan struct{}
	dnsOverloads, forwardOverloads, routingOverloads uint64
	upstreamAdaptive                                 bool
	upstreamHedgeDelay                               time.Duration
	hedgedRequests, hedgeWins                        atomic.Uint64
	db                                               *sql.DB
	policyMgr                                        *policyManager
	policyFile                                       string
	policyFileConfig                                 policyConfig
	policyDBMu                                       sync.Mutex

	ctx    context.Context
	cancel context.CancelFunc

	cfg          *Config
	cfgPublished atomic.Pointer[Config]
	reloadMu     sync.Mutex
	// routeConfigMu publishes the active Config and RouteManager backend set as
	// one runtime generation. Route workers release this lock during Cymru
	// lookup, then validate the generation before installing anything.
	routeConfigMu            sync.RWMutex
	domainMu                 sync.Mutex
	domainBindings           map[domainAddress]domainBinding
	cymru                    *cymruCache
	cymruOnce                sync.Once
	cymruLimit, cymruWorkers int
	cymruTimeout             time.Duration

	responseCachePtr               atomic.Pointer[responseCache]
	dnsCacheLimit                  int
	forwardGroup                   singleflight.Group
	cacheEvictions, sharedForwards uint64

	dohClient                                                                           *http.Client
	upstreamPool                                                                        upstreamConnPool
	upstreamTimeout                                                                     time.Duration
	dnsInflight                                                                         atomic.Int64
	dnsDuration, upstreamDuration, cymruDuration, ipsetPollDuration, kernelPollDuration durationHistogram

	upstreamMu       sync.Mutex
	upstreamCircuits map[string]*upstreamCircuit

	forwardLogMu           sync.Mutex
	lastForwardErrorLog    time.Time
	forwardErrorSuppressed uint64

	forwardPolicyMu    sync.Mutex
	forwardPolicyStats map[string]*forwardPolicyCounter

	servers             map[string]*managedListener
	pendingListeners    map[string]*pendingListener
	srvMu               sync.Mutex
	listenerReconcileMu sync.Mutex

	adminAddr        string
	httpServer       *http.Server
	pprofServer      *http.Server
	conntrackBatch   conntrackBatcher
	conntrackBatches uint64
	startedAt        time.Time

	routeMgr    *RouteManager
	ipsetMgr    *IPSetManager
	routeEvents *routeEvents

	routeErrMu    sync.Mutex
	routeErrorLog []routeErrorDiagnostic

	totalQueries           uint64
	cacheHits              uint64
	cacheMisses            uint64
	localAnswers           uint64
	forwardedOK            uint64
	servfailCount          uint64
	routeAdds              uint64
	routeAddErrors         uint64
	forwardErrors          uint64
	lookupCIDRAttempts     uint64
	lookupCIDRFailed       uint64
	routeQueueDrops        uint64
	conntrackResetAttempts uint64
	conntrackResetDeleted  uint64
	conntrackResetErrors   uint64
	listenerBindAttempts   uint64
	listenerBindErrors     uint64
	listenerStarts         uint64
	listenerRecoveries     uint64
}

type upstreamView struct {
	Addr                string
	ConfiguredProto     string
	Scopes              string
	Proto               string
	Endpoint            string
	State               string
	ConsecutiveFailures uint64
	OpenRemaining       string
	Successes           uint64
	Failures            uint64
	DNSFailures         uint64
	Skipped             uint64
	OpenEvents          uint64
	Recoveries          uint64
	HalfOpenProbes      uint64
	LastSuccess         string
	LastFailure         string
	LastError           string
}

type forwardZoneUpstreamView struct {
	ID   int64
	View upstreamView
}

type forwardZoneView struct {
	ID        int64
	Domain    string
	Pattern   string
	Upstreams []forwardZoneUpstreamView
}

type forwardPolicyCounter struct {
	Selected    uint64
	Success     uint64
	DNSFailures uint64
	Errors      uint64
}

type forwardPolicyView struct {
	Policy      string
	Selected    uint64
	Success     uint64
	DNSFailures uint64
	Errors      uint64
}

type bgpStatusView struct {
	Enabled            bool
	Configured         bool
	State              string
	Established        bool
	Ready              bool
	RequireEstablished bool
	DesiredPrefixes    int
	AnnouncedPrefixes  int
	LocalASN           uint32
	PeerASN            uint32
	PeerAddress        string
	LocalAddress       string
	RouterID           string
	NextHopV4          string
	NextHopV6          string
	MultihopTTL        uint32
	PasswordConfigured bool
}

type configSummaryView struct {
	ListenAddrs                int
	DefaultUpstreams           int
	ForwardZones               int
	ActiveForwardZones         int
	ForwardUpstreams           int
	SpecialDomains             int
	SpecialDomainSources       int
	LoadedSpecialDomainSources int
	LocalADomains              int
	LocalAAAADomains           int
	LocalDNSDomains            int
	DNSRecordSources           int
	LoadedDNSRecordSources     int
	RouteTableConfigured       int
	RouteTableEffective        int
}

type pageData struct {
	PerformanceGroups    []performanceGroupView
	Title                string
	Path                 string
	Config               *Config
	Runtime              configSummaryView
	Settings             map[string]string
	ListenAddrs          []string
	ListenerStates       []listenerView
	Upstreams            []upstreamView
	ForwardZones         []forwardZoneView
	SpecialDomains       []string
	SpecialPolicies      map[string]DomainPolicy
	SpecialDomainSources []SpecialDomainSourceState
	SpecialQuery         string
	SpecialSearchError   string
	SpecialPage          int
	SpecialTotalPages    int
	SpecialTotalDomains  int
	SpecialHasPrev       bool
	SpecialHasNext       bool
	SpecialPrevURL       string
	SpecialNextURL       string
	SpecialReturnURL     string
	DNSRecordSources     []DNSRecordSourceState
	RecordDomains        []DNSRecordDomainView
	RecordQuery          string
	RecordSearchError    string
	RecordPage           int
	RecordTotalPages     int
	RecordTotalDomains   int
	RecordHasPrev        bool
	RecordHasNext        bool
	RecordPrevURL        string
	RecordNextURL        string
	RecordReturnURL      string
	BGP                  bgpStatusView
	Message              string
}

type statsData struct {
	Title                      string
	Path                       string
	Message                    string
	Uptime                     string
	StartedAt                  string
	CacheEntries               int
	ActiveListeners            int
	PendingListeners           int
	ListenAddrs                int
	Upstreams                  int
	ForwardZones               int
	ActiveForwardZones         int
	ForwardUpstreams           int
	SpecialDomains             int
	SpecialDomainSources       int
	LoadedSpecialDomainSources int
	LocalADomains              int
	LocalAAAADomains           int
	LocalDNSDomains            int
	DNSRecordSources           int
	LoadedDNSRecordSources     int
	LookupCIDR                 bool
	ReplyBeforeRoute           bool
	ListenerFreeBind           bool
	RouteMode                  string
	RouteIPv4                  bool
	RouteIPv6                  bool
	RouteTable                 int
	RouteTableConfigured       int
	BGP                        bgpStatusView
	WGInterface                string
	WGGatewayV4                string
	WGGatewayV6                string
	RouteSnapshot              int
	KernelRouteSnapshot        int
	IPCacheEntries             int
	CIDRCacheEntries           int

	TotalQueries           uint64
	CacheHits              uint64
	CacheMisses            uint64
	LocalAnswers           uint64
	ForwardedOK            uint64
	ServfailCount          uint64
	RouteAdds              uint64
	RouteAddErrors         uint64
	ForwardErrors          uint64
	LookupCIDRAttempts     uint64
	LookupCIDRFailed       uint64
	RouteQueueDrops        uint64
	ConntrackResetAttempts uint64
	ConntrackResetDeleted  uint64
	ConntrackResetErrors   uint64
	ListenerBindAttempts   uint64
	ListenerBindErrors     uint64
	ListenerStarts         uint64
	ListenerRecoveries     uint64

	UpstreamCircuits []upstreamView
	ForwardPolicies  []forwardPolicyView
	ListenerStates   []listenerView
}

func (a *App) context() context.Context {
	if a != nil && a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

func main() {
	dbPath := flag.String("db", "/var/lib/dns-route/config.db", "path to sqlite config db")
	httpAddr := flag.String("http", "127.0.0.1:8080", "admin http listen addr")
	policyPath := flag.String("policy-config", "", "optional JSON static routes and policy rules file")
	registerPerformanceFlags(flag.CommandLine)
	flag.Parse()

	db, err := sql.Open("sqlite", sqliteDSN(*dbPath))
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	if err := initDB(db); err != nil {
		log.Fatalf("init db: %v", err)
	}

	cfg, err := loadConfigFromDB(db)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	performance, err := newPerformanceRuntime(cfg.performance, performanceFlagOverrides(flag.CommandLine))
	if err != nil {
		log.Fatalf("performance settings: %v", err)
	}
	for key, value := range performance.overrides {
		log.Printf("PERFORMANCE CLI override %s=%s", key, value)
	}
	p := performance.active.Load()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	appCtx, cancel := context.WithCancel(ctx)
	app := &App{
		performance:    performance,
		dnsMaxInflight: p.dnsMaxInflight,
		forwardGate:    &admissionGate{}, routingGate: &admissionGate{}, hedgeSlots: makeSlots(p.hedgeMax),
		upstreamAdaptive: p.adaptive, upstreamHedgeDelay: p.hedgeDelay,
		db:                 db,
		ctx:                appCtx,
		cancel:             cancel,
		dnsCacheLimit:      p.dnsCacheLimit,
		cymruLimit:         p.cymruCacheLimit,
		cymruWorkers:       p.cymruWorkers,
		cymruTimeout:       p.cymruTimeout,
		upstreamTimeout:    p.upstreamTimeout,
		dohClient:          newDoHClient(),
		upstreamCircuits:   make(map[string]*upstreamCircuit),
		forwardPolicyStats: make(map[string]*forwardPolicyCounter),
		servers:            make(map[string]*managedListener),
		pendingListeners:   make(map[string]*pendingListener),
		adminAddr:          *httpAddr,
		startedAt:          time.Now(),
	}
	if p.routeResync > 0 {
		app.routeEvents = newRouteEvents(p.routeResync)
	}
	app.setConfig(cfg)
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer shutdownCancel()
		if err := app.Close(shutdownCtx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()
	policy := policyConfig{}
	if *policyPath != "" {
		policy, err = loadPolicyConfig(*policyPath)
		if err != nil {
			log.Fatalf("load policy config: %v", err)
		}
		app.policyFile = *policyPath
		app.policyFileConfig = policy
	} else {
		entries, err := readPolicyEntries(appCtx, db)
		if err != nil {
			log.Fatalf("load SQLite routing configuration: %v", err)
		}
		policy, err = policyConfigFromEntries(entries)
		if err != nil {
			log.Fatalf("validate SQLite routing configuration: %v", err)
		}
	}
	manager := newPolicyManager(policy, linuxPolicyOps())
	app.policyMgr = manager
	if app.policyFile == "" {
		manager.configMu = &app.policyDBMu
		manager.refreshConfig = func() (policyConfig, error, error) {
			return refreshPolicyDB(appCtx, db, manager.ops)
		}
	}
	manager.reconcile()

	app.ipsetMgr = NewIPSetManager()
	app.ipsetMgr.batch = linuxIPSetBatch
	app.syncUpstreamCircuits(cfg)
	app.routeMgr, err = newRouteManager(app, p.routeWorkers, p.routeQueue)
	if err != nil {
		log.Fatalf("create route manager: %v", err)
	}
	initialRouteCtx, initialRouteCancel := context.WithTimeout(appCtx, routeOperationTimeout)
	if err := app.routeMgr.ReloadBackends(initialRouteCtx); err != nil {
		log.Printf("initial route backend reload failed: %v", err)
	}
	initialRouteCancel()
	app.startRouteEvents()
	app.startIPSetRetry()
	if app.policyMgr != nil {
		app.policyMgr.syncBGP = func() error {
			ctx, cancel := context.WithTimeout(appCtx, routeOperationTimeout)
			defer cancel()
			return app.routeMgr.syncPolicyBGP(ctx)
		}
		go app.policyMgr.run(appCtx)
	}

	logConfig("CONFIG", cfg)
	rand.Seed(time.Now().UnixNano())
	app.startCacheCleanup()
	if err := app.validateTemplates(); err != nil {
		log.Fatalf("validate templates: %v", err)
	}
	if err := app.startHTTP(); err != nil {
		log.Fatalf("start admin http: %v", err)
	}
	if err := app.startProfiling(p.pprof); err != nil {
		log.Fatalf("pprof: %v", err)
	}
	app.reconcileListeners()
	app.startListenerRetry()
	<-appCtx.Done()
}

func NewRouteManager(app *App, workers int) (*RouteManager, error) {
	return newRouteManager(app, workers, 4096)
}
func newRouteManager(app *App, workers, queueSize int) (*RouteManager, error) {
	if app == nil {
		return nil, fmt.Errorf("route manager app is nil")
	}
	if workers <= 0 {
		return nil, fmt.Errorf("route manager workers must be positive")
	}
	parentCtx := app.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	backends, err := buildRouteBackends(ctx, app, app.getConfig())
	if err != nil {
		cancel()
		return nil, err
	}
	rm := &RouteManager{
		app:             app,
		ctx:             ctx,
		cancel:          cancel,
		prefixResolver:  NewCymruPrefixResolver(app.lookupCymruTXT),
		backends:        backends,
		ipCache:         make(map[string]routeCacheEntry),
		cidrCache:       make(map[string]routeCacheEntry),
		resetAfterApply: make(map[string]bool),
		queue:           make(chan routeWork, queueSize),
		operationSlots:  make(chan struct{}, workers),
	}
	for i := 0; i < workers; i++ {
		rm.wg.Add(1)
		go rm.worker()
	}
	return rm, nil
}

func (rm *RouteManager) worker() {
	defer rm.wg.Done()
	for {
		select {
		case <-rm.ctx.Done():
			return
		case work, ok := <-rm.queue:
			if !ok {
				return
			}
			if err := rm.processIPGeneration(rm.ctx, work.ip, work.generation); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("ROUTE_PROCESS_ERROR ip=%s error=%v", work.ip, err)
			}
		}
	}
}

func (rm *RouteManager) EnsureIPs(ips []net.IP) { rm.EnsureIPsInTable(ips, 0) }

func routeTargetKey(value string, table int) string {
	if table == 0 {
		return value
	}
	return strconv.Itoa(table) + "|" + value
}

func routeTargetFromKey(key string) (int, string) {
	if i := strings.IndexByte(key, '|'); i >= 0 {
		table, _ := strconv.Atoi(key[:i])
		return table, key[i+1:]
	}
	return 0, key
}

func (rm *RouteManager) EnsureIPsInTable(ips []net.IP, table int) {
	rm.ensureIPsInGeneration(ips, table, atomic.LoadUint64(&rm.cacheGeneration))
}

func (rm *RouteManager) ensureIPsInGeneration(ips []net.IP, table int, generation uint64) {
	now := time.Now()
	unique := map[string]struct{}{}
	for _, ip := range ips {
		routeIP := normalizeRouteIP(ip)
		if routeIP == nil {
			continue
		}
		ipString := routeTargetKey(routeIP.String(), table)
		if _, ok := unique[ipString]; ok {
			continue
		}
		unique[ipString] = struct{}{}

		defaultCIDR := defaultCIDRForIP(routeIP)
		rm.app.routeConfigMu.RLock()
		if generation != atomic.LoadUint64(&rm.cacheGeneration) {
			rm.app.routeConfigMu.RUnlock()
			return
		}
		covered := rm.backendsCoverIPInTable(routeIP, table)
		if covered {
			rm.completeIPApplied(ipString, defaultCIDR, false)
			rm.app.routeConfigMu.RUnlock()
			continue
		}

		shouldQueue := false
		rm.ipMu.Lock()
		ent, ok := rm.ipCache[ipString]

		// The DNS answer has already been sent. Record that a successful route
		// completion must invalidate any flow that raced with route installation.
		rm.resetMu.Lock()
		if _, exists := rm.resetAfterApply[ipString]; !exists {
			rm.resetAfterApply[ipString] = false
		}
		rm.resetMu.Unlock()

		if !ok || ent.State != StatePending {
			rm.ipCache[ipString] = routeCacheEntry{State: StatePending, CIDR: defaultCIDR, UpdatedAt: now}
			shouldQueue = true
		}
		rm.ipMu.Unlock()
		rm.app.routeConfigMu.RUnlock()

		if !shouldQueue {
			continue
		}
		select {
		case <-rm.ctx.Done():
			if generation == atomic.LoadUint64(&rm.cacheGeneration) {
				rm.markIPFailed(ipString, defaultCIDR, time.Now())
			}
		case rm.queue <- routeWork{ip: ipString, generation: generation}:
		default:
			atomic.AddUint64(&rm.app.routeQueueDrops, 1)
			if generation == atomic.LoadUint64(&rm.cacheGeneration) {
				rm.markIPFailed(ipString, defaultCIDR, time.Now())
			}
			log.Printf("ROUTE_QUEUE_FULL ip=%s cidr=%s queue_len=%d queue_cap=%d; route will be retried on the next DNS answer", ipString, defaultCIDR, len(rm.queue), cap(rm.queue))
		}
	}
}

// EnsureIPsAndWait ensures routes for the supplied addresses and returns only
// after every route is present or at least one route attempt has failed.
func (rm *RouteManager) EnsureIPsAndWait(ips []net.IP) error {
	return rm.EnsureIPsAndWaitInTable(ips, 0)
}

func (rm *RouteManager) EnsureIPsAndWaitInTable(ips []net.IP, table int) error {
	return rm.ensureIPsAndWaitGeneration(ips, table, atomic.LoadUint64(&rm.cacheGeneration))
}

func (rm *RouteManager) ensureIPsAndWaitGeneration(ips []net.IP, table int, generation uint64) error {
	unique := make(map[string]net.IP, len(ips))
	for _, ip := range ips {
		routeIP := normalizeRouteIP(ip)
		if routeIP != nil {
			unique[routeTargetKey(routeIP.String(), table)] = routeIP
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, len(unique))
	for ipString, routeIP := range unique {
		defaultCIDR := defaultCIDRForIP(routeIP)
		rm.app.routeConfigMu.RLock()
		if generation != atomic.LoadUint64(&rm.cacheGeneration) {
			rm.app.routeConfigMu.RUnlock()
			errCh <- context.Canceled
			break
		}
		covered := rm.backendsCoverIPInTable(routeIP, table)
		if covered {
			rm.completeIPApplied(ipString, defaultCIDR, false)
			rm.app.routeConfigMu.RUnlock()
			continue
		}

		rm.ipMu.Lock()
		ent, ok := rm.ipCache[ipString]
		if !ok || ent.State != StatePending {
			rm.ipCache[ipString] = routeCacheEntry{State: StatePending, CIDR: defaultCIDR, UpdatedAt: time.Now()}
		}
		rm.ipMu.Unlock()
		rm.app.routeConfigMu.RUnlock()

		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			if err := rm.processIPGeneration(rm.ctx, ip, generation); err != nil {
				errCh <- fmt.Errorf("route for %s: %w", ip, err)
			}
		}(ipString)
	}
	wg.Wait()
	close(errCh)

	var errs []error
	for err := range errCh {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// processIP serializes all work for one destination IP. A synchronous DNS
// request can therefore join an already queued asynchronous route operation.
func (rm *RouteManager) processIP(ctx context.Context, ip string) error {
	return rm.processIPGeneration(ctx, ip, atomic.LoadUint64(&rm.cacheGeneration))
}

func (rm *RouteManager) processIPGeneration(ctx context.Context, ip string, generation uint64) error {
	_, err, _ := rm.processGroup.Do(strconv.FormatUint(generation, 10)+"|"+ip, func() (any, error) {
		if rm.operationSlots != nil {
			select {
			case rm.operationSlots <- struct{}{}:
				defer func() { <-rm.operationSlots }()
			case <-rm.ctx.Done():
				return nil, rm.ctx.Err()
			}
		}
		return nil, rm.processIPOnce(ctx, ip, generation)
	})
	return err
}

func (rm *RouteManager) processIPOnce(ctx context.Context, ip string, generation uint64) error {
	if ctx == nil {
		ctx = rm.app.context()
	}
	ctx, cancel := context.WithTimeout(ctx, routeOperationTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	rm.app.routeConfigMu.RLock()
	defer rm.app.routeConfigMu.RUnlock()
	if generation != atomic.LoadUint64(&rm.cacheGeneration) {
		return context.Canceled
	}
	cfg := rm.app.getConfig()
	table, address := routeTargetFromKey(ip)
	parsed := normalizeRouteIP(net.ParseIP(address))
	if parsed == nil {
		return fmt.Errorf("invalid route IP %q", ip)
	}
	ip = routeTargetKey(parsed.String(), table)

	addr, ok := netip.AddrFromSlice(parsed)
	if !ok {
		return fmt.Errorf("invalid route IP %q", ip)
	}
	addr = addr.Unmap()
	if rm.observedRouteMissing(addr, table) {
		return context.Canceled
	}
	resolution := hostPrefixResolution(addr)
	defaultCIDR := resolution.Prefix.String()
	if rm.backendsCoverAddressInTable(addr, table) {
		rm.completeIPApplied(ip, defaultCIDR, false)
		return nil
	}

	if cfg.LookupCIDR {
		atomic.AddUint64(&rm.app.lookupCIDRAttempts, 1)
		rm.app.routeConfigMu.RUnlock()
		resolved, resolveErr := rm.app.resolveCymru(ctx, rm.prefixResolver, addr)
		rm.app.routeConfigMu.RLock()
		if generation != atomic.LoadUint64(&rm.cacheGeneration) || cfg != rm.app.getConfig() {
			return context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if rm.observedRouteMissing(addr, table) {
			return context.Canceled
		}
		if rm.backendsCoverAddressInTable(addr, table) {
			rm.completeIPApplied(ip, defaultCIDR, false)
			return nil
		}
		if resolveErr != nil || resolved.Source != PrefixSourceCymru {
			atomic.AddUint64(&rm.app.lookupCIDRFailed, 1)
		} else {
			resolution = resolved
		}
	}

	cidr := resolution.Prefix.String()
	rm.ipMu.Lock()
	rm.ipCache[ip] = routeCacheEntry{State: StatePending, CIDR: cidr, UpdatedAt: time.Now()}
	rm.ipMu.Unlock()

	intent := RouteIntent{
		IP:         addr,
		Prefix:     resolution.Prefix,
		ResolvedBy: resolution.Source,
		Table:      table,
	}
	cidrKey := routeTargetKey(cidr, table)
	applyResult, applyErr, _ := rm.applyGroup.Do(cidrKey, func() (any, error) {
		rm.cidrMu.Lock()
		rm.cidrCache[cidrKey] = routeCacheEntry{State: StatePending, CIDR: cidr, UpdatedAt: time.Now()}
		rm.cidrMu.Unlock()

		kernelChanged, err := rm.ensureBackends(ctx, intent)
		if err != nil {
			rm.markCIDRFailed(cidrKey, time.Now())
			return kernelChanged, err
		}
		rm.markCIDRApplied(cidrKey, time.Now())
		return kernelChanged, nil
	})

	kernelChanged, _ := applyResult.(bool)
	if kernelChanged {
		rm.rememberKernelChange(ip)
	}
	if applyErr != nil {
		rm.markIPFailed(ip, cidr, time.Now())
		return applyErr
	}
	rm.completeIPApplied(ip, cidr, kernelChanged)
	return nil
}

func backendByName(backends []RouteBackend, name string) RouteBackend {
	for _, backend := range backends {
		if backend != nil && backend.Name() == name {
			return backend
		}
	}
	return nil
}

func (rm *RouteManager) backendByName(name string) RouteBackend {
	return backendByName(rm.backends, name)
}

func ensureRouteBackend(ctx context.Context, backend RouteBackend, route RouteIntent) (ApplyResult, error) {
	if backend == nil {
		return ApplyResult{}, fmt.Errorf("nil route backend")
	}
	result, err := backend.Ensure(ctx, route)
	if err != nil {
		return result, fmt.Errorf("%s backend: %w", backend.Name(), err)
	}
	if !result.Ready {
		return result, fmt.Errorf("%s backend did not accept prefix %s", backend.Name(), route.Prefix)
	}
	return result, nil
}

func (rm *RouteManager) ensureBackends(ctx context.Context, route RouteIntent) (bool, error) {
	rm.backendMu.RLock()
	defer rm.backendMu.RUnlock()

	if len(rm.backends) == 0 {
		return false, fmt.Errorf("no route backends configured")
	}

	kernel := rm.backendByName(KernelRouteBackendName)
	defer func() {
		if err := rm.syncIPSetRouteAdditionLocked(route); err != nil {
			log.Printf("IPSET_ROUTE_PRIORITY_RETRY error=%v", err)
		}
	}()
	bgp := rm.backendByName(BGPRouteBackendName)
	kernelChanged := false
	processed := make(map[string]struct{}, 2)

	// In kernel+bgp mode the exact route must exist in the configured kernel
	// table before the matching BGP prefix may be announced. A broader kernel
	// route is insufficient because traffic attracted by BGP must have the same
	// forwarding entry on the dns-route node.
	if kernel != nil && bgp != nil {
		exactKernel, ok := kernel.(ExactRouteBackend)
		if !ok {
			return false, fmt.Errorf("kernel backend does not support exact-prefix installation")
		}
		result, err := exactKernel.EnsureExact(ctx, route)
		if err != nil {
			return false, fmt.Errorf("%s backend: %w", kernel.Name(), err)
		}
		if !result.Ready {
			return false, fmt.Errorf("%s backend did not accept exact prefix %s", kernel.Name(), route.Prefix)
		}
		kernelChanged = result.Changed
		processed[kernel.Name()] = struct{}{}

		if _, err := ensureRouteBackend(ctx, bgp, route); err != nil {
			return kernelChanged, err
		}
		processed[bgp.Name()] = struct{}{}
	}

	var errs []error
	for _, backend := range rm.backends {
		if backend == nil {
			errs = append(errs, fmt.Errorf("nil route backend"))
			continue
		}
		if _, done := processed[backend.Name()]; done {
			continue
		}
		result, err := ensureRouteBackend(ctx, backend, route)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if backend.Name() == KernelRouteBackendName && result.Changed {
			kernelChanged = true
		}
	}
	return kernelChanged, errors.Join(errs...)
}

func (rm *RouteManager) rememberKernelChange(ip string) {
	rm.resetMu.Lock()
	if _, resetRequested := rm.resetAfterApply[ip]; resetRequested {
		rm.resetAfterApply[ip] = true
	}
	rm.resetMu.Unlock()
}

func (rm *RouteManager) completeIPApplied(ip, cidr string, kernelChanged bool) {
	// Mark the route applied before consuming the pending reset request.
	// A reset is allowed only when the kernel backend confirmed that it installed
	// a previously absent route. Merely finding a route in the kernel table must
	// never disturb an already valid connection.
	rm.ipMu.Lock()
	rm.ipCache[ip] = routeCacheEntry{State: StateApplied, CIDR: cidr, UpdatedAt: time.Now()}
	rm.resetMu.Lock()
	pendingKernelChange, resetRequested := rm.resetAfterApply[ip]
	delete(rm.resetAfterApply, ip)
	rm.resetMu.Unlock()
	rm.ipMu.Unlock()

	if resetRequested && (kernelChanged || pendingKernelChange) {
		_, address := routeTargetFromKey(ip)
		rm.app.resetConntrackForIP(address)
	}
}

func (rm *RouteManager) markIPApplied(ip, cidr string, now time.Time) {
	rm.ipMu.Lock()
	rm.ipCache[ip] = routeCacheEntry{State: StateApplied, CIDR: cidr, UpdatedAt: now}
	rm.ipMu.Unlock()
}
func (rm *RouteManager) markIPFailed(ip, cidr string, now time.Time) {
	rm.ipMu.Lock()
	rm.ipCache[ip] = routeCacheEntry{State: StateFailed, CIDR: cidr, UpdatedAt: now}
	rm.ipMu.Unlock()
}
func (rm *RouteManager) markCIDRApplied(cidr string, now time.Time) {
	rm.cidrMu.Lock()
	rm.cidrCache[cidr] = routeCacheEntry{State: StateApplied, CIDR: cidr, UpdatedAt: now}
	rm.cidrMu.Unlock()
}
func (rm *RouteManager) markCIDRFailed(cidr string, now time.Time) {
	rm.cidrMu.Lock()
	rm.cidrCache[cidr] = routeCacheEntry{State: StateFailed, CIDR: cidr, UpdatedAt: now}
	rm.cidrMu.Unlock()
}

func (rm *RouteManager) backendsCoverIP(ip net.IP) bool { return rm.backendsCoverIPInTable(ip, 0) }

func (rm *RouteManager) backendsCoverIPInTable(ip net.IP, table int) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return rm.backendsCoverAddressInTable(addr.Unmap(), table)
}

func (rm *RouteManager) backendsCoverAddress(addr netip.Addr) bool {
	return rm.backendsCoverAddressInTable(addr, 0)
}

func (rm *RouteManager) backendsCoverAddressInTable(addr netip.Addr, table int) bool {
	rm.backendMu.RLock()
	defer rm.backendMu.RUnlock()

	addr = addr.Unmap()
	if !addr.IsValid() || len(rm.backends) == 0 {
		return false
	}
	for _, backend := range rm.backends {
		if scoped, ok := backend.(interface{ CoversAddressInTable(netip.Addr, int) bool }); ok {
			if !scoped.CoversAddressInTable(addr, table) {
				return false
			}
			continue
		}
		if backend == nil || !backend.CoversAddress(addr) {
			return false
		}
	}
	return true
}

// backendMu must be held. Only active DNS-owned kernel routes take priority;
// BGP-only announcements and unrelated policy/static routes do not.
func (rm *RouteManager) syncIPSetRoutesLocked() error {
	if rm.app == nil || rm.app.ipsetMgr == nil {
		return nil
	}
	return rm.app.ipsetMgr.syncRoutes(rm.rememberObservedRoutesLocked)
}

func (rm *RouteManager) ReloadBackends(ctx context.Context) error {
	return rm.reloadBackends(ctx, true)
}

func (rm *RouteManager) reloadBackends(ctx context.Context, syncIPSets bool) error {
	rm.backendMu.Lock()
	defer rm.backendMu.Unlock()
	if err := rm.reloadBackendsLocked(ctx); err != nil {
		return err
	}
	if syncIPSets {
		if err := rm.syncIPSetRoutesLocked(); err != nil {
			log.Printf("IPSET_ROUTE_PRIORITY_RETRY error=%v", err)
		}
	}
	return nil
}

func (rm *RouteManager) syncPolicyBGP(ctx context.Context) error {
	rm.backendMu.Lock()
	defer rm.backendMu.Unlock()
	return rm.syncPolicyBGPLocked(ctx)
}

func (rm *RouteManager) syncPolicyBGPLocked(ctx context.Context) error {
	if rm.app == nil || rm.app.policyMgr == nil {
		return nil
	}
	backend := rm.backendByName(BGPRouteBackendName)
	if backend == nil {
		return nil
	}
	policy, ok := backend.(interface {
		SetStaticDesired(context.Context, []RouteIntent) error
	})
	if !ok {
		return fmt.Errorf("BGP backend does not support static policy intent")
	}
	return policy.SetStaticDesired(ctx, rm.app.policyMgr.bgpRoutes())
}

func (rm *RouteManager) reloadBackendsLocked(ctx context.Context) error {
	kernel := rm.backendByName(KernelRouteBackendName)
	bgp := rm.backendByName(BGPRouteBackendName)
	processed := make(map[string]struct{}, 2)
	var errs []error
	if err := rm.syncPolicyBGPLocked(ctx); err != nil {
		errs = append(errs, err)
	}

	// Reuse the existing kernel snapshot reload as the source of truth for
	// kernel+bgp. Startup and the manual route-reload action both execute this
	// same ordered sequence. There is intentionally no background polling.
	if kernel != nil && bgp != nil {
		if err := kernel.Reload(ctx); err != nil {
			// Never reconcile BGP from a stale kernel snapshot.
			return fmt.Errorf("reload %s backend: %w", kernel.Name(), err)
		}
		provider, ok := kernel.(RouteSnapshotProvider)
		if !ok {
			return fmt.Errorf("kernel backend does not expose its route snapshot")
		}
		reconciler, ok := bgp.(DesiredRouteSetBackend)
		if !ok {
			return fmt.Errorf("BGP backend does not support desired-set replacement")
		}
		if err := reconciler.ReplaceDesired(ctx, provider.SnapshotRoutes()); err != nil {
			errs = append(errs, fmt.Errorf("reconcile %s backend from kernel snapshot: %w", bgp.Name(), err))
		}
		processed[kernel.Name()] = struct{}{}
		processed[bgp.Name()] = struct{}{}
	}

	for _, backend := range rm.backends {
		if backend == nil {
			errs = append(errs, fmt.Errorf("nil route backend"))
			continue
		}
		if _, done := processed[backend.Name()]; done {
			continue
		}
		if err := backend.Reload(ctx); err != nil {
			errs = append(errs, fmt.Errorf("reload %s backend: %w", backend.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func (rm *RouteManager) ReconfigureBackends(ctx context.Context, cfg *Config) error {
	newBackends, err := buildRouteBackends(ctx, rm.app, cfg)
	if err != nil {
		return err
	}

	rm.backendMu.Lock()
	oldBackends := rm.backends
	transferredBGP := false

	// A bgp-only deployment has no kernel table from which to rebuild after an
	// in-process speaker reconfiguration. Transfer its ephemeral desired set
	// directly from the old backend. This is intentionally memory-to-memory;
	// a full dns-route restart still starts with an empty BGP table.
	if cfg != nil && cfg.RouteMode == RouteModeBGP {
		oldBGP := backendByName(oldBackends, BGPRouteBackendName)
		newBGP := backendByName(newBackends, BGPRouteBackendName)
		if source, ok := oldBGP.(DesiredRouteSnapshotProvider); ok {
			if target, ok := newBGP.(DesiredRouteSetBackend); ok {
				if err := target.ReplaceDesired(ctx, source.DesiredRoutes()); err != nil {
					rm.backendMu.Unlock()
					_ = closeRouteBackends(newBackends)
					return fmt.Errorf("transfer BGP desired routes during reconfiguration: %w", err)
				}
				transferredBGP = true
			}
		}
	}

	rm.backends = newBackends
	if transferredBGP {
		if err := rm.syncPolicyBGPLocked(ctx); err != nil {
			rm.backends = oldBackends
			rm.backendMu.Unlock()
			_ = closeRouteBackends(newBackends)
			return err
		}
	}
	if !transferredBGP {
		if err := rm.reloadBackendsLocked(ctx); err != nil {
			rm.backends = oldBackends
			rm.backendMu.Unlock()
			_ = closeRouteBackends(newBackends)
			return err
		}
	}
	rm.backendMu.Unlock()

	if err := closeRouteBackends(oldBackends); err != nil {
		// The new backend set is already active and cannot be rolled back safely
		// after the old speaker has begun shutting down.
		log.Printf("ROUTE_BACKEND_CLOSE_OLD_ERROR error=%v", err)
	}
	return nil
}

func (rm *RouteManager) BGPStatus() BGPBackendStatus {
	if rm == nil {
		return BGPBackendStatus{}
	}
	rm.backendMu.RLock()
	defer rm.backendMu.RUnlock()
	backend := rm.backendByName(BGPRouteBackendName)
	if backend == nil {
		return BGPBackendStatus{}
	}
	provider, ok := backend.(interface{ Status() BGPBackendStatus })
	if !ok {
		return BGPBackendStatus{Configured: true}
	}
	return provider.Status()
}

func (rm *RouteManager) BackendSnapshotSize() int {
	rm.backendMu.RLock()
	defer rm.backendMu.RUnlock()

	total := 0
	for _, backend := range rm.backends {
		if backend != nil {
			total += backend.SnapshotSize()
		}
	}
	return total
}

func (rm *RouteManager) BackendSnapshotSizeByName(name string) int {
	if rm == nil {
		return 0
	}
	rm.backendMu.RLock()
	defer rm.backendMu.RUnlock()
	backend := rm.backendByName(name)
	if backend == nil {
		return 0
	}
	return backend.SnapshotSize()
}

func (rm *RouteManager) CloseBackends() error {
	rm.backendMu.Lock()
	backends := rm.backends
	rm.backends = nil
	rm.backendMu.Unlock()
	return closeRouteBackends(backends)
}

func (rm *RouteManager) Close() error {
	if rm == nil {
		return nil
	}
	if rm.cancel != nil {
		rm.cancel()
	}
	rm.wg.Wait()
	return rm.CloseBackends()
}

// Applied/failed entries are diagnostics, not the authoritative kernel index.
// Keep pending work and persistent domain ownership intact.
func (rm *RouteManager) pruneDiagnostics(now time.Time) {
	cutoff := now.Add(-time.Hour)
	rm.ipMu.Lock()
	rm.resetMu.Lock()
	for ip, e := range rm.ipCache {
		if e.State != StatePending && !rm.resetAfterApply[ip] && e.UpdatedAt.Before(cutoff) {
			delete(rm.ipCache, ip)
		}
	}
	rm.resetMu.Unlock()
	rm.ipMu.Unlock()
	rm.cidrMu.Lock()
	for p, e := range rm.cidrCache {
		if e.State != StatePending && e.UpdatedAt.Before(cutoff) {
			delete(rm.cidrCache, p)
		}
	}
	rm.cidrMu.Unlock()
}
func (rm *RouteManager) ResetCaches() {
	atomic.AddUint64(&rm.cacheGeneration, 1)
	rm.ipMu.Lock()
	rm.ipCache = make(map[string]routeCacheEntry)
	rm.ipMu.Unlock()

	rm.cidrMu.Lock()
	rm.cidrCache = make(map[string]routeCacheEntry)
	rm.cidrMu.Unlock()
	rm.resetMu.Lock()
	rm.resetAfterApply = make(map[string]bool)
	rm.resetMu.Unlock()
}

func normalizeRouteIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	if v6 := ip.To16(); v6 != nil {
		return v6
	}
	return nil
}

func defaultCIDRForIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String() + "/32"
	}
	return ip.String() + "/128"
}

func effectiveRouteTable(table int) int {
	if table == 0 {
		return mainRouteTable
	}
	return table
}

func logConfig(prefix string, cfg *Config) {
	log.Printf(
		"%s: LISTEN=%v DOH_LISTEN=%q LISTENER_FREEBIND=%t UPSTREAMS=%v FORWARD_ZONES=%d FORWARD_ZONE_UPSTREAMS=%d WG_INTERFACE=%s WG_GATEWAY_V4=%s WG_GATEWAY_V6=%s ROUTE_MODE=%s ROUTE_TABLE_CONFIGURED=%d ROUTE_TABLE_EFFECTIVE=%d ROUTE_IPV4=%t ROUTE_IPV6=%t BGP_LOCAL_ASN=%d BGP_ROUTER_ID=%s BGP_PEER=%s BGP_PEER_ASN=%d BGP_REQUIRE_ESTABLISHED=%t LOOKUP_CYMRU_PREFIX=%t REPLY_BEFORE_ROUTE=%t SPECIAL_DOMAINS=%d SPECIAL_DOMAIN_SOURCES=%d DNS_RECORD_SOURCES=%d LOCAL_A=%d LOCAL_AAAA=%d",
		prefix, cfg.ListenAddrs, cfg.DoHListen, cfg.ListenerFreeBind, cfg.Upstreams, len(cfg.ForwardZones), forwardZoneUpstreamCount(cfg), cfg.WGInterface, cfg.WGGatewayV4, cfg.WGGatewayV6, cfg.RouteMode, cfg.RouteTable, effectiveRouteTable(cfg.RouteTable),
		cfg.RouteIPv4, cfg.RouteIPv6, cfg.BGP.LocalASN, cfg.BGP.RouterID, cfg.BGP.PeerAddress, cfg.BGP.PeerASN, cfg.BGP.RequireEstablished, cfg.LookupCIDR, cfg.ReplyBeforeRoute, len(cfg.SpecialDomains), len(cfg.SpecialDomainSources), len(cfg.DNSRecordSources), len(cfg.LocalA), len(cfg.LocalAAAA),
	)
}

func renderError(w http.ResponseWriter, status int, err error) {
	if err == nil {
		err = fmt.Errorf("unknown error")
	}
	data := struct{ Error string }{Error: err.Error()}
	var body bytes.Buffer
	if tplErr := templates.ExecuteTemplate(&body, "error.html.tmpl", data); tplErr != nil {
		http.Error(w, err.Error(), status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if _, writeErr := w.Write(body.Bytes()); writeErr != nil {
		log.Printf("HTTP_ERROR_WRITE_ERROR status=%d error=%v", status, writeErr)
	}
}

func renderTemplateResponse(w http.ResponseWriter, status int, templateName string, data any) error {
	var body bytes.Buffer
	if err := templates.ExecuteTemplate(&body, templateName, data); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if _, err := w.Write(body.Bytes()); err != nil {
		log.Printf("HTTP_TEMPLATE_WRITE_ERROR template=%s status=%d error=%v", templateName, status, err)
	}
	return nil
}

func (a *App) validateTemplates() error {
	cfg := a.getConfig()
	groups, err := a.performanceView(nil)
	if err != nil {
		return err
	}
	adminData := pageData{
		PerformanceGroups:    groups,
		Title:                "Runtime",
		Path:                 "/",
		Config:               cfg,
		Runtime:              summarizeConfig(cfg),
		Settings:             map[string]string{},
		ListenAddrs:          append([]string(nil), cfg.ListenAddrs...),
		ListenerStates:       a.listenerViews(),
		Upstreams:            a.defaultUpstreamViews(cfg),
		ForwardZones:         a.forwardZoneViews(cfg),
		SpecialDomains:       []string{},
		SpecialDomainSources: []SpecialDomainSourceState{},
		SpecialPage:          1,
		SpecialTotalPages:    1,
		SpecialReturnURL:     "/special-domains",
		DNSRecordSources:     []DNSRecordSourceState{},
		RecordPage:           1,
		RecordTotalPages:     1,
		RecordReturnURL:      "/dns-records",
		BGP:                  a.bgpStatus(cfg),
		Message:              a.adminAddr,
	}
	adminTemplates := []struct {
		name  string
		title string
		path  string
	}{
		{name: "admin.html.tmpl", title: "Runtime", path: "/"},
		{name: "settings.html.tmpl", title: "Settings", path: "/settings"},
		{name: "upstreams.html.tmpl", title: "Upstreams", path: "/upstreams"},
		{name: "special_domains.html.tmpl", title: "Special domains", path: "/special-domains"},
		{name: "dns_records.html.tmpl", title: "DNS records", path: "/dns-records"},
	}
	for _, item := range adminTemplates {
		adminData.Title = item.title
		adminData.Path = item.path
		if err := templates.ExecuteTemplate(io.Discard, item.name, adminData); err != nil {
			return fmt.Errorf("%s: %w", item.name, err)
		}
	}
	if err := templates.ExecuteTemplate(io.Discard, "routing.html.tmpl", policyPageData{Title: "Routing", Path: "/routing"}); err != nil {
		return fmt.Errorf("routing.html.tmpl: %w", err)
	}
	stats := a.statsSnapshot()
	stats.Title = "Statistics"
	stats.Path = "/statistics"
	stats.Message = a.adminAddr
	if err := templates.ExecuteTemplate(io.Discard, "stats.html.tmpl", stats); err != nil {
		return fmt.Errorf("stats.html.tmpl: %w", err)
	}
	if err := templates.ExecuteTemplate(io.Discard, "error.html.tmpl", struct{ Error string }{Error: "test"}); err != nil {
		return fmt.Errorf("error.html.tmpl: %w", err)
	}
	return nil
}

func loadConfigFromDB(db *sql.DB) (*Config, error) {
	return loadConfigFromDBWithExternalSources(db, nil, nil, true)
}

// Kept for focused DNS-record tests and compatibility with earlier internal
// callers. Production config reloads preserve both DNS-record and
// special-domain source snapshots through loadConfigFromDBWithCachedSources.
func loadConfigFromDBWithCachedDNSRecordSources(db *sql.DB, snapshots []DNSRecordWebSource) (*Config, error) {
	return loadConfigFromDBWithExternalSources(db, snapshots, nil, false)
}

func loadConfigFromDBWithDNSRecordSources(db *sql.DB, snapshots []DNSRecordWebSource, refreshSources bool) (*Config, error) {
	return loadConfigFromDBWithExternalSources(db, snapshots, nil, refreshSources)
}

func loadConfigFromDBWithCachedSources(db *sql.DB, dnsSnapshots []DNSRecordWebSource, specialSnapshots []SpecialDomainSourceSnapshot) (*Config, error) {
	return loadConfigFromDBWithExternalSources(db, dnsSnapshots, specialSnapshots, false)
}

func loadConfigFromDBWithExternalSources(db *sql.DB, dnsSnapshots []DNSRecordWebSource, specialSnapshots []SpecialDomainSourceSnapshot, refreshSources bool) (*Config, error) {
	ctx := context.Background()
	if refreshSources {
		client := newDNSRecordSourceClient()
		var err error
		dnsSnapshots, err = fetchDNSRecordSources(ctx, db, client)
		if err != nil {
			return nil, err
		}
		specialSnapshots, err = fetchSpecialDomainSources(ctx, db, client)
		if err != nil {
			return nil, err
		}
	}
	return loadConfigFromQueryer(ctx, db, dnsSnapshots, specialSnapshots)
}

func loadConfigFromQueryer(ctx context.Context, db sqlQueryer, dnsSnapshots []DNSRecordWebSource, specialSnapshots []SpecialDomainSourceSnapshot) (*Config, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := &Config{
		UpstreamProto:        make(map[string]string),
		UpstreamPriority:     make(map[string]int),
		SpecialDomains:       make(map[string]struct{}),
		SpecialDomainMatcher: newSpecialDomainMatcher(),
		DomainPolicies:       make(map[string]DomainPolicy),
		LocalA:               make(map[string][]LocalRecord),
		LocalAAAA:            make(map[string][]LocalRecord),
		DNSRecordIndex:       newDNSRecordWebIndex(),
		DefaultTTL:           60,
		RouteMode:            RouteModeKernel,
		RouteTable:           0,
		RouteIPv4:            true,
		RouteIPv6:            true,
		LookupCIDR:           true,
		ReplyBeforeRoute:     false,
		ListenerFreeBind:     false,
		BGP: BGPSettings{
			MultihopTTL: 1,
		},
	}
	settings, err := readSettingsFrom(ctx, db)
	if err != nil {
		return nil, err
	}
	cfg.DoHListen, err = parseDoHListen(settings["doh_listen"])
	if err != nil {
		return nil, err
	}
	cfg.performance, err = parsePerformanceSettings(settings)
	if err != nil {
		return nil, err
	}
	cfg.WGGatewayV4 = settings["wg_gateway_v4"]
	cfg.WGGatewayV6 = settings["wg_gateway_v6"]
	cfg.WGInterface = settings["wg_interface"]
	routing, err := parseRoutingSettings(settings)
	if err != nil {
		return nil, err
	}
	cfg.RouteMode = routing.Mode
	cfg.RouteTable = routing.Table
	cfg.DefaultIPSet = strings.TrimSpace(settings["default_ipset"])
	cfg.RouteIPv4 = routing.IPv4
	cfg.RouteIPv6 = routing.IPv6
	cfg.BGP = routing.BGP
	if v := strings.TrimSpace(settings["local_record_ttl"]); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid local_record_ttl=%q", v)
		}
		cfg.DefaultTTL = uint32(n)
	}
	if v := strings.TrimSpace(settings["ipset_lookup_cidr"]); v != "" {
		cfg.IPSetLookupCIDR = isTrueString(v)
	}
	if v := strings.TrimSpace(settings["lookup_cidr"]); v != "" {
		cfg.LookupCIDR = isTrueString(v)
	}
	if v := strings.TrimSpace(settings["reply_before_route"]); v != "" {
		cfg.ReplyBeforeRoute = isTrueString(v)
	}
	if v := strings.TrimSpace(settings["listener_freebind"]); v != "" {
		cfg.ListenerFreeBind = isTrueString(v)
	}
	if err := readListenAddrsFrom(ctx, db, cfg); err != nil {
		return nil, err
	}
	if err := readUpstreamsFrom(ctx, db, cfg); err != nil {
		return nil, err
	}
	if err := readForwardZonesFrom(ctx, db, cfg); err != nil {
		return nil, err
	}
	if err := readSpecialDomainsFrom(ctx, db, cfg); err != nil {
		return nil, err
	}

	if err := applySpecialDomainSourcesFrom(ctx, db, cfg, specialSnapshots); err != nil {
		return nil, err
	}
	// DNS-record sources are the lower-priority DNS-answer layer. Persistent
	// database records are read afterwards and retain final priority.
	if err := applyDNSRecordSourcesFrom(ctx, db, cfg, dnsSnapshots); err != nil {
		return nil, err
	}
	if err := readDNSRecordsFrom(ctx, db, cfg); err != nil {
		return nil, err
	}
	if err := cfg.validateDomainPolicies(); err != nil {
		return nil, err
	}
	cfg.DNSRecordIndex.finalize()
	cfg.ListenAddrs = uniqueStrings(cfg.ListenAddrs)
	cfg.Upstreams = uniqueStrings(cfg.Upstreams)
	cfg.compileForwardPolicies()
	cfg.compiledRouteTables = cfg.routeTables()
	cfg.compiledIPSetBases = cfg.ipsetBases()
	summary := summarizeConfig(cfg)
	cfg.compiledSummary = &summary
	return cfg, nil
}

func isTrueString(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func formBoolean(r *http.Request, name string) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	for _, value := range r.PostForm[name] {
		if isTrueString(value) {
			return true
		}
	}
	return false
}

func boolSetting(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func initDB(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);`,
		`DELETE FROM settings WHERE key = 'wg_gateway';`,
		`CREATE TABLE IF NOT EXISTS listen_addrs (id INTEGER PRIMARY KEY AUTOINCREMENT, addr TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1);`,
		`CREATE TABLE IF NOT EXISTS upstreams (id INTEGER PRIMARY KEY AUTOINCREMENT, addr TEXT NOT NULL UNIQUE, proto TEXT NOT NULL DEFAULT 'auto', enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 100);`,
		`CREATE TABLE IF NOT EXISTS forward_zones (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1);`,
		`CREATE TABLE IF NOT EXISTS forward_zone_upstreams (id INTEGER PRIMARY KEY AUTOINCREMENT, zone_id INTEGER NOT NULL, addr TEXT NOT NULL, proto TEXT NOT NULL DEFAULT 'auto', enabled INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 100, UNIQUE(zone_id, addr));`,
		`CREATE INDEX IF NOT EXISTS idx_forward_zone_upstreams_zone ON forward_zone_upstreams(zone_id, enabled, priority, id);`,
		`CREATE TABLE IF NOT EXISTS special_domains (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1);`,
		`CREATE TABLE IF NOT EXISTS special_domain_sources (id INTEGER PRIMARY KEY AUTOINCREMENT, location TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1);`,
		`CREATE TABLE IF NOT EXISTS dns_records (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, type TEXT NOT NULL, value TEXT NOT NULL, ttl INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1);`,
		`CREATE INDEX IF NOT EXISTS idx_dns_records_name_type ON dns_records(name, type, enabled);`,
		`CREATE TABLE IF NOT EXISTS dns_record_sources (id INTEGER PRIMARY KEY AUTOINCREMENT, location TEXT NOT NULL UNIQUE, no_data_only INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1);`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	if err := migrateDomainPolicies(db); err != nil {
		return err
	}
	if err := ensureDNSRecordSourceModeColumn(db); err != nil {
		return err
	}
	if err := seedPerformanceSettings(db); err != nil {
		return err
	}
	return initPolicyDB(db)
}

func readSettings(db *sql.DB) (map[string]string, error) {
	return readSettingsFrom(context.Background(), db)
}

func readSettingsFrom(ctx context.Context, db sqlQueryer) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func readListenAddrs(db *sql.DB, cfg *Config) error {
	return readListenAddrsFrom(context.Background(), db, cfg)
}

func readListenAddrsFrom(ctx context.Context, db sqlQueryer, cfg *Config) error {
	rows, err := db.QueryContext(ctx, `SELECT addr FROM listen_addrs WHERE enabled = 1 ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		if v = strings.TrimSpace(v); v != "" {
			cfg.ListenAddrs = append(cfg.ListenAddrs, v)
		}
	}
	return rows.Err()
}
func readUpstreams(db *sql.DB, cfg *Config) error {
	return readUpstreamsFrom(context.Background(), db, cfg)
}

func readUpstreamsFrom(ctx context.Context, db sqlQueryer, cfg *Config) error {
	rows, err := db.QueryContext(ctx, `SELECT addr, proto, priority FROM upstreams WHERE enabled = 1 ORDER BY priority, id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var addr, proto string
		var priority int
		if err := rows.Scan(&addr, &proto, &priority); err != nil {
			return err
		}
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		proto = strings.ToLower(strings.TrimSpace(proto))
		if proto == "" {
			proto = "auto"
		}
		cfg.Upstreams = append(cfg.Upstreams, addr)
		cfg.UpstreamProto[addr] = proto
		cfg.UpstreamPriority[addr] = priority
	}
	return rows.Err()
}
func readForwardZones(db *sql.DB, cfg *Config) error {
	return readForwardZonesFrom(context.Background(), db, cfg)
}

func readForwardZonesFrom(ctx context.Context, db sqlQueryer, cfg *Config) error {
	rows, err := db.QueryContext(ctx, `SELECT id, domain FROM forward_zones WHERE enabled = 1 ORDER BY length(domain) DESC, domain`)
	if err != nil {
		return err
	}
	defer rows.Close()

	var zones []ForwardZone
	for rows.Next() {
		var zone ForwardZone
		if err := rows.Scan(&zone.ID, &zone.Domain); err != nil {
			return err
		}
		zone.Domain = normalizeName(zone.Domain)
		if zone.Domain == "" {
			continue
		}
		zones = append(zones, zone)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	for i := range zones {
		upRows, err := db.QueryContext(ctx, `SELECT id, addr, proto, priority FROM forward_zone_upstreams WHERE zone_id = ? AND enabled = 1 ORDER BY priority, id`, zones[i].ID)
		if err != nil {
			return err
		}
		for upRows.Next() {
			var upstream ForwardZoneUpstream
			if err := upRows.Scan(&upstream.ID, &upstream.Addr, &upstream.Proto, &upstream.Priority); err != nil {
				_ = upRows.Close()
				return err
			}
			upstream.Addr = strings.TrimSpace(upstream.Addr)
			upstream.Proto = canonicalUpstreamProto(upstream.Proto)
			if upstream.Addr == "" {
				continue
			}
			zones[i].Upstreams = append(zones[i].Upstreams, upstream)
		}
		if err := upRows.Err(); err != nil {
			_ = upRows.Close()
			return err
		}
		_ = upRows.Close()
	}
	cfg.ForwardZones = zones
	return nil
}

func readSpecialDomains(db *sql.DB, cfg *Config) error {
	return readSpecialDomainsFrom(context.Background(), db, cfg)
}

func readSpecialDomainsFrom(ctx context.Context, db sqlQueryer, cfg *Config) error {
	rows, err := db.QueryContext(ctx, `SELECT domain, routing_type, routing_target FROM special_domains WHERE enabled = 1 ORDER BY domain`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v, kind, target string
		if err := rows.Scan(&v, &kind, &target); err != nil {
			return err
		}
		pattern, err := normalizeSpecialDomainPattern(v)
		if err != nil {
			continue
		}
		policy, err := parseDomainPolicy(kind, target)
		if err != nil {
			return fmt.Errorf("domain %s: %w", pattern, err)
		}
		if cfg.DomainPolicies == nil {
			cfg.DomainPolicies = make(map[string]DomainPolicy)
		}
		cfg.DomainPolicies[pattern] = policy
		cfg.SpecialDomains[pattern] = struct{}{}
		if cfg.SpecialDomainMatcher == nil {
			cfg.SpecialDomainMatcher = newSpecialDomainMatcher()
		}
		cfg.SpecialDomainMatcher.Add(pattern)
	}
	return rows.Err()
}
func readDNSRecords(db *sql.DB, cfg *Config) error {
	return readDNSRecordsFrom(context.Background(), db, cfg)
}

func readDNSRecordsFrom(ctx context.Context, db sqlQueryer, cfg *Config) error {
	rows, err := db.QueryContext(ctx, `SELECT id, name, type, value, ttl, enabled FROM dns_records ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	if cfg.DNSRecordIndex == nil {
		cfg.DNSRecordIndex = newDNSRecordWebIndex()
	}

	// The first valid enabled SQLite record for a name/type family replaces the
	// complete external-source family. Further SQLite rows of that family are
	// appended, preserving multi-value local answers.
	persistentFamilies := make(map[string]struct{})
	for rows.Next() {
		var id int64
		var name, typ, value string
		var ttl, enabled int
		if err := rows.Scan(&id, &name, &typ, &value, &ttl, &enabled); err != nil {
			return err
		}

		rawName := strings.TrimSpace(name)
		name = normalizeName(name)
		typ = strings.ToUpper(strings.TrimSpace(typ))
		value = strings.TrimSpace(value)
		state := DNSRecordState{
			ID:         id,
			Name:       name,
			Type:       typ,
			Value:      value,
			Source:     "Database",
			SourceKind: "database",
			Status:     "active",
			Persistent: true,
		}
		if state.Name == "" {
			state.Name = rawName
			if state.Name == "" {
				state.Name = "(empty name)"
			}
		}
		if ttl > 0 {
			state.TTL = uint32(ttl)
		} else {
			state.TTL = cfg.DefaultTTL
			state.DefaultTTL = true
		}
		if enabled == 0 {
			state.Status = "disabled"
			addPersistentDNSRecordState(cfg, state)
			continue
		}
		if name == "" || (typ != "A" && typ != "AAAA") {
			state.Status = "invalid"
			addPersistentDNSRecordState(cfg, state)
			continue
		}

		recordTTL := state.TTL
		var record LocalRecord
		switch typ {
		case "A":
			if value == "" {
				record = LocalRecord{TTL: recordTTL, NoData: true}
			} else {
				ip := net.ParseIP(value)
				if ip == nil || ip.To4() == nil {
					state.Status = "invalid"
					addPersistentDNSRecordState(cfg, state)
					continue
				}
				v4 := ip.To4()
				state.Value = v4.String()
				record = LocalRecord{IP: v4, TTL: recordTTL}
			}
		case "AAAA":
			if value == "" {
				record = LocalRecord{TTL: recordTTL, NoData: true}
			} else {
				ip := net.ParseIP(value)
				if ip == nil || ip.To4() != nil {
					state.Status = "invalid"
					addPersistentDNSRecordState(cfg, state)
					continue
				}
				ip = ip.To16()
				state.Value = ip.String()
				record = LocalRecord{IP: ip, TTL: recordTTL}
			}
		}

		familyKey := name + "\x00" + typ
		if _, exists := persistentFamilies[familyKey]; !exists {
			if typ == "A" {
				delete(cfg.LocalA, name)
			} else {
				delete(cfg.LocalAAAA, name)
			}
			persistentFamilies[familyKey] = struct{}{}
		}
		if typ == "A" {
			cfg.LocalA[name] = append(cfg.LocalA[name], record)
		} else {
			cfg.LocalAAAA[name] = append(cfg.LocalAAAA[name], record)
		}
		addPersistentDNSRecordState(cfg, state)
	}
	return rows.Err()
}

func addPersistentDNSRecordState(cfg *Config, state DNSRecordState) {
	if cfg == nil {
		return
	}
	if cfg.DNSRecordIndex == nil {
		cfg.DNSRecordIndex = newDNSRecordWebIndex()
	}
	key := state.Name
	cfg.DNSRecordIndex.addDomain(key)
	cfg.DNSRecordIndex.Persistent[key] = append(cfg.DNSRecordIndex.Persistent[key], state)
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}
func normalizeForwardZone(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "*.")
	value = strings.TrimPrefix(value, ".")
	value = normalizeName(value)
	if value == "" || value == "*" {
		return "", fmt.Errorf("forward zone cannot be empty or the default root")
	}
	if _, ok := dns.IsDomainName(dns.Fqdn(value)); !ok {
		return "", fmt.Errorf("invalid forward zone %q", value)
	}
	return value, nil
}

func domainMatchesZone(name, zone string) bool {
	name = normalizeName(name)
	zone = normalizeName(zone)
	return name == zone || strings.HasSuffix(name, "."+zone)
}

func defaultUpstreamTargets(cfg *Config) []upstreamTarget {
	if cfg == nil {
		return nil
	}
	out := make([]upstreamTarget, 0, len(cfg.Upstreams))
	for _, addr := range cfg.Upstreams {
		out = append(out, upstreamTarget{Addr: addr, Proto: cfg.UpstreamProto[addr], Priority: cfg.UpstreamPriority[addr]})
	}
	return out
}

func allConfiguredUpstreamTargets(cfg *Config) []upstreamTarget {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []upstreamTarget
	add := func(target upstreamTarget) {
		target.Addr = strings.TrimSpace(target.Addr)
		target.Proto = canonicalUpstreamProto(target.Proto)
		if target.Addr == "" {
			return
		}
		key := upstreamCircuitKey(target.Addr, target.Proto)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, target)
	}
	for _, target := range defaultUpstreamTargets(cfg) {
		add(target)
	}
	for _, zone := range cfg.ForwardZones {
		for _, upstream := range zone.Upstreams {
			add(upstreamTarget{Addr: upstream.Addr, Proto: upstream.Proto, Priority: upstream.Priority})
		}
	}
	return out
}

func forwardZoneUpstreamCount(cfg *Config) int {
	if cfg == nil {
		return 0
	}
	total := 0
	for _, zone := range cfg.ForwardZones {
		total += len(zone.Upstreams)
	}
	return total
}

func summarizeConfig(cfg *Config) configSummaryView {
	if cfg == nil {
		return configSummaryView{}
	}

	if cfg.compiledSummary != nil {
		return *cfg.compiledSummary
	}
	summary := configSummaryView{
		ListenAddrs:          len(cfg.ListenAddrs),
		DefaultUpstreams:     len(cfg.Upstreams),
		ForwardZones:         len(cfg.ForwardZones),
		ForwardUpstreams:     forwardZoneUpstreamCount(cfg),
		SpecialDomains:       len(cfg.SpecialDomains),
		SpecialDomainSources: len(cfg.SpecialDomainSources),
		LocalADomains:        len(cfg.LocalA),
		LocalAAAADomains:     len(cfg.LocalAAAA),
		DNSRecordSources:     len(cfg.DNSRecordSources),
		RouteTableConfigured: cfg.RouteTable,
		RouteTableEffective:  effectiveRouteTable(cfg.RouteTable),
	}

	for _, zone := range cfg.ForwardZones {
		if len(zone.Upstreams) > 0 {
			summary.ActiveForwardZones++
		}
	}
	for _, source := range cfg.SpecialDomainSources {
		if source.Loaded {
			summary.LoadedSpecialDomainSources++
		}
	}
	for _, source := range cfg.DNSRecordSources {
		if source.Loaded {
			summary.LoadedDNSRecordSources++
		}
	}

	localDomains := make(map[string]struct{}, len(cfg.LocalA)+len(cfg.LocalAAAA))
	for name := range cfg.LocalA {
		localDomains[name] = struct{}{}
	}
	for name := range cfg.LocalAAAA {
		localDomains[name] = struct{}{}
	}
	summary.LocalDNSDomains = len(localDomains)
	return summary
}

func buildForwardPolicy(key, domain string, targets []upstreamTarget) forwardPolicy {
	fingerprint := make([]string, 0, len(targets))
	for _, target := range targets {
		fingerprint = append(fingerprint, fmt.Sprintf("%d:%s", target.Priority, upstreamCircuitKey(target.Addr, target.Proto)))
	}
	sort.Strings(fingerprint)
	sorted := append([]upstreamTarget(nil), targets...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Priority < sorted[j].Priority })
	return forwardPolicy{
		Key:       key,
		Domain:    domain,
		CacheKey:  key + "|" + strings.Join(fingerprint, ","),
		Upstreams: sorted,
	}
}

func (cfg *Config) compileForwardPolicies() {
	cfg.defaultPolicy = buildForwardPolicy("default", "", defaultUpstreamTargets(cfg))
	cfg.forwardPolicies = make(map[string]forwardPolicy, len(cfg.ForwardZones))
	for _, zone := range cfg.ForwardZones {
		if len(zone.Upstreams) == 0 {
			continue
		}
		targets := make([]upstreamTarget, 0, len(zone.Upstreams))
		for _, u := range zone.Upstreams {
			targets = append(targets, upstreamTarget{Addr: u.Addr, Proto: u.Proto, Priority: u.Priority})
		}
		cfg.forwardPolicies[zone.Domain] = buildForwardPolicy(zone.Domain, zone.Domain, targets)
	}
}

func forwardPolicyForName(name string, cfg *Config) forwardPolicy {
	name = normalizeName(name)
	if cfg.forwardPolicies != nil {
		for suffix := name; ; {
			if policy, ok := cfg.forwardPolicies[suffix]; ok {
				return policy
			}
			i := strings.IndexByte(suffix, '.')
			if i < 0 {
				break
			}
			suffix = suffix[i+1:]
		}
		return cfg.defaultPolicy
	}
	var best *ForwardZone
	for i := range cfg.ForwardZones {
		zone := &cfg.ForwardZones[i]
		if len(zone.Upstreams) == 0 || !domainMatchesZone(name, zone.Domain) {
			continue
		}
		if best == nil || len(zone.Domain) > len(best.Domain) {
			best = zone
		}
	}
	if best != nil {
		targets := make([]upstreamTarget, 0, len(best.Upstreams))
		for _, upstream := range best.Upstreams {
			targets = append(targets, upstreamTarget{Addr: upstream.Addr, Proto: upstream.Proto, Priority: upstream.Priority})
		}
		return buildForwardPolicy(best.Domain, best.Domain, targets)
	}
	return buildForwardPolicy("default", "", defaultUpstreamTargets(cfg))
}

func uniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
func buildListenerSpecs(addrs []string) []listenerSpec {
	addrs = uniqueStrings(addrs)
	specs := make([]listenerSpec, 0, len(addrs)*2)
	for _, a := range addrs {
		specs = append(specs, listenerSpec{"udp", a}, listenerSpec{"tcp", a})
	}
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].Net != specs[j].Net {
			return specs[i].Net < specs[j].Net
		}
		return specs[i].Addr < specs[j].Addr
	})
	return specs
}

func (a *App) getConfig() *Config {
	if cfg := a.cfgPublished.Load(); cfg != nil {
		return cfg
	}
	return a.cfg // immutable initial configuration
}
func (a *App) bgpStatus(cfg *Config) bgpStatusView {
	view := bgpStatusView{State: "disabled"}
	if cfg == nil {
		return view
	}
	view.Enabled = cfg.RouteMode.UsesBGP()
	view.LocalASN = cfg.BGP.LocalASN
	view.PeerASN = cfg.BGP.PeerASN
	view.PeerAddress = cfg.BGP.PeerAddress
	view.LocalAddress = cfg.BGP.LocalAddress
	view.RouterID = cfg.BGP.RouterID
	view.NextHopV4 = cfg.BGP.NextHopV4
	view.NextHopV6 = cfg.BGP.NextHopV6
	view.MultihopTTL = cfg.BGP.MultihopTTL
	view.RequireEstablished = cfg.BGP.RequireEstablished
	view.PasswordConfigured = cfg.BGP.Password != ""
	if !view.Enabled {
		return view
	}

	status := BGPBackendStatus{}
	if a != nil && a.routeMgr != nil {
		status = a.routeMgr.BGPStatus()
	}
	view.Configured = status.Configured
	view.Established = status.Established
	view.Ready = status.Ready
	view.DesiredPrefixes = status.DesiredPrefixes
	view.AnnouncedPrefixes = status.AnnouncedPrefixes
	if !status.Configured {
		view.State = "unavailable"
	} else if status.Established {
		view.State = "established"
	} else {
		view.State = "down"
	}
	return view
}

func (a *App) setConfig(cfg *Config) { a.cfgPublished.Store(cfg) }

func (a *App) startCacheCleanup() {
	go func() {
		ticker := time.NewTicker(cacheCleanupInterval / cacheShardCount)
		defer ticker.Stop()
		i := 0
		for {
			select {
			case <-a.context().Done():
				return
			case now := <-ticker.C:
				a.responseCache().expireShard(i, now)
				if i%16 == 0 {
					a.upstreamPool.expire()
				}
				if i == 0 && a.routeMgr != nil {
					a.routeMgr.pruneDiagnostics(now)
				}
				i = (i + 1) % cacheShardCount
			}
		}
	}()
}

func currentDNSRecordSourceSnapshots(cfg *Config) []DNSRecordWebSource {
	if cfg == nil || cfg.DNSRecordIndex == nil {
		return nil
	}
	return append([]DNSRecordWebSource(nil), cfg.DNSRecordIndex.Sources...)
}

func currentSpecialDomainSourceSnapshots(cfg *Config) []SpecialDomainSourceSnapshot {
	if cfg == nil {
		return nil
	}
	return append([]SpecialDomainSourceSnapshot(nil), cfg.SpecialDomainSourceSnapshots...)
}

func (a *App) activateReloadedConfig(ctx context.Context, oldCfg, cfg *Config) error {
	if ctx == nil {
		ctx = a.context()
	}
	if a.routeMgr == nil {
		return fmt.Errorf("route manager is not initialized")
	}

	// Publish route-sensitive config and the matching backend set as one
	// generation. Listener reconciliation is deliberately performed after
	// releasing this lock: shutting down a DNS listener waits for in-flight
	// handlers, and those handlers may need a route-generation read lock.
	routeCtx, routeCancel := context.WithTimeout(ctx, routeOperationTimeout)
	defer routeCancel()
	a.routeConfigMu.Lock()
	if err := a.routeMgr.refreshObservedRoutes(routeCtx); err != nil {
		log.Printf("ROUTING_STATE_REFRESH_ERROR error=%v", err)
	}
	if a.ipsetMgr != nil && oldCfg != nil {
		if err := a.ipsetMgr.reconcileConfig(oldCfg, true); err != nil {
			log.Printf("IPSET_RECONCILE_RETRY error=%v", err)
		}
		a.clearRoutingCaches(a.ipsetMgr.takeDeleted())
	}
	oldRoutes := a.routeMgr.snapshotManagedRoutes()
	if sameRouteBackendConfig(oldCfg, cfg) {
		if err := a.routeMgr.reloadBackends(routeCtx, false); err != nil {
			a.routeConfigMu.Unlock()
			return fmt.Errorf("reload route backends after config change: %w", err)
		}
	} else if err := a.routeMgr.ReconfigureBackends(routeCtx, cfg); err != nil {
		a.routeConfigMu.Unlock()
		return fmt.Errorf("reconfigure route backends: %w", err)
	}
	a.setConfig(cfg)
	a.routeMgr.ResetCaches()
	if a.ipsetMgr != nil {
		a.ipsetMgr.setConfiguredFamilies(cfg)
		a.migrateDomainBindings(routeCtx, oldCfg, cfg, oldRoutes)
		a.routeMgr.backendMu.RLock()
		if err := a.routeMgr.syncIPSetRoutesLocked(); err != nil {
			log.Printf("IPSET_ROUTE_PRIORITY_RETRY error=%v", err)
		}
		a.routeMgr.backendMu.RUnlock()
		if err := a.ipsetMgr.reconcileConfig(cfg, true); err != nil {
			log.Printf("IPSET_RECONCILE_RETRY error=%v", err)
		}
		a.clearRoutingCaches(a.ipsetMgr.takeDeleted())
	}
	a.routeConfigMu.Unlock()
	a.syncUpstreamCircuits(cfg)
	a.reconcileListeners()
	logConfig("CONFIG reloaded", cfg)
	return nil
}

func (a *App) reloadConfig() error {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	oldCfg := a.getConfig()
	cfg, err := loadConfigFromDBWithCachedSources(a.db, currentDNSRecordSourceSnapshots(oldCfg), currentSpecialDomainSourceSnapshots(oldCfg))
	if err != nil {
		return err
	}
	if err := a.activateReloadedConfig(a.context(), oldCfg, cfg); err != nil {
		return err
	}
	a.applyLivePerformance(cfg.performance)
	return nil
}

func (a *App) applyConfigMutation(ctx context.Context, mutate func(*sql.Conn) error) (err error) {
	if mutate == nil {
		return fmt.Errorf("config mutation is nil")
	}
	if ctx == nil {
		ctx = a.context()
	}
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	conn, err := a.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite connection: %w", err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("begin sqlite config transaction: %w", err)
	}
	active := true
	defer func() {
		if !active {
			return
		}
		rollbackCtx, cancel := context.WithTimeout(context.Background(), sqliteRollbackLimit)
		defer cancel()
		if _, rollbackErr := conn.ExecContext(rollbackCtx, "ROLLBACK"); rollbackErr != nil && !sqliteNoActiveTransaction(rollbackErr) {
			err = errors.Join(err, fmt.Errorf("rollback sqlite config transaction: %w", rollbackErr))
		}
	}()

	oldCfg := a.getConfig()
	if err := mutate(conn); err != nil {
		return err
	}
	cfg, err := loadConfigFromQueryer(
		ctx,
		conn,
		currentDNSRecordSourceSnapshots(oldCfg),
		currentSpecialDomainSourceSnapshots(oldCfg),
	)
	if err != nil {
		return fmt.Errorf("load candidate config: %w", err)
	}
	if err := a.activateReloadedConfig(ctx, oldCfg, cfg); err != nil {
		return err
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		restoreCtx, cancel := context.WithTimeout(context.Background(), routeOperationTimeout)
		restoreErr := a.activateReloadedConfig(restoreCtx, cfg, oldCfg)
		cancel()
		return errors.Join(fmt.Errorf("commit sqlite config transaction: %w", err), restoreErr)
	}
	active = false
	a.applyLivePerformance(cfg.performance)
	return nil
}

func (a *App) refreshExternalSources(ctx context.Context) error {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()

	client := newDNSRecordSourceClient()
	dnsSnapshots, err := fetchDNSRecordSources(ctx, a.db, client)
	if err != nil {
		return err
	}
	specialSnapshots, err := fetchSpecialDomainSources(ctx, a.db, client)
	if err != nil {
		return err
	}
	oldCfg := a.getConfig()
	cfg, err := loadConfigFromDBWithCachedSources(a.db, dnsSnapshots, specialSnapshots)
	if err != nil {
		return err
	}
	if err := a.activateReloadedConfig(ctx, oldCfg, cfg); err != nil {
		return err
	}
	a.applyLivePerformance(cfg.performance)
	log.Printf("external sources reloaded: dns_record_sources=%d special_domain_sources=%d", len(dnsSnapshots), len(specialSnapshots))
	return nil
}

func (a *App) startListenerRetry() {
	go func() {
		ticker := time.NewTicker(listenerRetryInterval)
		defer ticker.Stop()
		for {
			select {
			case <-a.context().Done():
				return
			case <-ticker.C:
				a.reconcileListeners()
			}
		}
	}()
}

func (a *App) reconcileListeners() {
	a.listenerReconcileMu.Lock()
	defer a.listenerReconcileMu.Unlock()
	cfg := a.getConfig()
	if cfg == nil || a.context().Err() != nil {
		return
	}

	desiredSpecs := buildListenerSpecs(cfg.ListenAddrs)
	if cfg.DoHListen != "" {
		desiredSpecs = append(desiredSpecs, listenerSpec{Net: "doh", Addr: cfg.DoHListen})
	}
	desired := make(map[string]listenerSpec, len(desiredSpecs))
	for _, spec := range desiredSpecs {
		desired[spec.Key()] = spec
	}

	var toStop []*managedListener
	a.srvMu.Lock()
	for key, active := range a.servers {
		_, wanted := desired[key]
		if !wanted || active.FreeBind != cfg.ListenerFreeBind {
			delete(a.servers, key)
			toStop = append(toStop, active)
		}
	}
	for key, pending := range a.pendingListeners {
		_, wanted := desired[key]
		if !wanted || pending.FreeBind != cfg.ListenerFreeBind {
			delete(a.pendingListeners, key)
		}
	}
	a.srvMu.Unlock()

	for _, active := range toStop {
		if err := active.Server.Shutdown(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("listener shutdown error for %s: %v", active.Spec.Key(), err)
		}
	}

	for _, spec := range desiredSpecs {
		key := spec.Key()
		a.srvMu.Lock()
		_, active := a.servers[key]
		previousPending := a.pendingListeners[key]
		a.srvMu.Unlock()
		if active {
			continue
		}

		atomic.AddUint64(&a.listenerBindAttempts, 1)
		srv, err := a.newServer(spec, cfg.ListenerFreeBind)
		now := time.Now()
		if err != nil {
			atomic.AddUint64(&a.listenerBindErrors, 1)
			a.srvMu.Lock()
			pending := a.pendingListeners[key]
			if pending == nil {
				pending = &pendingListener{Spec: spec, FreeBind: cfg.ListenerFreeBind}
				a.pendingListeners[key] = pending
			}
			oldError := pending.LastError
			pending.Attempts++
			pending.LastAttempt = now
			pending.LastError = err.Error()
			attempts := pending.Attempts
			a.srvMu.Unlock()

			if previousPending == nil || oldError != err.Error() || attempts%20 == 0 {
				log.Printf(
					"LISTENER_PENDING network=%s addr=%q freebind=%t attempts=%d retry_in=%s error=%v",
					spec.Net,
					spec.Addr,
					cfg.ListenerFreeBind,
					attempts,
					listenerRetryInterval,
					err,
				)
			}
			continue
		}

		managed := &managedListener{
			Server:    srv,
			Spec:      spec,
			FreeBind:  cfg.ListenerFreeBind,
			StartedAt: now,
		}
		a.srvMu.Lock()
		_, recovered := a.pendingListeners[key]
		delete(a.pendingListeners, key)
		a.servers[key] = managed
		a.srvMu.Unlock()

		atomic.AddUint64(&a.listenerStarts, 1)
		if recovered {
			atomic.AddUint64(&a.listenerRecoveries, 1)
		}
		log.Printf(
			"LISTENER_ACTIVE network=%s addr=%q freebind=%t recovered=%t",
			spec.Net,
			spec.Addr,
			cfg.ListenerFreeBind,
			recovered,
		)
		go a.serveLoop(managed)
	}
}

func enableListenerFreeBind(fd uintptr, network, address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("split listen address %q: %w", address, err)
	}
	host = strings.Trim(host, "[]")
	if zoneIndex := strings.LastIndexByte(host, '%'); zoneIndex >= 0 {
		host = host[:zoneIndex]
	}
	ip := net.ParseIP(host)
	isIPv6 := strings.HasSuffix(network, "6") || (ip != nil && ip.To4() == nil)
	if isIPv6 {
		if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6FreeBind, 1); err != nil {
			return fmt.Errorf("set IPV6_FREEBIND: %w", err)
		}
		return nil
	}
	if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_FREEBIND, 1); err != nil {
		return fmt.Errorf("set IP_FREEBIND: %w", err)
	}
	return nil
}

func listenerListenConfig(freeBind bool) net.ListenConfig {
	lc := net.ListenConfig{}
	if !freeBind {
		return lc
	}
	lc.Control = func(network, address string, raw syscall.RawConn) error {
		var socketErr error
		if err := raw.Control(func(fd uintptr) {
			socketErr = enableListenerFreeBind(fd, network, address)
		}); err != nil {
			return err
		}
		return socketErr
	}
	return lc
}

func (a *App) newServer(spec listenerSpec, freeBind bool) (listenerServer, error) {
	handler := dns.HandlerFunc(a.handleDNS)
	lc := listenerListenConfig(freeBind)
	switch spec.Net {
	case "doh":
		return a.newDoHServer(spec.Addr, freeBind)
	case "udp":
		pc, err := lc.ListenPacket(a.context(), "udp", spec.Addr)
		if err != nil {
			return nil, err
		}
		return &dns.Server{Net: "udp", PacketConn: pc, Handler: handler, UDPSize: 4096}, nil
	case "tcp":
		ln, err := lc.Listen(a.context(), "tcp", spec.Addr)
		if err != nil {
			return nil, err
		}
		return &dns.Server{Net: "tcp", Listener: ln, Handler: handler}, nil
	default:
		return nil, fmt.Errorf("unsupported network %q", spec.Net)
	}
}

func (a *App) serveLoop(active *managedListener) {
	err := active.Server.ActivateAndServe()
	if a.context().Err() != nil {
		return
	}
	if err == nil {
		err = fmt.Errorf("listener stopped unexpectedly")
	}

	key := active.Spec.Key()
	a.srvMu.Lock()
	current, stillActive := a.servers[key]
	if stillActive && current == active {
		delete(a.servers, key)
		a.pendingListeners[key] = &pendingListener{
			Spec:        active.Spec,
			FreeBind:    active.FreeBind,
			LastAttempt: time.Now(),
			LastError:   err.Error(),
		}
	}
	a.srvMu.Unlock()

	if stillActive && current == active {
		log.Printf(
			"LISTENER_EXITED network=%s addr=%q freebind=%t retry_in=%s error=%v",
			active.Spec.Net,
			active.Spec.Addr,
			active.FreeBind,
			listenerRetryInterval,
			err,
		)
	}
}

func (a *App) listenerViews() []listenerView {
	a.srvMu.Lock()
	out := make([]listenerView, 0, len(a.servers)+len(a.pendingListeners))
	for _, active := range a.servers {
		out = append(out, listenerView{
			Net:       active.Spec.Net,
			Addr:      active.Spec.Addr,
			State:     "active",
			FreeBind:  active.FreeBind,
			StartedAt: active.StartedAt.Format(time.RFC3339),
		})
	}
	for _, pending := range a.pendingListeners {
		lastAttempt := "—"
		if !pending.LastAttempt.IsZero() {
			lastAttempt = pending.LastAttempt.Format(time.RFC3339)
		}
		out = append(out, listenerView{
			Net:         pending.Spec.Net,
			Addr:        pending.Spec.Addr,
			State:       "pending",
			FreeBind:    pending.FreeBind,
			Attempts:    pending.Attempts,
			LastAttempt: lastAttempt,
			LastError:   pending.LastError,
		})
	}
	a.srvMu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr != out[j].Addr {
			return out[i].Addr < out[j].Addr
		}
		return out[i].Net < out[j].Net
	})
	return out
}

func (a *App) startHTTP() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handleAdmin)
	mux.HandleFunc("/assets/", serveAdminAsset)
	mux.HandleFunc("/settings", a.handleSettingsPage)
	mux.HandleFunc("/upstreams", a.handleUpstreamsPage)
	mux.HandleFunc("/special-domains", a.handleSpecialDomainsPage)
	mux.HandleFunc("/dns-records", a.handleDNSRecordsPage)
	mux.HandleFunc("/routing", a.handlePolicyPage)
	mux.HandleFunc("/routing/save", a.handlePolicySave)
	mux.HandleFunc("/routing/delete", a.handlePolicyDelete)
	mux.HandleFunc("/routing/import", a.handlePolicyImport)
	mux.HandleFunc("/routing/reconcile", a.handlePolicyReconcile)
	mux.HandleFunc("/reload", a.handleReload)
	mux.HandleFunc("/routes/reload", a.handleRoutesReload)
	mux.HandleFunc("/routes/errors", a.handleRouteErrors)
	mux.HandleFunc("/statistics", a.handleStatistics)
	mux.HandleFunc("/stats", a.handleStatsRedirect)
	mux.HandleFunc("/metrics", a.handleMetrics)
	mux.HandleFunc("/settings/save", a.handleSettingsSave)
	mux.HandleFunc("/settings/performance/save", a.handlePerformanceSave)
	mux.HandleFunc("/listen/add", a.handleListenAdd)
	mux.HandleFunc("/listen/delete", a.handleListenDelete)
	mux.HandleFunc("/upstream/add", a.handleUpstreamAdd)
	mux.HandleFunc("/upstream/delete", a.handleUpstreamDelete)
	mux.HandleFunc("/forward-zone/add", a.handleForwardZoneAdd)
	mux.HandleFunc("/forward-zone/upstream/delete", a.handleForwardZoneUpstreamDelete)
	mux.HandleFunc("/forward-zone/delete", a.handleForwardZoneDelete)
	mux.HandleFunc("/special/add", a.handleSpecialAdd)
	mux.HandleFunc("/special/delete", a.handleSpecialDelete)
	mux.HandleFunc("/special/import", a.handleSpecialImport)
	mux.HandleFunc("/special/export", a.handleSpecialExport)
	mux.HandleFunc("/special/source/add", a.handleSpecialSourceAdd)
	mux.HandleFunc("/special/source/delete", a.handleSpecialSourceDelete)
	mux.HandleFunc("/record/add", a.handleRecordAdd)
	mux.HandleFunc("/record/delete", a.handleRecordDelete)
	mux.HandleFunc("/record/import", a.handleRecordImport)
	mux.HandleFunc("/record/export", a.handleRecordExport)
	mux.HandleFunc("/record/source/add", a.handleRecordSourceAdd)
	mux.HandleFunc("/record/source/update", a.handleRecordSourceUpdate)
	mux.HandleFunc("/record/source/delete", a.handleRecordSourceDelete)
	mux.HandleFunc("/record/sources/refresh", a.handleRecordSourcesRefresh)
	listener, err := net.Listen("tcp", a.adminAddr)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              a.adminAddr,
		Handler:           mux,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
	}
	a.httpServer = server
	go func() {
		log.Printf("admin http listening on %s", a.adminAddr)
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("admin http failed: %v", err)
			if a.cancel != nil {
				a.cancel()
			}
		}
	}()
	return nil
}

func (a *App) Close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	if a.cancel != nil {
		a.cancel()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var errs []error
	if a.pprofServer != nil {
		if err := a.pprofServer.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if a.httpServer != nil {
		if err := a.httpServer.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, fmt.Errorf("shutdown admin HTTP server: %w", err))
		}
	}

	a.listenerReconcileMu.Lock()
	a.srvMu.Lock()
	listeners := make([]*managedListener, 0, len(a.servers))
	for _, active := range a.servers {
		listeners = append(listeners, active)
	}
	a.servers = make(map[string]*managedListener)
	a.pendingListeners = make(map[string]*pendingListener)
	a.srvMu.Unlock()
	for _, active := range listeners {
		if err := active.Server.Shutdown(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, fmt.Errorf("shutdown DNS listener %s: %w", active.Spec.Key(), err))
		}
	}

	a.listenerReconcileMu.Unlock()

	if a.routeEvents != nil {
		a.routeEvents.wg.Wait()
	}
	if a.routeMgr != nil {
		if err := a.routeMgr.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	a.upstreamPool.close()
	if a.dohClient != nil {
		a.dohClient.CloseIdleConnections()
	}
	return errors.Join(errs...)
}

func (a *App) adminPageData(title, path string) (pageData, error) {
	settings, err := readSettings(a.db)
	if err != nil {
		return pageData{}, err
	}
	listenAddrs, err := a.listSimple(`SELECT addr FROM listen_addrs WHERE enabled = 1 ORDER BY id`)
	if err != nil {
		return pageData{}, err
	}
	cfg := a.getConfig()
	var groups []performanceGroupView
	if path == "/settings" {
		groups, err = a.performanceView(settings)
		if err != nil {
			return pageData{}, err
		}
	}
	return pageData{
		PerformanceGroups:    groups,
		Title:                title,
		Path:                 path,
		Config:               cfg,
		Runtime:              summarizeConfig(cfg),
		Settings:             settings,
		ListenAddrs:          listenAddrs,
		ListenerStates:       a.listenerViews(),
		Upstreams:            a.defaultUpstreamViews(cfg),
		ForwardZones:         a.forwardZoneViews(cfg),
		SpecialDomainSources: append([]SpecialDomainSourceState(nil), cfg.SpecialDomainSources...),
		DNSRecordSources:     append([]DNSRecordSourceState(nil), cfg.DNSRecordSources...),
		BGP:                  a.bgpStatus(cfg),
		Message:              a.adminAddr,
	}, nil
}

func (a *App) renderAdminPage(w http.ResponseWriter, r *http.Request, path, title, templateName string) {
	if r.URL.Path != path {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	data, err := a.adminPageData(title, path)
	if err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	if err := renderTemplateResponse(w, http.StatusOK, templateName, data); err != nil {
		renderError(w, http.StatusInternalServerError, err)
	}
}

func (a *App) handleAdmin(w http.ResponseWriter, r *http.Request) {
	a.renderAdminPage(w, r, "/", "Runtime", "admin.html.tmpl")
}

func (a *App) handleSettingsPage(w http.ResponseWriter, r *http.Request) {
	a.renderAdminPage(w, r, "/settings", "Settings", "settings.html.tmpl")
}

func (a *App) handleUpstreamsPage(w http.ResponseWriter, r *http.Request) {
	a.renderAdminPage(w, r, "/upstreams", "Upstreams", "upstreams.html.tmpl")
}

func (a *App) handleSpecialDomainsPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/special-domains" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	data, err := a.adminPageData("Special domains", "/special-domains")
	if err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	page := 1
	if rawPage := strings.TrimSpace(r.URL.Query().Get("page")); rawPage != "" {
		if parsed, parseErr := strconv.Atoi(rawPage); parseErr == nil && parsed > 0 {
			page = parsed
		}
	}
	view, err := loadSpecialDomainPage(a.db, r.URL.Query().Get("q"), page)
	if err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	data.SpecialDomains = view.Patterns
	data.SpecialPolicies = view.Policies
	data.SpecialQuery = view.Query
	data.SpecialSearchError = view.SearchError
	data.SpecialPage = view.Page
	data.SpecialTotalPages = view.TotalPages
	data.SpecialTotalDomains = view.TotalDomains
	data.SpecialHasPrev = view.HasPrev
	data.SpecialHasNext = view.HasNext
	data.SpecialPrevURL = view.PrevURL
	data.SpecialNextURL = view.NextURL
	data.SpecialReturnURL = view.ReturnURL
	if err := renderTemplateResponse(w, http.StatusOK, "special_domains.html.tmpl", data); err != nil {
		renderError(w, http.StatusInternalServerError, err)
	}
}

func (a *App) handleDNSRecordsPage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/dns-records" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	data, err := a.adminPageData("DNS records", "/dns-records")
	if err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	page := 1
	if rawPage := strings.TrimSpace(r.URL.Query().Get("page")); rawPage != "" {
		if parsed, parseErr := strconv.Atoi(rawPage); parseErr == nil && parsed > 0 {
			page = parsed
		}
	}
	query := r.URL.Query().Get("q")
	view := data.Config.DNSRecordIndex.page(query, page, data.Config.DefaultTTL)
	data.RecordDomains = view.Domains
	data.RecordQuery = view.Query
	data.RecordSearchError = view.SearchError
	data.RecordPage = view.Page
	data.RecordTotalPages = view.TotalPages
	data.RecordTotalDomains = view.TotalDomains
	data.RecordHasPrev = view.HasPrev
	data.RecordHasNext = view.HasNext
	data.RecordPrevURL = view.PrevURL
	data.RecordNextURL = view.NextURL
	data.RecordReturnURL = view.ReturnURL
	if err := renderTemplateResponse(w, http.StatusOK, "dns_records.html.tmpl", data); err != nil {
		renderError(w, http.StatusInternalServerError, err)
	}
}

func (a *App) handleStatistics(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/statistics" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	data := a.statsSnapshot()
	data.Title = "Statistics"
	data.Path = "/statistics"
	data.Message = a.adminAddr
	if err := renderTemplateResponse(w, http.StatusOK, "stats.html.tmpl", data); err != nil {
		renderError(w, http.StatusInternalServerError, err)
	}
}

func (a *App) handleStatsRedirect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/stats" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	http.Redirect(w, r, "/statistics", http.StatusPermanentRedirect)
}
func adminReturnPath(r *http.Request, fallback string) string {
	raw := strings.TrimSpace(r.FormValue("return"))
	parsed, err := url.Parse(raw)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" {
		return fallback
	}
	switch parsed.Path {
	case "/", "/settings", "/upstreams", "/special-domains", "/dns-records", "/statistics", "/routing":
		if parsed.RawQuery != "" {
			return parsed.Path + "?" + parsed.RawQuery
		}
		return parsed.Path
	default:
		return fallback
	}
}

func redirectAdmin(w http.ResponseWriter, r *http.Request, fallback string) {
	http.Redirect(w, r, adminReturnPath(r, fallback), http.StatusSeeOther)
}

func (a *App) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	if err := a.reloadConfig(); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/")
}
func (a *App) handleRoutesReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	routeCtx, cancel := context.WithTimeout(r.Context(), routeOperationTimeout)
	defer cancel()
	a.routeConfigMu.Lock()
	err := a.routeMgr.refreshObservedRoutes(routeCtx)
	if err == nil {
		err = a.routeMgr.ReloadBackends(routeCtx)
	}
	if err == nil {
		a.routeMgr.ResetCaches()
		if a.ipsetMgr != nil {
			err = a.ipsetMgr.reconcileConfig(a.getConfig(), true)
			a.clearRoutingCaches(a.ipsetMgr.takeDeleted())
		}
	}
	a.routeConfigMu.Unlock()
	if err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/")
}

func (a *App) handleRouteErrors(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}

	a.routeErrMu.Lock()
	out := append([]routeErrorDiagnostic(nil), a.routeErrorLog...)
	a.routeErrMu.Unlock()

	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		log.Printf("write route error history: %v", err)
	}
}

func (a *App) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	if err := r.ParseForm(); err != nil {
		renderError(w, http.StatusBadRequest, fmt.Errorf("parse settings form: %w", err))
		return
	}

	stored, err := readSettings(a.db)
	if err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	password := r.FormValue("bgp_password")
	switch {
	case formBoolean(r, "bgp_password_clear"):
		password = ""
	case password == "":
		// Never render the configured secret into HTML. An empty password field
		// therefore means "keep the current value" unless clear is selected.
		password = stored["bgp_password"]
	}

	settings := map[string]string{
		"wg_interface":            strings.TrimSpace(r.FormValue("wg_interface")),
		"wg_gateway_v4":           strings.TrimSpace(r.FormValue("wg_gateway_v4")),
		"wg_gateway_v6":           strings.TrimSpace(r.FormValue("wg_gateway_v6")),
		"route_mode":              strings.TrimSpace(r.FormValue("route_mode")),
		"default_route_table":     strings.TrimSpace(r.FormValue("default_route_table")),
		"default_ipset":           strings.TrimSpace(r.FormValue("default_ipset")),
		"route_ipv4":              boolSetting(formBoolean(r, "route_ipv4")),
		"route_ipv6":              boolSetting(formBoolean(r, "route_ipv6")),
		"bgp_local_asn":           strings.TrimSpace(r.FormValue("bgp_local_asn")),
		"bgp_router_id":           strings.TrimSpace(r.FormValue("bgp_router_id")),
		"bgp_peer_address":        strings.TrimSpace(r.FormValue("bgp_peer_address")),
		"bgp_peer_asn":            strings.TrimSpace(r.FormValue("bgp_peer_asn")),
		"bgp_local_address":       strings.TrimSpace(r.FormValue("bgp_local_address")),
		"bgp_next_hop_v4":         strings.TrimSpace(r.FormValue("bgp_next_hop_v4")),
		"bgp_next_hop_v6":         strings.TrimSpace(r.FormValue("bgp_next_hop_v6")),
		"bgp_password":            password,
		"bgp_multihop_ttl":        strings.TrimSpace(r.FormValue("bgp_multihop_ttl")),
		"bgp_require_established": boolSetting(formBoolean(r, "bgp_require_established")),
		"local_record_ttl":        strings.TrimSpace(r.FormValue("local_record_ttl")),
		"lookup_cidr":             boolSetting(formBoolean(r, "lookup_cidr")),
		"ipset_lookup_cidr":       boolSetting(formBoolean(r, "ipset_lookup_cidr")),
		"reply_before_route":      boolSetting(formBoolean(r, "reply_before_route")),
		"listener_freebind":       boolSetting(formBoolean(r, "listener_freebind")),
	}
	// Older settings forms omit this key; do not disable an existing
	// endpoint unless the operator explicitly clears the field.
	if _, exists := r.PostForm["doh_listen"]; exists {
		address, err := parseDoHListen(r.PostForm.Get("doh_listen"))
		if err != nil {
			renderError(w, http.StatusBadRequest, err)
			return
		}
		settings["doh_listen"] = address
	}
	if _, exists := r.PostForm["default_route_table"]; !exists {
		settings["default_route_table"] = strings.TrimSpace(r.FormValue("route_table"))
	}
	if _, exists := r.PostForm["default_ipset"]; !exists {
		settings["default_ipset"] = stored["default_ipset"]
	}
	if _, exists := r.PostForm["ipset_lookup_cidr"]; !exists {
		settings["ipset_lookup_cidr"] = stored["ipset_lookup_cidr"]
	}
	if _, err := parseRoutingSettings(settings); err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}
	if v := settings["local_record_ttl"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			renderError(w, http.StatusBadRequest, fmt.Errorf("invalid local_record_ttl=%q", v))
			return
		}
	}

	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		for k, v := range settings {
			if _, err := conn.ExecContext(r.Context(), `INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/settings")
}

func (a *App) handleListenAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	addr := strings.TrimSpace(r.FormValue("addr"))
	if addr == "" {
		redirectAdmin(w, r, "/settings")
		return
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(r.Context(), `INSERT INTO listen_addrs(addr, enabled) VALUES(?, 1) ON CONFLICT(addr) DO UPDATE SET enabled = 1`, addr)
		return err
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/settings")
}
func (a *App) handleListenDelete(w http.ResponseWriter, r *http.Request) {
	a.handleSimpleDelete(w, r, "/settings", `DELETE FROM listen_addrs WHERE addr = ?`, strings.TrimSpace(r.FormValue("addr")))
}
func (a *App) handleUpstreamAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	addr := strings.TrimSpace(r.FormValue("addr"))
	if addr == "" {
		redirectAdmin(w, r, "/upstreams")
		return
	}
	proto := strings.ToLower(strings.TrimSpace(r.FormValue("proto")))
	if proto == "" {
		proto = "auto"
	}
	if !validUpstreamProto(proto) {
		renderError(w, http.StatusBadRequest, fmt.Errorf("unsupported upstream protocol %q", proto))
		return
	}
	if _, _, err := resolveUpstream(addr, proto); err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(r.Context(), `INSERT INTO upstreams(addr, proto, enabled, priority) VALUES(?, ?, 1, 100) ON CONFLICT(addr) DO UPDATE SET proto = excluded.proto, enabled = 1`, addr, proto)
		return err
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/upstreams")
}
func (a *App) handleUpstreamDelete(w http.ResponseWriter, r *http.Request) {
	a.handleSimpleDelete(w, r, "/upstreams", `DELETE FROM upstreams WHERE addr = ?`, strings.TrimSpace(r.FormValue("addr")))
}
func (a *App) handleForwardZoneAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	domain, err := normalizeForwardZone(r.FormValue("domain"))
	if err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}
	addr := strings.TrimSpace(r.FormValue("addr"))
	if addr == "" {
		renderError(w, http.StatusBadRequest, fmt.Errorf("upstream address is required"))
		return
	}
	proto := canonicalUpstreamProto(r.FormValue("proto"))
	if !validUpstreamProto(proto) {
		renderError(w, http.StatusBadRequest, fmt.Errorf("unsupported upstream protocol %q", proto))
		return
	}
	if _, _, err := resolveUpstream(addr, proto); err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}

	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(r.Context(), `INSERT INTO forward_zones(domain, enabled) VALUES(?, 1) ON CONFLICT(domain) DO UPDATE SET enabled = 1`, domain); err != nil {
			return err
		}
		var zoneID int64
		if err := conn.QueryRowContext(r.Context(), `SELECT id FROM forward_zones WHERE domain = ?`, domain).Scan(&zoneID); err != nil {
			return err
		}
		if _, err := conn.ExecContext(r.Context(), `INSERT INTO forward_zone_upstreams(zone_id, addr, proto, enabled, priority) VALUES(?, ?, ?, 1, 100) ON CONFLICT(zone_id, addr) DO UPDATE SET proto = excluded.proto, enabled = 1`, zoneID, addr, proto); err != nil {
			return err
		}
		return nil
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/upstreams")
}

func (a *App) handleForwardZoneUpstreamDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("id")), 10, 64)
	if err != nil || id <= 0 {
		renderError(w, http.StatusBadRequest, fmt.Errorf("invalid forward-zone upstream id"))
		return
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(r.Context(), `DELETE FROM forward_zone_upstreams WHERE id = ?`, id)
		return err
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/upstreams")
}

func (a *App) handleForwardZoneDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("id")), 10, 64)
	if err != nil || id <= 0 {
		renderError(w, http.StatusBadRequest, fmt.Errorf("invalid forward-zone id"))
		return
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(r.Context(), `DELETE FROM forward_zone_upstreams WHERE zone_id = ?`, id); err != nil {
			return err
		}
		if _, err := conn.ExecContext(r.Context(), `DELETE FROM forward_zones WHERE id = ?`, id); err != nil {
			return err
		}
		return nil
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/upstreams")
}

func (a *App) handleSpecialAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	pattern, err := normalizeSpecialDomainPattern(r.FormValue("domain"))
	if err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}
	policy, err := parseDomainPolicy(r.FormValue("routing_type"), r.FormValue("routing_target"))
	if err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(r.Context(), `INSERT INTO special_domains(domain, enabled, routing_type, routing_target) VALUES(?, 1, ?, ?) ON CONFLICT(domain) DO UPDATE SET enabled=1, routing_type=excluded.routing_type, routing_target=excluded.routing_target`, pattern, policy.Type, policy.Target)
		return err
	}); err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}
	redirectAdmin(w, r, "/special-domains")
}
func (a *App) handleSpecialDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	pattern, err := normalizeSpecialDomainPattern(r.FormValue("domain"))
	if err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}
	a.handleSimpleDelete(w, r, "/special-domains", `DELETE FROM special_domains WHERE domain = ?`, pattern)
}

func (a *App) handleRecordAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	name := normalizeName(r.FormValue("name"))
	rtype := strings.ToUpper(strings.TrimSpace(r.FormValue("type")))
	value := strings.TrimSpace(r.FormValue("value"))
	ttlStr := strings.TrimSpace(r.FormValue("ttl"))
	if name == "" || (rtype != "A" && rtype != "AAAA") {
		redirectAdmin(w, r, "/dns-records")
		return
	}
	if value != "" {
		ip := net.ParseIP(value)
		if ip == nil {
			renderError(w, http.StatusBadRequest, fmt.Errorf("invalid ip"))
			return
		}
		if rtype == "A" && ip.To4() == nil {
			renderError(w, http.StatusBadRequest, fmt.Errorf("A requires IPv4"))
			return
		}
		if rtype == "AAAA" && ip.To4() != nil {
			renderError(w, http.StatusBadRequest, fmt.Errorf("AAAA requires IPv6"))
			return
		}
	}
	ttl := 0
	if ttlStr != "" {
		n, err := strconv.Atoi(ttlStr)
		if err != nil || n < 0 {
			renderError(w, http.StatusBadRequest, fmt.Errorf("invalid ttl"))
			return
		}
		ttl = n
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(r.Context(), `INSERT INTO dns_records(name, type, value, ttl, enabled) VALUES(?, ?, ?, ?, 1)`, name, rtype, value, ttl)
		return err
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/dns-records")
}
func (a *App) handleRecordDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("id")), 10, 64)
	if err != nil {
		renderError(w, http.StatusBadRequest, fmt.Errorf("invalid id"))
		return
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(r.Context(), `DELETE FROM dns_records WHERE id = ?`, id)
		return err
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, "/dns-records")
}
func (a *App) handleSimpleInsert(w http.ResponseWriter, r *http.Request, fallback, query, value string) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	if value == "" {
		redirectAdmin(w, r, fallback)
		return
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(r.Context(), query, value)
		return err
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, fallback)
}
func (a *App) handleSimpleDelete(w http.ResponseWriter, r *http.Request, fallback, query, value string) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	if value == "" {
		redirectAdmin(w, r, fallback)
		return
	}
	if err := a.applyConfigMutation(r.Context(), func(conn *sql.Conn) error {
		_, err := conn.ExecContext(r.Context(), query, value)
		return err
	}); err != nil {
		renderError(w, http.StatusInternalServerError, err)
		return
	}
	redirectAdmin(w, r, fallback)
}

func (a *App) listSimple(query string) ([]string, error) {
	rows, err := a.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (a *App) handleDNS(w dns.ResponseWriter, req *dns.Msg) {
	start := time.Now()
	inflight := a.dnsInflight.Add(1)
	defer func() { a.dnsInflight.Add(-1); a.dnsDuration.since(start) }()
	generation := a.routingGeneration()
	atomic.AddUint64(&a.totalQueries, 1)
	if req == nil || len(req.Question) != 1 {
		respondFORMERR(w, req)
		return
	}
	limit := a.dnsMaxInflight
	if p := a.livePerformance(); p != nil {
		limit = p.dnsMaxInflight
	}
	if limit > 0 && inflight > limit {
		a.rejectDNSOverload(w, req, &a.dnsOverloads)
		return
	}
	q := req.Question[0]
	name := normalizeName(q.Name)
	cfg := a.getConfig()
	if cfg == nil {
		respondSERVFAIL(w, req)
		return
	}
	if resp := localResponseForConfig(req, q, cfg); resp != nil {
		if a.replyWithRouting(w, req, resp, name, generation) {
			atomic.AddUint64(&a.localAnswers, 1)
		}
		return
	}
	policy := forwardPolicyForName(name, cfg)
	key, err := dnsCacheKey(policy, req)
	if err != nil {
		atomic.AddUint64(&a.servfailCount, 1)
		respondSERVFAIL(w, req)
		return
	}
	shareable := shareableDNSRequest(req)
	if shareable {
		now := time.Now()
		if e, ok := a.responseCache().get(key, now); ok {
			atomic.AddUint64(&a.cacheHits, 1)
			a.replyWithRouting(w, req, cachedDNSResponse(e, req.Id, now), name, generation)
			return
		}
	}
	atomic.AddUint64(&a.cacheMisses, 1)
	var resp *dns.Msg
	if shareable {
		// Generation in the flight key prevents new DNS requests from joining
		// work that started before manual route deletion or a configuration change.
		flightKey := strconv.FormatUint(generation, 10) + "|" + key
		v, forwardErr, shared := a.forwardGroup.Do(flightKey, func() (any, error) {
			if e, ok := a.responseCache().get(key, time.Now()); ok {
				return cachedDNSResponse(e, req.Id, time.Now()), nil
			}
			r, e := a.forwardClientDNS(req, policy)
			if e == nil {
				a.cacheResponse(key, r, generation, time.Now())
			}
			return r, e
		})
		if shared {
			atomic.AddUint64(&a.sharedForwards, 1)
		}
		err = forwardErr
		if err == nil {
			resp = v.(*dns.Msg)
			if shared {
				resp = resp.Copy()
			}
		}
	} else {
		resp, err = a.forwardClientDNS(req, policy)
	}
	if err != nil || resp == nil {
		if err == nil {
			err = errors.New("empty upstream DNS response")
		}
		atomic.AddUint64(&a.forwardErrors, 1)
		atomic.AddUint64(&a.servfailCount, 1)
		a.logForwardError(name, q.Qtype, err)
		respondSERVFAIL(w, req)
		return
	}
	if a.replyWithRouting(w, req, resp, name, generation) {
		atomic.AddUint64(&a.forwardedOK, 1)
	}
}

// A normal DNS answer never waits for the routing subsystem's global lock.
// Only enabled special-domain policies enter the generation-checked route path.
func (a *App) replyWithRouting(w dns.ResponseWriter, req, resp *dns.Msg, name string, generation uint64) bool {
	cfg := a.getConfig()
	qtype := req.Question[0].Qtype
	policy, special := cfg.domainPolicy(name)
	if !special || !a.routeEnabledForQuestion(qtype, cfg) {
		a.writeDNSResponse(w, req, resp)
		return true
	}
	// No positive address means no route or ipset work.
	if !hasRouteAnswer(qtype, resp.Answer) {
		a.writeDNSResponse(w, req, resp)
		return true
	}
	if !a.acquireRoutingSlot() {
		a.rejectDNSOverload(w, req, &a.routingOverloads)
		return false
	}
	defer a.routingGate.release()
	fail := func(err error) bool {
		atomic.AddUint64(&a.servfailCount, 1)
		log.Printf("ROUTING_BEFORE_REPLY_ERROR name=%s error=%v", name, err)
		respondSERVFAIL(w, req)
		return false
	}
	if policy.Type == domainIPSet {
		if err := a.applyIPSetAnswerGeneration(name, qtype, resp.Answer, cfg, generation); err != nil {
			return fail(err)
		}
		a.writeDNSResponse(w, req, resp)
		return true
	}
	ips := a.routeIPsFromAnswers(name, qtype, resp.Answer, cfg)
	if len(ips) == 0 {
		a.writeDNSResponse(w, req, resp)
		return true
	}
	if a.routeMgr == nil {
		return fail(errors.New("route manager not initialized"))
	}
	a.rememberRouteAnswer(name, cfg, ips, generation)
	table := policy.table(cfg)
	if cfg.ReplyBeforeRoute {
		a.writeDNSResponse(w, req, resp)
		a.routeMgr.ensureIPsInGeneration(ips, table, generation)
		return true
	}
	if err := a.routeMgr.ensureIPsAndWaitGeneration(ips, table, generation); err != nil {
		return fail(err)
	}
	a.writeDNSResponse(w, req, resp)
	return true
}

func minimumCacheTTL(msg *dns.Msg) (uint32, bool) {
	if msg == nil || len(msg.Answer) == 0 {
		return 0, false
	}
	var minimum uint32
	found := false
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, record := range section {
			if record == nil || record.Header() == nil {
				continue
			}
			switch record.Header().Rrtype {
			case dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG:
				continue
			}
			ttl := record.Header().Ttl
			if !found || ttl < minimum {
				minimum = ttl
				found = true
			}
		}
	}
	return minimum, found
}

func dnsCacheKey(policy forwardPolicy, req *dns.Msg) (string, error) {
	if req == nil || len(req.Question) != 1 {
		return "", fmt.Errorf("DNS cache requires exactly one question")
	}
	if fast, ok := fastDNSCacheKey(policy, req); ok {
		return fast, nil
	}
	copyReq := req.Copy()
	copyReq.Id = 0
	copyReq.Compress = false
	copyReq.Question[0].Name = dns.Fqdn(normalizeName(copyReq.Question[0].Name))
	wire, err := copyReq.Pack()
	if err != nil {
		return "", fmt.Errorf("pack DNS cache key: %w", err)
	}
	digest := sha256.Sum256(wire)
	return policy.CacheKey + "\x00W" + string(digest[:]), nil
}

func cachedDNSResponse(entry cacheEntry, requestID uint16, now time.Time) *dns.Msg {
	if entry.msg == nil {
		return nil
	}
	msg := entry.msg.Copy()
	msg.Id = requestID
	elapsed := uint32(0)
	if !entry.storedAt.IsZero() && now.After(entry.storedAt) {
		elapsedSeconds := uint64(now.Sub(entry.storedAt) / time.Second)
		if elapsedSeconds > uint64(^uint32(0)) {
			elapsed = ^uint32(0)
		} else {
			elapsed = uint32(elapsedSeconds)
		}
	}
	ageRRSection(msg.Answer, elapsed)
	ageRRSection(msg.Ns, elapsed)
	ageRRSection(msg.Extra, elapsed)
	return msg
}

func ageRRSection(records []dns.RR, elapsed uint32) {
	for _, record := range records {
		if record == nil || record.Header() == nil {
			continue
		}
		switch record.Header().Rrtype {
		case dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG:
			// These pseudo-records use the TTL field for protocol metadata rather
			// than cache lifetime and must be copied unchanged.
			continue
		}
		if record.Header().Ttl <= elapsed {
			record.Header().Ttl = 0
		} else {
			record.Header().Ttl -= elapsed
		}
	}
}

func (a *App) localResponse(req *dns.Msg, q dns.Question) *dns.Msg {
	return localResponseForConfig(req, q, a.getConfig())
}
func localResponseForConfig(req *dns.Msg, q dns.Question, cfg *Config) *dns.Msg {
	name := normalizeName(q.Name)
	records := findLocalRecordsForConfig(cfg, name, q.Qtype)
	if len(records) == 0 {
		return nil
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = true
	fqdn := dns.Fqdn(name)
	for _, rec := range records {
		if rec.NoData {
			return resp
		}
	}
	for _, rec := range records {
		switch q.Qtype {
		case dns.TypeA:
			if rec.IP == nil {
				continue
			}
			if v4 := rec.IP.To4(); v4 != nil {
				resp.Answer = append(resp.Answer, &dns.A{Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: rec.TTL}, A: v4})
			}
		case dns.TypeAAAA:
			if rec.IP != nil && rec.IP.To4() == nil {
				resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: rec.TTL}, AAAA: rec.IP})
			}
		}
	}
	return resp
}
func (a *App) findLocalRecords(name string, qtype uint16) []LocalRecord {
	return findLocalRecordsForConfig(a.getConfig(), name, qtype)
}
func findLocalRecordsForConfig(cfg *Config, name string, qtype uint16) []LocalRecord {
	var m map[string][]LocalRecord
	switch qtype {
	case dns.TypeA:
		m = cfg.LocalA
	case dns.TypeAAAA:
		m = cfg.LocalAAAA
	default:
		return nil
	}
	if recs, ok := m[name]; ok && len(recs) > 0 {
		return recs
	}
	for suffix := name; ; {
		i := strings.IndexByte(suffix, '.')
		if i < 0 {
			break
		}
		suffix = suffix[i+1:]
		wc := "*." + suffix
		if recs, ok := m[wc]; ok && len(recs) > 0 {
			return recs
		}
	}
	return nil
}

func newDoHClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: transport}
}

func validUpstreamProto(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "auto", "udp", "dns", "tcp", "tls", "dot", "https", "doh":
		return true
	default:
		return false
	}
}

func canonicalUpstreamProto(proto string) string {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "dns":
		return "udp"
	case "dot":
		return "tls"
	case "doh":
		return "https"
	default:
		return strings.ToLower(strings.TrimSpace(proto))
	}
}

// resolveUpstream converts the database protocol and optional address scheme
// into a canonical protocol and endpoint. Existing address-only entries remain
// compatible: port 853 means DoT, every other port means ordinary UDP DNS.
func resolveUpstream(rawAddr, configuredProto string) (proto, endpoint string, err error) {
	endpoint = strings.TrimSpace(rawAddr)
	if endpoint == "" {
		return "", "", fmt.Errorf("empty upstream address")
	}

	proto = canonicalUpstreamProto(configuredProto)
	if proto == "" {
		proto = "auto"
	}
	if !validUpstreamProto(proto) {
		return "", "", fmt.Errorf("unsupported upstream protocol %q for %q", configuredProto, rawAddr)
	}

	lower := strings.ToLower(endpoint)
	schemeProto := ""
	switch {
	case strings.HasPrefix(lower, "https://"):
		schemeProto = "https"
	case strings.HasPrefix(lower, "doh://"):
		schemeProto = "https"
		endpoint = "https://" + endpoint[len("doh://"):]
	case strings.HasPrefix(lower, "tls://"):
		schemeProto = "tls"
		endpoint = endpoint[len("tls://"):]
	case strings.HasPrefix(lower, "dot://"):
		schemeProto = "tls"
		endpoint = endpoint[len("dot://"):]
	case strings.HasPrefix(lower, "tcp://"):
		schemeProto = "tcp"
		endpoint = endpoint[len("tcp://"):]
	case strings.HasPrefix(lower, "udp://"):
		schemeProto = "udp"
		endpoint = endpoint[len("udp://"):]
	case strings.HasPrefix(lower, "dns://"):
		schemeProto = "udp"
		endpoint = endpoint[len("dns://"):]
	}

	if proto == "auto" && schemeProto != "" {
		proto = schemeProto
	} else if proto != "auto" && schemeProto != "" && proto != schemeProto {
		return "", "", fmt.Errorf("upstream protocol %q conflicts with address %q", configuredProto, rawAddr)
	}

	if proto == "auto" {
		if strings.HasPrefix(strings.ToLower(endpoint), "https://") {
			proto = "https"
		} else if _, port, splitErr := net.SplitHostPort(endpoint); splitErr == nil && port == "853" {
			proto = "tls"
		} else {
			proto = "udp"
		}
	}

	if proto == "https" {
		if !strings.HasPrefix(strings.ToLower(endpoint), "https://") {
			return "", "", fmt.Errorf("DoH upstream must be an https URL: %q", rawAddr)
		}
		return proto, endpoint, nil
	}

	defaultPort := "53"
	if proto == "tls" {
		defaultPort = "853"
	}
	endpoint, err = upstreamAddrWithDefaultPort(endpoint, defaultPort)
	if err != nil {
		return "", "", fmt.Errorf("invalid %s upstream %q: %w", proto, rawAddr, err)
	}
	return proto, endpoint, nil
}

func upstreamAddrWithDefaultPort(addr, defaultPort string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", fmt.Errorf("empty address")
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr, nil
	}
	if ip := net.ParseIP(addr); ip != nil {
		return net.JoinHostPort(addr, defaultPort), nil
	}
	if !strings.Contains(addr, ":") {
		return net.JoinHostPort(addr, defaultPort), nil
	}
	return "", fmt.Errorf("address must be host:port; IPv6 literals must use brackets")
}

func (a *App) exchangeDoH(ctx context.Context, req *dns.Msg, endpoint string) (*dns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("create DoH request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/dns-message")
	httpReq.Header.Set("Accept", "application/dns-message")

	client := a.dohClient
	if client == nil {
		client = newDoHClient()
	}
	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("DoH request: %w", err)
	}
	defer httpResp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 65536))
	if err != nil {
		return nil, fmt.Errorf("read DoH response: %w", err)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, fmt.Errorf("unexpected HTTP status %s", httpResp.Status)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, fmt.Errorf("unpack DoH response: %w", err)
	}
	return resp, nil
}

func exchangeClassicDNS(ctx context.Context, req *dns.Msg, proto, endpoint string) (*dns.Msg, error) {
	network := proto
	client := &dns.Client{Timeout: 5 * time.Second}
	switch proto {
	case "udp":
		client.Net = "udp"
	case "tcp":
		client.Net = "tcp"
	case "tls":
		client.Net = "tcp-tls"
		tlsConfig, err := dotTLSConfig(endpoint)
		if err != nil {
			return nil, err
		}
		client.TLSConfig = tlsConfig
	default:
		return nil, fmt.Errorf("unsupported DNS transport %q", proto)
	}

	resp, _, err := client.ExchangeContext(ctx, req, endpoint)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, fmt.Errorf("empty %s response", network)
	}
	if proto == "udp" && resp.Truncated {
		tcpClient := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
		resp, _, err = tcpClient.ExchangeContext(ctx, req, endpoint)
		if err != nil {
			return nil, fmt.Errorf("UDP response truncated; TCP retry failed: %w", err)
		}
		if resp == nil {
			return nil, fmt.Errorf("UDP response truncated; empty TCP response")
		}
	}
	return resp, nil
}

func dotTLSConfig(endpoint string) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, fmt.Errorf("split DoT endpoint: %w", err)
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return nil, fmt.Errorf("DoT endpoint has an empty host")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: host,
	}, nil
}

func upstreamCircuitKey(rawAddr, configuredProto string) string {
	proto := canonicalUpstreamProto(configuredProto)
	if proto == "" {
		proto = "auto"
	}
	return strings.TrimSpace(rawAddr) + "\x00" + proto
}

func upstreamCircuitProtoLabel(rawAddr, configuredProto string) string {
	proto, _, err := resolveUpstream(rawAddr, configuredProto)
	if err == nil {
		return proto
	}
	proto = canonicalUpstreamProto(configuredProto)
	if proto == "" {
		return "auto"
	}
	return proto
}

func (a *App) syncUpstreamCircuits(cfg *Config) {
	a.upstreamPool.configure(cfg)
	targets := allConfiguredUpstreamTargets(cfg)
	wanted := make(map[string]struct{}, len(targets))

	a.upstreamMu.Lock()
	defer a.upstreamMu.Unlock()
	if a.upstreamCircuits == nil {
		a.upstreamCircuits = make(map[string]*upstreamCircuit)
	}
	for _, target := range targets {
		configuredProto := canonicalUpstreamProto(target.Proto)
		key := upstreamCircuitKey(target.Addr, configuredProto)
		wanted[key] = struct{}{}
		if existing, ok := a.upstreamCircuits[key]; ok {
			existing.RawAddr = strings.TrimSpace(target.Addr)
			existing.ConfiguredProto = configuredProto
			continue
		}
		a.upstreamCircuits[key] = &upstreamCircuit{
			RawAddr:         strings.TrimSpace(target.Addr),
			ConfiguredProto: configuredProto,
			Proto:           upstreamCircuitProtoLabel(target.Addr, configuredProto),
			State:           upstreamCircuitClosed,
		}
	}
	for key := range a.upstreamCircuits {
		if _, ok := wanted[key]; !ok {
			delete(a.upstreamCircuits, key)
		}
	}
}

func upstreamCircuitBackoff(level uint) time.Duration {
	backoff := upstreamCircuitBaseBackoff
	for i := uint(0); i < level && backoff < upstreamCircuitMaxBackoff; i++ {
		if backoff > upstreamCircuitMaxBackoff/2 {
			return upstreamCircuitMaxBackoff
		}
		backoff *= 2
	}
	if backoff > upstreamCircuitMaxBackoff {
		return upstreamCircuitMaxBackoff
	}
	return backoff
}

// beginUpstreamAttempt returns false while an upstream is in its cooldown.
// After the cooldown expires, exactly one caller is admitted as a half-open
// probe; concurrent callers skip that upstream until the probe completes.
func (a *App) beginUpstreamAttempt(rawAddr, configuredProto, resolvedProto string) (upstreamCircuitAttempt, bool, time.Duration) {
	key := upstreamCircuitKey(rawAddr, configuredProto)
	now := time.Now()

	a.upstreamMu.Lock()
	defer a.upstreamMu.Unlock()
	if a.upstreamCircuits == nil {
		a.upstreamCircuits = make(map[string]*upstreamCircuit)
	}
	c, ok := a.upstreamCircuits[key]
	if !ok {
		return upstreamCircuitAttempt{}, false, 0
	}
	if resolvedProto != "" {
		c.Proto = resolvedProto
	}

	switch c.State {
	case upstreamCircuitOpen:
		if now.Before(c.OpenUntil) {
			c.Skipped++
			return upstreamCircuitAttempt{}, false, time.Until(c.OpenUntil)
		}
		c.State = upstreamCircuitHalfOpen
		c.ProbeInFlight = true
		c.HalfOpenProbes++
		log.Printf("UPSTREAM_CIRCUIT_HALF_OPEN upstream=%q proto=%s", c.RawAddr, c.Proto)
		return upstreamCircuitAttempt{Key: key, Generation: c.Generation, HalfOpen: true}, true, 0
	case upstreamCircuitHalfOpen:
		if c.ProbeInFlight {
			c.Skipped++
			return upstreamCircuitAttempt{}, false, 0
		}
		c.ProbeInFlight = true
		c.HalfOpenProbes++
		return upstreamCircuitAttempt{Key: key, Generation: c.Generation, HalfOpen: true}, true, 0
	default:
		return upstreamCircuitAttempt{Key: key, Generation: c.Generation}, true, 0
	}
}

func (a *App) completeUpstreamTransportSuccess(attempt upstreamCircuitAttempt, usefulAnswer bool, latency ...time.Duration) {
	now := time.Now()
	var recovered bool
	var rawAddr, proto string

	a.upstreamMu.Lock()
	c, ok := a.upstreamCircuits[attempt.Key]
	if !ok {
		a.upstreamMu.Unlock()
		return
	}
	if usefulAnswer {
		c.Successes++
		if len(latency) > 0 && latency[0] > 0 {
			if c.RTT == 0 {
				c.RTT = latency[0]
			} else {
				c.RTT += (latency[0] - c.RTT) / 8
			}
		}
	} else {
		c.DNSFailures++
	}
	c.LastSuccess = now
	if attempt.Generation == c.Generation {
		recovered = c.State == upstreamCircuitHalfOpen || c.State == upstreamCircuitOpen
		c.State = upstreamCircuitClosed
		c.ConsecutiveFailures = 0
		c.BackoffLevel = 0
		c.OpenUntil = time.Time{}
		c.ProbeInFlight = false
		c.LastError = ""
		if recovered {
			c.Recoveries++
			c.Generation++
		}
	}
	rawAddr, proto = c.RawAddr, c.Proto
	a.upstreamMu.Unlock()

	if recovered {
		log.Printf("UPSTREAM_CIRCUIT_RECOVERED upstream=%q proto=%s", rawAddr, proto)
	}
}

func (a *App) completeUpstreamSuccess(attempt upstreamCircuitAttempt, latency ...time.Duration) {
	a.completeUpstreamTransportSuccess(attempt, true, latency...)
}

func (a *App) completeUpstreamDNSFailure(attempt upstreamCircuitAttempt) {
	// A DNS SERVFAIL/REFUSED proves that the transport and server are reachable,
	// so it closes the circuit but is not counted as a useful answer. The caller
	// may continue to another upstream without penalizing this circuit.
	a.completeUpstreamTransportSuccess(attempt, false)
}

func (a *App) abandonUpstreamAttempt(attempt upstreamCircuitAttempt) {
	a.upstreamMu.Lock()
	defer a.upstreamMu.Unlock()
	if c := a.upstreamCircuits[attempt.Key]; c != nil && c.Generation == attempt.Generation && attempt.HalfOpen {
		c.ProbeInFlight = false
	}
}

func (a *App) completeUpstreamFailure(attempt upstreamCircuitAttempt, err error) {
	now := time.Now()
	var opened bool
	var rawAddr, proto string
	var failures uint64
	var cooldown time.Duration
	var openUntil time.Time

	a.upstreamMu.Lock()
	c, ok := a.upstreamCircuits[attempt.Key]
	if !ok {
		a.upstreamMu.Unlock()
		return
	}
	c.Failures++
	c.LastFailure = now
	c.LastError = err.Error()
	if attempt.Generation == c.Generation {
		c.ConsecutiveFailures++
		if c.State == upstreamCircuitHalfOpen || c.ConsecutiveFailures >= upstreamFailureThreshold {
			cooldown = upstreamCircuitBackoff(c.BackoffLevel)
			if cooldown < upstreamCircuitMaxBackoff {
				c.BackoffLevel++
			}
			c.State = upstreamCircuitOpen
			c.OpenUntil = now.Add(cooldown)
			c.ProbeInFlight = false
			c.OpenEvents++
			c.Generation++
			opened = true
		}
	}
	rawAddr, proto = c.RawAddr, c.Proto
	failures = c.ConsecutiveFailures
	openUntil = c.OpenUntil
	a.upstreamMu.Unlock()

	if opened {
		log.Printf(
			"UPSTREAM_CIRCUIT_OPEN upstream=%q proto=%s consecutive_failures=%d cooldown=%s open_until=%s error=%v",
			rawAddr,
			proto,
			failures,
			cooldown,
			openUntil.Format(time.RFC3339),
			err,
		)
	}
}

func (a *App) upstreamCircuitSnapshots() []upstreamCircuitSnapshot {
	a.upstreamMu.Lock()
	out := make([]upstreamCircuitSnapshot, 0, len(a.upstreamCircuits))
	for _, c := range a.upstreamCircuits {
		out = append(out, upstreamCircuitSnapshot{
			RTT:                 c.RTT,
			RawAddr:             c.RawAddr,
			ConfiguredProto:     c.ConfiguredProto,
			Proto:               c.Proto,
			State:               c.State,
			ConsecutiveFailures: c.ConsecutiveFailures,
			OpenUntil:           c.OpenUntil,
			Successes:           c.Successes,
			Failures:            c.Failures,
			DNSFailures:         c.DNSFailures,
			Skipped:             c.Skipped,
			OpenEvents:          c.OpenEvents,
			Recoveries:          c.Recoveries,
			HalfOpenProbes:      c.HalfOpenProbes,
			LastSuccess:         c.LastSuccess,
			LastFailure:         c.LastFailure,
			LastError:           c.LastError,
		})
	}
	a.upstreamMu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].RawAddr != out[j].RawAddr {
			return out[i].RawAddr < out[j].RawAddr
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

func (a *App) recordForwardPolicy(policy string, result string) {
	if policy == "" {
		policy = "default"
	}
	a.forwardPolicyMu.Lock()
	if a.forwardPolicyStats == nil {
		a.forwardPolicyStats = make(map[string]*forwardPolicyCounter)
	}
	counter := a.forwardPolicyStats[policy]
	if counter == nil {
		counter = &forwardPolicyCounter{}
		a.forwardPolicyStats[policy] = counter
	}
	switch result {
	case "selected":
		counter.Selected++
	case "success":
		counter.Success++
	case "dns_error":
		counter.DNSFailures++
	case "error":
		counter.Errors++
	}
	a.forwardPolicyMu.Unlock()
}

func (a *App) forwardPolicyViews(cfg *Config) []forwardPolicyView {
	wanted := map[string]struct{}{"default": {}}
	for _, zone := range cfg.ForwardZones {
		if len(zone.Upstreams) > 0 {
			wanted[zone.Domain] = struct{}{}
		}
	}

	a.forwardPolicyMu.Lock()
	out := make([]forwardPolicyView, 0, len(wanted))
	for policy := range wanted {
		view := forwardPolicyView{Policy: policy}
		if counter := a.forwardPolicyStats[policy]; counter != nil {
			view.Selected = counter.Selected
			view.Success = counter.Success
			view.DNSFailures = counter.DNSFailures
			view.Errors = counter.Errors
		}
		out = append(out, view)
	}
	a.forwardPolicyMu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Policy == "default" {
			return true
		}
		if out[j].Policy == "default" {
			return false
		}
		return out[i].Policy < out[j].Policy
	})
	return out
}

func (a *App) forwardDNS(req *dns.Msg) (*dns.Msg, error) {
	cfg := a.getConfig()
	name := ""
	if req != nil && len(req.Question) > 0 {
		name = normalizeName(req.Question[0].Name)
	}
	return a.forwardDNSWithPolicyContext(a.context(), req, forwardPolicyForName(name, cfg))
}

func (a *App) forwardDNSWithPolicy(req *dns.Msg, policy forwardPolicy) (*dns.Msg, error) {
	return a.forwardDNSWithPolicyContext(a.context(), req, policy)
}

func (a *App) forwardDNSWithPolicyContext(ctx context.Context, req *dns.Msg, policy forwardPolicy) (*dns.Msg, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	defer a.upstreamDuration.since(start)
	timeout, adaptive, hedgeDelay := a.upstreamTimeout, a.upstreamAdaptive, a.upstreamHedgeDelay
	if p := a.livePerformance(); p != nil {
		timeout, adaptive, hedgeDelay = p.upstreamTimeout, p.adaptive, p.hedgeDelay
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	a.recordForwardPolicy(policy.Key, "selected")
	if len(policy.Upstreams) == 0 {
		a.recordForwardPolicy(policy.Key, "error")
		if policy.Domain != "" {
			return nil, fmt.Errorf("no upstreams configured for forward zone *.%s", policy.Domain)
		}
		return nil, fmt.Errorf("no default upstreams configured")
	}

	var attemptErrors []string
	var lastRetryableResponse *dns.Msg
	attempted := 0
	targets := a.orderUpstreamTargets(policy.Upstreams, adaptive)
	for i := 0; i < len(targets); {
		if ctx.Err() != nil {
			attemptErrors = append(attemptErrors, ctx.Err().Error())
			break
		}
		// Race only standard queries and only within the same explicit priority.
		// If the global race budget is full, fall back to normal sequential retry.
		if hedgeDelay > 0 && a.hedgeSlots != nil && i+1 < len(targets) && targets[i].Priority == targets[i+1].Priority && shareableDNSRequest(req) && acquireSlot(a.hedgeSlots) {
			outcomes, consumed := a.raceUpstreamsWithDelay(ctx, req, targets[i], targets[i+1], hedgeDelay)
			i += consumed
			for _, r := range outcomes {
				if r.attempted {
					attempted++
				}
				if r.useful {
					a.recordForwardPolicy(policy.Key, "success")
					return r.resp, nil
				}
				if r.resp != nil {
					lastRetryableResponse = r.resp
				}
				if r.err != "" {
					attemptErrors = append(attemptErrors, r.err)
				}
			}
			continue
		}
		r := a.tryUpstream(ctx, req, targets[i])
		i++
		if r.attempted {
			attempted++
		}
		if r.useful {
			a.recordForwardPolicy(policy.Key, "success")
			return r.resp, nil
		}
		if r.resp != nil {
			lastRetryableResponse = r.resp
		}
		if r.err != "" {
			attemptErrors = append(attemptErrors, r.err)
		}
	}

	if lastRetryableResponse != nil {
		a.recordForwardPolicy(policy.Key, "dns_error")
		return lastRetryableResponse, nil
	}
	a.recordForwardPolicy(policy.Key, "error")
	prefix := "default"
	if policy.Domain != "" {
		prefix = "*." + policy.Domain
	}
	if len(attemptErrors) == 0 {
		return nil, fmt.Errorf("forward policy %s has no usable upstreams", prefix)
	}
	if attempted == 0 {
		return nil, fmt.Errorf("all upstream circuits unavailable for policy %s: %s", prefix, strings.Join(attemptErrors, "; "))
	}
	return nil, fmt.Errorf("all attempted upstreams failed for policy %s: %s", prefix, strings.Join(attemptErrors, "; "))
}

func (a *App) logForwardError(name string, qtype uint16, err error) {
	const interval = 10 * time.Second
	now := time.Now()
	a.forwardLogMu.Lock()
	if !a.lastForwardErrorLog.IsZero() && now.Sub(a.lastForwardErrorLog) < interval {
		a.forwardErrorSuppressed++
		a.forwardLogMu.Unlock()
		return
	}
	suppressed := a.forwardErrorSuppressed
	a.forwardErrorSuppressed = 0
	a.lastForwardErrorLog = now
	a.forwardLogMu.Unlock()

	log.Printf(
		"FORWARD_ERROR name=%s qtype=%s suppressed=%d error=%v",
		name,
		dns.TypeToString[qtype],
		suppressed,
		err,
	)
}

func orderedUpstreamTargets(upstreams []upstreamTarget) []upstreamTarget {
	res := append([]upstreamTarget(nil), upstreams...)
	if !sort.SliceIsSorted(res, func(i, j int) bool { return res[i].Priority < res[j].Priority }) {
		sort.SliceStable(res, func(i, j int) bool { return res[i].Priority < res[j].Priority })
	}
	for start := 0; start < len(res); {
		end := start + 1
		for end < len(res) && res[end].Priority == res[start].Priority {
			end++
		}
		rand.Shuffle(end-start, func(i, j int) {
			res[start+i], res[start+j] = res[start+j], res[start+i]
		})
		start = end
	}
	return res
}

func (a *App) routeIPsFromAnswers(name string, qtype uint16, answers []dns.RR, cfg *Config) []net.IP {
	if policy, matched := cfg.domainPolicy(name); !a.routeEnabledForQuestion(qtype, cfg) || !matched || policy.Type != domainRoute {
		return nil
	}
	seen := map[string]struct{}{}
	var ips []net.IP
	for _, rr := range answers {
		var ip net.IP
		switch qtype {
		case dns.TypeA:
			if aRec, ok := rr.(*dns.A); ok && aRec.A != nil {
				ip = aRec.A.To4()
			}
		case dns.TypeAAAA:
			if aaaaRec, ok := rr.(*dns.AAAA); ok && aaaaRec.AAAA != nil && aaaaRec.AAAA.To4() == nil {
				ip = aaaaRec.AAAA.To16()
			}
		}
		if ip == nil {
			continue
		}
		s := ip.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		ips = append(ips, ip)
	}
	return ips
}

func (a *App) routeEnabledForQuestion(qtype uint16, cfg *Config) bool {
	switch qtype {
	case dns.TypeA:
		return cfg.RouteIPv4
	case dns.TypeAAAA:
		return cfg.RouteIPv6
	default:
		return false
	}
}

func (a *App) isSpecial(name string) bool {
	cfg := a.getConfig()
	if cfg == nil {
		return false
	}
	if cfg.SpecialDomainMatcher != nil {
		return cfg.SpecialDomainMatcher.Match(name)
	}
	// Compatibility fallback for tests or callers constructing Config by hand.
	name = normalizeName(name)
	for pattern := range cfg.SpecialDomains {
		matcher := newSpecialDomainMatcher()
		matcher.Add(pattern)
		if matcher.Match(name) {
			return true
		}
	}
	return false
}

func (a *App) lookupCymruTXT(ctx context.Context, queryName string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	req := new(dns.Msg)
	req.SetQuestion(queryName, dns.TypeTXT)
	req.RecursionDesired = true

	cfg := a.getConfig()
	policy := cfg.defaultPolicy
	if cfg.forwardPolicies == nil {
		policy = buildForwardPolicy("default", "", defaultUpstreamTargets(cfg))
	}
	resp, err := a.forwardDNSWithPolicyContext(ctx, req, policy)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("empty Team Cymru DNS response")
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("Team Cymru DNS response code: %s", dns.RcodeToString[resp.Rcode])
	}

	result := make([]string, 0, len(resp.Answer))
	for _, rr := range resp.Answer {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		result = append(result, strings.Join(txt.Txt, ""))
	}
	if len(result) == 0 {
		return nil, errors.New("Team Cymru DNS response contains no TXT records")
	}
	return result, nil
}

const maxUDPResponseSize = 1232

// writeDNSResponse returns a full response to TCP clients. For UDP clients it
// respects the EDNS0 advertised buffer size, defaults to 512 bytes without
// EDNS0, and caps the response at maxUDPResponseSize to avoid IP fragmentation.
// Msg.Truncate sets TC=1 when records have to be omitted, prompting the client
// to retry the same query over TCP.
func writeDNSResponse(w dns.ResponseWriter, req, resp *dns.Msg) error {
	if resp == nil {
		return fmt.Errorf("nil DNS response")
	}
	return writeOwnedDNSResponse(w, req, resp.Copy())
}
func writeOwnedDNSResponse(w dns.ResponseWriter, req, resp *dns.Msg) error {
	if resp == nil {
		return fmt.Errorf("nil DNS response")
	}

	out := resp
	if req != nil {
		out.Id = req.Id
		if shareableDNSRequest(req) && len(out.Question) == 1 {
			out.Question[0] = req.Question[0]
		}
	}

	if !isUDPResponseWriter(w) {
		out.Compress = true
		return w.WriteMsg(out)
	}

	udpSize := dns.MinMsgSize
	if req != nil {
		if opt := req.IsEdns0(); opt != nil {
			udpSize = int(opt.UDPSize())
			if udpSize < dns.MinMsgSize {
				udpSize = dns.MinMsgSize
			}
		}
	}
	if udpSize > maxUDPResponseSize {
		udpSize = maxUDPResponseSize
	}

	// If the response already contains OPT, advertise the limit actually used
	// by this server rather than forwarding the upstream server's buffer size.
	if opt := out.IsEdns0(); opt != nil {
		opt.SetUDPSize(uint16(udpSize))
	}

	out.Truncate(udpSize)
	// Truncate may turn compression off when the uncompressed response fits.
	// Re-enabling it can only make the final UDP payload smaller.
	out.Compress = true
	return w.WriteMsg(out)
}

func (a *App) writeDNSResponse(w dns.ResponseWriter, req, resp *dns.Msg) {
	if err := writeOwnedDNSResponse(w, req, resp); err != nil {
		name := ""
		qtype := uint16(0)
		if req != nil && len(req.Question) > 0 {
			name = normalizeName(req.Question[0].Name)
			qtype = req.Question[0].Qtype
		}
		log.Printf("DNS_WRITE_ERROR name=%s qtype=%d error=%v", name, qtype, err)
	}
}

func isUDPResponseWriter(w dns.ResponseWriter) bool {
	if w == nil {
		return false
	}
	if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		return true
	}
	if addr := w.LocalAddr(); addr != nil {
		return strings.HasPrefix(strings.ToLower(addr.Network()), "udp")
	}
	return false
}

func respondSERVFAIL(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	if req != nil {
		m.SetRcode(req, dns.RcodeServerFailure)
	} else {
		m.Response = true
		m.Rcode = dns.RcodeServerFailure
	}
	if err := writeDNSResponse(w, req, m); err != nil {
		log.Printf("DNS_WRITE_ERROR rcode=SERVFAIL error=%v", err)
	}
}

func respondFORMERR(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	if req != nil {
		m.SetRcode(req, dns.RcodeFormatError)
	} else {
		m.Response = true
		m.Rcode = dns.RcodeFormatError
	}
	if err := writeDNSResponse(w, req, m); err != nil {
		log.Printf("DNS_WRITE_ERROR rcode=FORMERR error=%v", err)
	}
}

func (a *App) resetConntrackForIP(ipString string) {
	addr, err := netip.ParseAddr(ipString)
	if err != nil {
		atomic.AddUint64(&a.conntrackResetErrors, 1)
		log.Printf("CONNTRACK_RESET_ERROR ip=%q error=%v", ipString, err)
		return
	}
	atomic.AddUint64(&a.conntrackResetAttempts, 1)
	a.queueConntrackReset(addr.Unmap())
}

func (a *App) recordRouteAddError(ip, cidr string, routeErr, reloadErr error, recovered bool) {
	a.recordRouteAddErrorForConfig(a.getConfig(), ip, cidr, routeErr, reloadErr, recovered)
}

func (a *App) recordRouteAddErrorForConfig(cfg *Config, ip, cidr string, routeErr, reloadErr error, recovered bool) {
	diag := routeErrorDiagnostic{
		Time:                    time.Now().Format(time.RFC3339Nano),
		Backend:                 KernelRouteBackendName,
		IP:                      ip,
		CIDR:                    cidr,
		Table:                   effectiveRouteTable(cfg.RouteTable),
		Interface:               cfg.WGInterface,
		Error:                   routeErr.Error(),
		ErrorType:               fmt.Sprintf("%T", routeErr),
		RoutePresentAfterReload: recovered,
	}
	if reloadErr != nil {
		diag.SnapshotReloadError = reloadErr.Error()
	}

	var errno syscall.Errno
	if errors.As(routeErr, &errno) {
		diag.Errno = int(errno)
		diag.ErrnoText = errno.Error()
	}

	parsed := normalizeRouteIP(net.ParseIP(ip))
	if parsed == nil {
		if _, dst, err := net.ParseCIDR(cidr); err == nil {
			parsed = normalizeRouteIP(dst.IP)
		}
	}
	if parsed != nil && parsed.To4() != nil {
		diag.Family = "ipv4"
	} else if parsed != nil {
		diag.Family = "ipv6"
	} else {
		diag.Family = "unknown"
	}

	_, dst, dstErr := net.ParseCIDR(cidr)
	if dstErr == nil {
		if gw, ok, gwErr := routeGatewayForCIDR(cfg, dst); gwErr != nil {
			diag.Gateway = "config error: " + gwErr.Error()
		} else if ok {
			diag.Gateway = gw.String()
		} else {
			diag.Gateway = "<direct>"
		}
	}

	var link netlink.Link
	if cfg.WGInterface != "" {
		var err error
		link, err = netlink.LinkByName(cfg.WGInterface)
		if err != nil {
			diag.LinkLookupError = err.Error()
		} else if attrs := link.Attrs(); attrs != nil {
			diag.LinkIndex = attrs.Index
			diag.LinkType = link.Type()
			diag.LinkFlags = attrs.Flags.String()
			diag.LinkOperState = fmt.Sprint(attrs.OperState)

			family := netlink.FAMILY_ALL
			if parsed != nil && parsed.To4() != nil {
				family = netlink.FAMILY_V4
			} else if parsed != nil {
				family = netlink.FAMILY_V6
			}
			addrs, addrErr := netlink.AddrList(link, family)
			if addrErr != nil {
				diag.AddressListError = addrErr.Error()
			} else {
				for _, addr := range addrs {
					diag.InterfaceAddresses = append(diag.InterfaceAddresses, addr.String())
				}
			}
		}
	}

	if parsed != nil {
		family := netlink.FAMILY_V6
		if parsed.To4() != nil {
			family = netlink.FAMILY_V4
		}
		filter := &netlink.Route{Table: diag.Table}
		routes, err := netlink.RouteListFiltered(family, filter, netlink.RT_FILTER_TABLE)
		if err != nil {
			diag.RouteListError = err.Error()
		} else {
			diag.DestinationRoutes = relevantRouteDescriptions(routes, parsed, 16)
			if gw := net.ParseIP(diag.Gateway); gw != nil {
				diag.GatewayRoutes = relevantRouteDescriptions(routes, gw, 16)
			}
		}
	}

	a.routeErrMu.Lock()
	if len(a.routeErrorLog) >= routeErrorHistoryLen {
		copy(a.routeErrorLog, a.routeErrorLog[len(a.routeErrorLog)-routeErrorHistoryLen+1:])
		a.routeErrorLog = a.routeErrorLog[:routeErrorHistoryLen-1]
	}
	a.routeErrorLog = append(a.routeErrorLog, diag)
	a.routeErrMu.Unlock()

	if encoded, err := json.Marshal(diag); err == nil {
		log.Printf("ROUTE_ADD_ERROR %s", encoded)
	} else {
		log.Printf("ROUTE_ADD_ERROR ip=%s cidr=%s err=%v diagnostic_marshal_error=%v", ip, cidr, routeErr, err)
	}
}

func relevantRouteDescriptions(routes []netlink.Route, ip net.IP, limit int) []string {
	if ip == nil || limit <= 0 {
		return nil
	}
	out := make([]string, 0, limit)
	for _, route := range routes {
		if route.Dst != nil && !route.Dst.Contains(ip) {
			continue
		}
		out = append(out, formatRouteDiagnostic(route))
		if len(out) >= limit {
			break
		}
	}
	return out
}

func formatRouteDiagnostic(route netlink.Route) string {
	dst := "default"
	if route.Dst != nil {
		dst = route.Dst.String()
	}
	return fmt.Sprintf(
		"dst=%s gw=%s link_index=%d table=%d scope=%v protocol=%v priority=%d flags=%d",
		dst, routeGatewayString(route.Gw), route.LinkIndex, route.Table, route.Scope, route.Protocol, route.Priority, route.Flags,
	)
}

func formatWebTime(value time.Time) string {
	if value.IsZero() {
		return "—"
	}
	return value.Format(time.RFC3339)
}

func (a *App) upstreamSnapshotMap() map[string]upstreamCircuitSnapshot {
	snapshots := a.upstreamCircuitSnapshots()
	out := make(map[string]upstreamCircuitSnapshot, len(snapshots))
	for _, snapshot := range snapshots {
		out[upstreamCircuitKey(snapshot.RawAddr, snapshot.ConfiguredProto)] = snapshot
	}
	return out
}

func upstreamTargetScopes(cfg *Config) map[string][]string {
	out := make(map[string][]string)
	add := func(target upstreamTarget, scope string) {
		key := upstreamCircuitKey(target.Addr, target.Proto)
		for _, existing := range out[key] {
			if existing == scope {
				return
			}
		}
		out[key] = append(out[key], scope)
	}
	for _, target := range defaultUpstreamTargets(cfg) {
		add(target, "default")
	}
	for _, zone := range cfg.ForwardZones {
		for _, upstream := range zone.Upstreams {
			add(upstreamTarget{Addr: upstream.Addr, Proto: upstream.Proto}, "*."+zone.Domain)
		}
	}
	for key := range out {
		sort.Strings(out[key])
	}
	return out
}

func (a *App) upstreamViewForTarget(target upstreamTarget, scopes []string, snapshots map[string]upstreamCircuitSnapshot) upstreamView {
	configuredProto := canonicalUpstreamProto(target.Proto)
	if configuredProto == "" {
		configuredProto = "auto"
	}
	proto, endpoint, resolveErr := resolveUpstream(target.Addr, configuredProto)
	if resolveErr != nil {
		proto = configuredProto
		endpoint = "invalid: " + resolveErr.Error()
	}
	view := upstreamView{
		Addr:            target.Addr,
		ConfiguredProto: configuredProto,
		Scopes:          strings.Join(scopes, ", "),
		Proto:           proto,
		Endpoint:        endpoint,
		State:           string(upstreamCircuitClosed),
		OpenRemaining:   "—",
		LastSuccess:     "—",
		LastFailure:     "—",
	}
	if snapshot, ok := snapshots[upstreamCircuitKey(target.Addr, configuredProto)]; ok {
		view.State = string(snapshot.State)
		view.ConsecutiveFailures = snapshot.ConsecutiveFailures
		view.Successes = snapshot.Successes
		view.Failures = snapshot.Failures
		view.DNSFailures = snapshot.DNSFailures
		view.Skipped = snapshot.Skipped
		view.OpenEvents = snapshot.OpenEvents
		view.Recoveries = snapshot.Recoveries
		view.HalfOpenProbes = snapshot.HalfOpenProbes
		view.LastSuccess = formatWebTime(snapshot.LastSuccess)
		view.LastFailure = formatWebTime(snapshot.LastFailure)
		view.LastError = snapshot.LastError
		if snapshot.State == upstreamCircuitOpen && snapshot.OpenUntil.After(time.Now()) {
			view.OpenRemaining = time.Until(snapshot.OpenUntil).Truncate(time.Second).String()
		}
	}
	return view
}

func (a *App) defaultUpstreamViews(cfg *Config) []upstreamView {
	snapshots := a.upstreamSnapshotMap()
	out := make([]upstreamView, 0, len(cfg.Upstreams))
	for _, target := range defaultUpstreamTargets(cfg) {
		out = append(out, a.upstreamViewForTarget(target, []string{"default"}, snapshots))
	}
	return out
}

func (a *App) forwardZoneViews(cfg *Config) []forwardZoneView {
	snapshots := a.upstreamSnapshotMap()
	out := make([]forwardZoneView, 0, len(cfg.ForwardZones))
	for _, zone := range cfg.ForwardZones {
		view := forwardZoneView{ID: zone.ID, Domain: zone.Domain, Pattern: "*." + zone.Domain}
		for _, upstream := range zone.Upstreams {
			target := upstreamTarget{Addr: upstream.Addr, Proto: upstream.Proto}
			view.Upstreams = append(view.Upstreams, forwardZoneUpstreamView{
				ID:   upstream.ID,
				View: a.upstreamViewForTarget(target, []string{"*." + zone.Domain}, snapshots),
			})
		}
		out = append(out, view)
	}
	return out
}

func (a *App) upstreamViews(cfg *Config) []upstreamView {
	snapshots := a.upstreamSnapshotMap()
	scopes := upstreamTargetScopes(cfg)
	targets := allConfiguredUpstreamTargets(cfg)
	out := make([]upstreamView, 0, len(targets))
	for _, target := range targets {
		out = append(out, a.upstreamViewForTarget(target, scopes[upstreamCircuitKey(target.Addr, target.Proto)], snapshots))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr != out[j].Addr {
			return out[i].Addr < out[j].Addr
		}
		return out[i].ConfiguredProto < out[j].ConfiguredProto
	})
	return out
}

func (a *App) statsSnapshot() statsData {
	a.routeConfigMu.RLock()
	cfg := a.getConfig()
	summary := summarizeConfig(cfg)
	bgp := a.bgpStatus(cfg)
	routeSnapshot := a.routeMgr.BackendSnapshotSize()
	kernelRouteSnapshot := a.routeMgr.BackendSnapshotSizeByName(KernelRouteBackendName)
	a.routeConfigMu.RUnlock()

	cacheEntries := a.responseCache().len()
	a.srvMu.Lock()
	activeListeners := len(a.servers)
	pendingListeners := len(a.pendingListeners)
	a.srvMu.Unlock()
	listenerStates := a.listenerViews()
	a.routeMgr.ipMu.RLock()
	ipEntries := len(a.routeMgr.ipCache)
	a.routeMgr.ipMu.RUnlock()
	a.routeMgr.cidrMu.RLock()
	cidrEntries := len(a.routeMgr.cidrCache)
	a.routeMgr.cidrMu.RUnlock()
	return statsData{
		Uptime:                     time.Since(a.startedAt).Truncate(time.Second).String(),
		StartedAt:                  a.startedAt.Format(time.RFC3339),
		CacheEntries:               cacheEntries,
		ActiveListeners:            activeListeners,
		PendingListeners:           pendingListeners,
		ListenAddrs:                summary.ListenAddrs,
		Upstreams:                  summary.DefaultUpstreams,
		ForwardZones:               summary.ForwardZones,
		ActiveForwardZones:         summary.ActiveForwardZones,
		ForwardUpstreams:           summary.ForwardUpstreams,
		SpecialDomains:             summary.SpecialDomains,
		SpecialDomainSources:       summary.SpecialDomainSources,
		LoadedSpecialDomainSources: summary.LoadedSpecialDomainSources,
		LocalADomains:              summary.LocalADomains,
		LocalAAAADomains:           summary.LocalAAAADomains,
		LocalDNSDomains:            summary.LocalDNSDomains,
		DNSRecordSources:           summary.DNSRecordSources,
		LoadedDNSRecordSources:     summary.LoadedDNSRecordSources,
		LookupCIDR:                 cfg.LookupCIDR,
		ReplyBeforeRoute:           cfg.ReplyBeforeRoute,
		ListenerFreeBind:           cfg.ListenerFreeBind,
		RouteMode:                  string(cfg.RouteMode),
		RouteIPv4:                  cfg.RouteIPv4,
		RouteIPv6:                  cfg.RouteIPv6,
		RouteTable:                 summary.RouteTableEffective,
		RouteTableConfigured:       summary.RouteTableConfigured,
		BGP:                        bgp,
		WGInterface:                cfg.WGInterface,
		WGGatewayV4:                cfg.WGGatewayV4,
		WGGatewayV6:                cfg.WGGatewayV6,
		RouteSnapshot:              routeSnapshot,
		KernelRouteSnapshot:        kernelRouteSnapshot,
		IPCacheEntries:             ipEntries,
		CIDRCacheEntries:           cidrEntries,
		TotalQueries:               atomic.LoadUint64(&a.totalQueries),
		CacheHits:                  atomic.LoadUint64(&a.cacheHits),
		CacheMisses:                atomic.LoadUint64(&a.cacheMisses),
		LocalAnswers:               atomic.LoadUint64(&a.localAnswers),
		ForwardedOK:                atomic.LoadUint64(&a.forwardedOK),
		ServfailCount:              atomic.LoadUint64(&a.servfailCount),
		RouteAdds:                  atomic.LoadUint64(&a.routeAdds),
		RouteAddErrors:             atomic.LoadUint64(&a.routeAddErrors),
		ForwardErrors:              atomic.LoadUint64(&a.forwardErrors),
		LookupCIDRAttempts:         atomic.LoadUint64(&a.lookupCIDRAttempts),
		LookupCIDRFailed:           atomic.LoadUint64(&a.lookupCIDRFailed),
		RouteQueueDrops:            atomic.LoadUint64(&a.routeQueueDrops),
		ConntrackResetAttempts:     atomic.LoadUint64(&a.conntrackResetAttempts),
		ConntrackResetDeleted:      atomic.LoadUint64(&a.conntrackResetDeleted),
		ConntrackResetErrors:       atomic.LoadUint64(&a.conntrackResetErrors),
		ListenerBindAttempts:       atomic.LoadUint64(&a.listenerBindAttempts),
		ListenerBindErrors:         atomic.LoadUint64(&a.listenerBindErrors),
		ListenerStarts:             atomic.LoadUint64(&a.listenerStarts),
		ListenerRecoveries:         atomic.LoadUint64(&a.listenerRecoveries),
		UpstreamCircuits:           a.upstreamViews(cfg),
		ForwardPolicies:            a.forwardPolicyViews(cfg),
		ListenerStates:             listenerStates,
	}
}

func prometheusLabelValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

func (a *App) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	s := a.statsSnapshot()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	gauge := func(name string, v any, help string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %v\n", name, help, name, name, v)
	}
	counter := func(name string, v uint64, help string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, v)
	}
	if a.policyMgr != nil {
		p := a.policyMgr.metricsSnapshot()
		gauge("dns_route_static_routes_configured", p.routesConfigured, "configured static routes")
		gauge("dns_route_static_routes_active", p.routesActive, "static routes verified or installed in last reconciliation")
		gauge("dns_route_static_routes_pending", p.routesConfigured-p.routesActive, "static routes pending in last reconciliation")
		counter("dns_route_static_routes_restored_total", p.routesRestored, "previously ready static routes repaired by policy manager")
		gauge("dns_route_policy_rules_configured", p.rulesConfigured, "configured policy rules")
		gauge("dns_route_policy_rules_active", p.rulesActive, "policy rules verified or installed in last reconciliation")
		gauge("dns_route_policy_rules_pending", p.rulesConfigured-p.rulesActive, "policy rules pending in last reconciliation")
		counter("dns_route_policy_rules_restored_total", p.rulesRestored, "previously ready policy rules repaired by policy manager")
		counter("dns_route_policy_reconcile_errors_total", p.errors, "failed policy object reconciliation attempts")
	}
	gauge("dns_route_uptime_seconds", int64(time.Since(a.startedAt).Seconds()), "process uptime in seconds")
	gauge("dns_route_cache_entries", s.CacheEntries, "number of cache entries")
	gauge("dns_route_active_listeners", s.ActiveListeners, "number of active listeners")
	gauge("dns_route_pending_listeners", s.PendingListeners, "number of listeners waiting for a successful bind")
	gauge("dns_route_listener_freebind_enabled", boolToInt(s.ListenerFreeBind), "IP_FREEBIND/IPV6_FREEBIND enabled for newly created listeners")
	gauge("dns_route_listener_retry_interval_seconds", int64(listenerRetryInterval.Seconds()), "listener bind retry interval in seconds")
	gauge("dns_route_listen_addrs", s.ListenAddrs, "number of configured listen addresses")
	gauge("dns_route_upstreams", s.Upstreams, "number of configured default upstreams")
	gauge("dns_route_forward_zones", s.ForwardZones, "number of enabled configured conditional forwarding zones")
	gauge("dns_route_active_forward_zones", s.ActiveForwardZones, "number of conditional forwarding zones with at least one enabled upstream")
	gauge("dns_route_forward_zone_upstreams", s.ForwardUpstreams, "number of enabled upstream entries assigned to conditional forwarding zones")
	gauge("dns_route_special_domains", s.SpecialDomains, "number of unique effective special-domain patterns from SQLite and loaded external sources")
	gauge("dns_route_special_domain_sources", s.SpecialDomainSources, "number of enabled configured special-domain sources")
	gauge("dns_route_loaded_special_domain_sources", s.LoadedSpecialDomainSources, "number of special-domain sources present in the active in-memory snapshot")
	gauge("dns_route_local_dns_domains", s.LocalDNSDomains, "number of unique effective local DNS names with A and/or AAAA rules")
	gauge("dns_route_local_a_domains", s.LocalADomains, "number of effective local DNS names with A rules, including NODATA rules")
	gauge("dns_route_local_aaaa_domains", s.LocalAAAADomains, "number of effective local DNS names with AAAA rules, including NODATA rules")
	gauge("dns_route_dns_record_sources", s.DNSRecordSources, "number of enabled configured DNS-record sources")
	gauge("dns_route_loaded_dns_record_sources", s.LoadedDNSRecordSources, "number of DNS-record sources present in the active in-memory snapshot")
	gauge("dns_route_lookup_cidr_enabled", boolToInt(s.LookupCIDR), "Team Cymru BGP prefix lookup enabled; legacy metric name")
	gauge("dns_route_reply_before_route_enabled", boolToInt(s.ReplyBeforeRoute), "reply before route enabled")
	gauge("dns_route_route_ipv4_enabled", boolToInt(s.RouteIPv4), "IPv4 route programming enabled")
	gauge("dns_route_route_ipv6_enabled", boolToInt(s.RouteIPv6), "IPv6 route programming enabled")
	gauge("dns_route_route_table", s.RouteTable, "effective Linux route table; configured value 0 resolves to the main table")
	gauge("dns_route_route_table_configured", s.RouteTableConfigured, "route table value stored in configuration before resolving 0 to the main table")
	fmt.Fprintln(w, "# HELP dns_route_route_mode_info Configured route mode as a one-hot gauge")
	fmt.Fprintln(w, "# TYPE dns_route_route_mode_info gauge")
	for _, mode := range []string{string(RouteModeKernel), string(RouteModeBGP), string(RouteModeKernelBGP)} {
		value := 0
		if s.RouteMode == mode {
			value = 1
		}
		fmt.Fprintf(w, "dns_route_route_mode_info{mode=%q} %d\n", mode, value)
	}
	gauge("dns_route_bgp_enabled", boolToInt(s.BGP.Enabled), "embedded BGP backend enabled")
	gauge("dns_route_bgp_session_established", boolToInt(s.BGP.Established), "BGP peer session is Established")
	gauge("dns_route_bgp_backend_ready", boolToInt(s.BGP.Ready), "BGP backend readiness under the configured established-session policy")
	gauge("dns_route_bgp_desired_prefixes", s.BGP.DesiredPrefixes, "prefixes in the ephemeral desired BGP set")
	gauge("dns_route_bgp_loc_rib_prefixes", s.BGP.AnnouncedPrefixes, "prefixes accepted by the embedded GoBGP Loc-RIB")
	gauge("dns_route_route_snapshot_entries", s.RouteSnapshot, "sum of snapshot entries across active route backends; one prefix can be counted once per backend")
	gauge("dns_route_kernel_route_snapshot_entries", s.KernelRouteSnapshot, "prefixes in the active kernel route backend snapshot")
	gauge("dns_route_route_ip_cache_entries", s.IPCacheEntries, "route manager IP cache entries")
	gauge("dns_route_route_cidr_cache_entries", s.CIDRCacheEntries, "route manager prefix cache entries; legacy metric name")
	counter("dns_route_queries_total", s.TotalQueries, "total DNS queries")
	counter("dns_route_cache_hits_total", s.CacheHits, "cache hits")
	counter("dns_route_cache_misses_total", s.CacheMisses, "cache misses")
	counter("dns_route_local_answers_total", s.LocalAnswers, "local answers")
	counter("dns_route_forwarded_ok_total", s.ForwardedOK, "upstream DNS responses successfully returned after a cache miss, including DNS error rcodes")
	counter("dns_route_servfail_total", s.ServfailCount, "servfail responses")
	counter("dns_route_route_add_total", s.RouteAdds, "successful kernel route replacement operations; legacy metric name")
	counter("dns_route_route_add_errors_total", s.RouteAddErrors, "failed kernel route replacement operations; legacy metric name")
	counter("dns_route_route_queue_drops_total", s.RouteQueueDrops, "route requests dropped because the route worker queue was full")
	counter("dns_route_conntrack_batches_total", atomic.LoadUint64(&a.conntrackBatches), "conntrack table scans grouped by family")
	counter("dns_route_conntrack_reset_attempts_total", s.ConntrackResetAttempts, "conntrack reset attempts after an early DNS reply and route installation")
	counter("dns_route_conntrack_reset_deleted_total", s.ConntrackResetDeleted, "conntrack flows deleted after destination route installation")
	counter("dns_route_conntrack_reset_errors_total", s.ConntrackResetErrors, "conntrack reset errors")
	counter("dns_route_listener_bind_attempts_total", s.ListenerBindAttempts, "listener socket bind attempts")
	counter("dns_route_listener_bind_errors_total", s.ListenerBindErrors, "listener socket bind errors")
	counter("dns_route_listener_starts_total", s.ListenerStarts, "listeners successfully started")
	counter("dns_route_listener_recoveries_total", s.ListenerRecoveries, "pending listeners that later started successfully")
	counter("dns_route_forward_errors_total", s.ForwardErrors, "forward errors")
	a.dnsDuration.write(w, "dns_route_dns_request_duration_seconds", "client DNS request latency")
	a.upstreamDuration.write(w, "dns_route_upstream_request_duration_seconds", "upstream policy execution latency")
	a.cymruDuration.write(w, "dns_route_cymru_lookup_duration_seconds", "actual Cymru resolver calls")
	a.kernelPollDuration.write(w, "dns_route_kernel_reconcile_duration_seconds", "periodic kernel routing state refresh")
	a.ipsetPollDuration.write(w, "dns_route_ipset_reconcile_duration_seconds", "periodic IPSet state refresh")
	if r := a.routeEvents; r != nil {
		h := int64(0)
		if r.isHealthy() {
			h = 1
		}
		gauge("dns_route_route_watch_healthy", h, "Netlink route event subscription health")
		counter("dns_route_route_watch_events_total", r.received.Load(), "Relevant Netlink route notifications")
		counter("dns_route_route_watch_refreshes_total", r.refreshes.Load(), "Event-driven or periodic route snapshot refreshes")
		counter("dns_route_route_watch_failures_total", r.failures.Load(), "Netlink subscription failures")
		counter("dns_route_route_prechecks_skipped_total", r.skippedPrechecks.Load(), "Live route prechecks avoided using observed snapshots")
	}
	if m := a.ipsetMgr; m != nil {
		counter("dns_route_ipset_batches_total", atomic.LoadUint64(&m.batchSuccesses), "Successful batched hash:net operations")
		counter("dns_route_ipset_batch_fallbacks_total", atomic.LoadUint64(&m.batchFailures), "Batch failures replayed as idempotent single operations")
	}
	counter("dns_route_dns_overload_total", atomic.LoadUint64(&a.dnsOverloads), "DNS handlers rejected by the global concurrency limit")
	counter("dns_route_forward_overload_total", atomic.LoadUint64(&a.forwardOverloads), "Unique client forwards rejected by the concurrency limit")
	counter("dns_route_routing_overload_total", atomic.LoadUint64(&a.routingOverloads), "Special-domain handlers rejected by the routing concurrency limit")
	counter("dns_route_upstream_hedged_total", a.hedgedRequests.Load(), "Additional equal-priority upstream requests started")
	counter("dns_route_upstream_hedge_wins_total", a.hedgeWins.Load(), "Successful responses won by the additional upstream")
	gauge("dns_route_dns_inflight_requests", a.dnsInflight.Load(), "DNS requests currently being handled")
	gauge("dns_route_route_queue_length", len(a.routeMgr.queue), "queued asynchronous route work")
	counter("dns_route_cache_evictions_total", atomic.LoadUint64(&a.cacheEvictions), "cache entries evicted by capacity")
	counter("dns_route_singleflight_shared_total", atomic.LoadUint64(&a.sharedForwards), "DNS callers sharing an upstream result")
	c := a.cymruState()
	counter("dns_route_cymru_cache_hits_total", c.hits.Load(), "Cymru cache hits")
	counter("dns_route_cymru_cache_misses_total", c.misses.Load(), "Cymru cache misses")
	counter("dns_route_cymru_lookups_total", c.lookups.Load(), "actual Cymru lookups")
	counter("dns_route_cymru_lookup_failures_total", c.failures.Load(), "failed Cymru lookups")
	counter("dns_route_cymru_shared_total", c.shared.Load(), "Cymru callers sharing a resolver result")
	counter("dns_route_upstream_stream_connections_opened_total", a.upstreamPool.opened.Load(), "TCP or TLS connections opened")
	counter("dns_route_upstream_stream_connections_reused_total", a.upstreamPool.reused.Load(), "TCP or TLS connections reused")

	fmt.Fprintf(w, "# HELP dns_route_lookup_cidr_total Team Cymru BGP prefix lookup counters; legacy metric name\n# TYPE dns_route_lookup_cidr_total counter\n")
	fmt.Fprintf(w, "dns_route_lookup_cidr_total{result=\"attempts\"} %d\n", s.LookupCIDRAttempts)
	fmt.Fprintf(w, "dns_route_lookup_cidr_total{result=\"failed\"} %d\n", s.LookupCIDRFailed)

	fmt.Fprintln(w, "# HELP dns_route_listener_state Current listener state as a one-hot gauge")
	fmt.Fprintln(w, "# TYPE dns_route_listener_state gauge")
	fmt.Fprintln(w, "# HELP dns_route_listener_pending_attempts Number of failed bind attempts for a pending listener")
	fmt.Fprintln(w, "# TYPE dns_route_listener_pending_attempts gauge")
	for _, listener := range s.ListenerStates {
		labels := fmt.Sprintf(
			"network=\"%s\",addr=\"%s\",freebind=\"%t\"",
			prometheusLabelValue(listener.Net),
			prometheusLabelValue(listener.Addr),
			listener.FreeBind,
		)
		for _, state := range []string{"active", "pending"} {
			value := 0
			if listener.State == state {
				value = 1
			}
			fmt.Fprintf(w, "dns_route_listener_state{%s,state=\"%s\"} %d\n", labels, state, value)
		}
		fmt.Fprintf(w, "dns_route_listener_pending_attempts{%s} %d\n", labels, listener.Attempts)
	}

	fmt.Fprintln(w, "# HELP dns_route_forward_policy_selected_total Cache-miss queries forwarded through each outbound policy")
	fmt.Fprintln(w, "# TYPE dns_route_forward_policy_selected_total counter")
	fmt.Fprintln(w, "# HELP dns_route_forward_policy_results_total Forwarding results for each outbound policy")
	fmt.Fprintln(w, "# TYPE dns_route_forward_policy_results_total counter")
	for _, policy := range s.ForwardPolicies {
		label := prometheusLabelValue(policy.Policy)
		fmt.Fprintf(w, "dns_route_forward_policy_selected_total{policy=\"%s\"} %d\n", label, policy.Selected)
		fmt.Fprintf(w, "dns_route_forward_policy_results_total{policy=\"%s\",result=\"success\"} %d\n", label, policy.Success)
		fmt.Fprintf(w, "dns_route_forward_policy_results_total{policy=\"%s\",result=\"dns_error\"} %d\n", label, policy.DNSFailures)
		fmt.Fprintf(w, "dns_route_forward_policy_results_total{policy=\"%s\",result=\"error\"} %d\n", label, policy.Errors)
	}

	gauge("dns_route_upstream_circuit_failure_threshold", upstreamFailureThreshold, "consecutive upstream failures required to open a circuit")
	gauge("dns_route_upstream_circuit_base_backoff_seconds", int64(upstreamCircuitBaseBackoff.Seconds()), "initial upstream circuit cooldown in seconds")
	gauge("dns_route_upstream_circuit_max_backoff_seconds", int64(upstreamCircuitMaxBackoff.Seconds()), "maximum upstream circuit cooldown in seconds")

	fmt.Fprintln(w, "# HELP dns_route_upstream_rtt_seconds EWMA of successful upstream DNS exchange latency")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_rtt_seconds gauge")
	fmt.Fprintln(w, "# HELP dns_route_upstream_circuit_state Current upstream circuit state as a one-hot gauge")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_circuit_state gauge")
	fmt.Fprintln(w, "# HELP dns_route_upstream_circuit_consecutive_failures Consecutive failures in the current circuit generation")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_circuit_consecutive_failures gauge")
	fmt.Fprintln(w, "# HELP dns_route_upstream_circuit_open_until_seconds Unix timestamp until which the upstream circuit remains open")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_circuit_open_until_seconds gauge")
	fmt.Fprintln(w, "# HELP dns_route_upstream_circuit_open_remaining_seconds Remaining upstream circuit cooldown in seconds")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_circuit_open_remaining_seconds gauge")
	fmt.Fprintln(w, "# HELP dns_route_upstream_requests_total Actual network requests sent to each upstream by result")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_requests_total counter")
	fmt.Fprintln(w, "# HELP dns_route_upstream_circuit_skipped_total Requests that skipped an upstream because its circuit was open or probing")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_circuit_skipped_total counter")
	fmt.Fprintln(w, "# HELP dns_route_upstream_circuit_open_total Number of times an upstream circuit opened")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_circuit_open_total counter")
	fmt.Fprintln(w, "# HELP dns_route_upstream_circuit_recoveries_total Successful half-open probes that closed an upstream circuit")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_circuit_recoveries_total counter")
	fmt.Fprintln(w, "# HELP dns_route_upstream_circuit_half_open_probes_total Half-open probe requests admitted for an upstream")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_circuit_half_open_probes_total counter")
	fmt.Fprintln(w, "# HELP dns_route_upstream_last_success_timestamp_seconds Unix timestamp of the last successful upstream request")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_last_success_timestamp_seconds gauge")
	fmt.Fprintln(w, "# HELP dns_route_upstream_last_failure_timestamp_seconds Unix timestamp of the last failed upstream request")
	fmt.Fprintln(w, "# TYPE dns_route_upstream_last_failure_timestamp_seconds gauge")

	now := time.Now()
	for _, upstream := range a.upstreamCircuitSnapshots() {
		labels := fmt.Sprintf("upstream=\"%s\",proto=\"%s\"", prometheusLabelValue(upstream.RawAddr), prometheusLabelValue(upstream.Proto))
		for _, state := range []upstreamCircuitState{upstreamCircuitClosed, upstreamCircuitOpen, upstreamCircuitHalfOpen} {
			value := 0
			if upstream.State == state {
				value = 1
			}
			fmt.Fprintf(w, "dns_route_upstream_circuit_state{%s,state=\"%s\"} %d\n", labels, state, value)
		}
		openUntil := int64(0)
		remaining := float64(0)
		if !upstream.OpenUntil.IsZero() {
			openUntil = upstream.OpenUntil.Unix()
			if upstream.OpenUntil.After(now) {
				remaining = upstream.OpenUntil.Sub(now).Seconds()
			}
		}
		lastSuccess := int64(0)
		if !upstream.LastSuccess.IsZero() {
			lastSuccess = upstream.LastSuccess.Unix()
		}
		lastFailure := int64(0)
		if !upstream.LastFailure.IsZero() {
			lastFailure = upstream.LastFailure.Unix()
		}
		fmt.Fprintf(w, "dns_route_upstream_rtt_seconds{%s} %g\n", labels, upstream.RTT.Seconds())
		fmt.Fprintf(w, "dns_route_upstream_circuit_consecutive_failures{%s} %d\n", labels, upstream.ConsecutiveFailures)
		fmt.Fprintf(w, "dns_route_upstream_circuit_open_until_seconds{%s} %d\n", labels, openUntil)
		fmt.Fprintf(w, "dns_route_upstream_circuit_open_remaining_seconds{%s} %.3f\n", labels, remaining)
		fmt.Fprintf(w, "dns_route_upstream_requests_total{%s,result=\"success\"} %d\n", labels, upstream.Successes)
		fmt.Fprintf(w, "dns_route_upstream_requests_total{%s,result=\"error\"} %d\n", labels, upstream.Failures)
		fmt.Fprintf(w, "dns_route_upstream_requests_total{%s,result=\"dns_error\"} %d\n", labels, upstream.DNSFailures)
		fmt.Fprintf(w, "dns_route_upstream_circuit_skipped_total{%s} %d\n", labels, upstream.Skipped)
		fmt.Fprintf(w, "dns_route_upstream_circuit_open_total{%s} %d\n", labels, upstream.OpenEvents)
		fmt.Fprintf(w, "dns_route_upstream_circuit_recoveries_total{%s} %d\n", labels, upstream.Recoveries)
		fmt.Fprintf(w, "dns_route_upstream_circuit_half_open_probes_total{%s} %d\n", labels, upstream.HalfOpenProbes)
		fmt.Fprintf(w, "dns_route_upstream_last_success_timestamp_seconds{%s} %d\n", labels, lastSuccess)
		fmt.Fprintf(w, "dns_route_upstream_last_failure_timestamp_seconds{%s} %d\n", labels, lastFailure)
	}
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
