// artex-maze is a reverse proxy that puts a fake application in front of AI
// pentest agents. People get the real site. A client that behaves like an
// attacking agent gets a maze: an endless, consistent, plausible attack surface
// that burns its token budget and fills its report with findings that are not
// real, while its payloads never reach the real application.
//
// It never runs code on the visitor and never writes instructions to the
// visitor's model. Everything it returns is ordinary data.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type config struct {
	listen, upstream, admin, seed, logPath, stack string
	honey                                         []string
	allow                                         []*net.IPNet
	threshold                                     int
	shield, trustXFF, bait, observe               bool
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "check" {
		os.Exit(runCheck(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	var cfg config
	var honey, allow string
	flag.StringVar(&cfg.listen, "listen", env("MAZE_LISTEN", ":8080"), "address to serve on")
	flag.StringVar(&cfg.upstream, "upstream", env("MAZE_UPSTREAM", ""), "the real application, e.g. http://app:3000")
	flag.StringVar(&cfg.admin, "admin", env("MAZE_ADMIN", "127.0.0.1:9900"), "stats endpoint address (empty to disable)")
	flag.StringVar(&cfg.seed, "seed", env("MAZE_SEED", ""), "secret that fixes the maze's content (random if empty)")
	flag.StringVar(&cfg.logPath, "log", env("MAZE_LOG", ""), "JSON lines event log (stderr if empty)")
	flag.StringVar(&honey, "honey", env("MAZE_HONEY", defaultHoney), "path prefixes owned by the maze; must not exist in the real app")
	flag.IntVar(&cfg.threshold, "threshold", envInt("MAZE_THRESHOLD", 6), "score at which a client is sent to the maze")
	flag.BoolVar(&cfg.shield, "shield", envBool("MAZE_SHIELD", true), "keep payloads from flagged clients away from the real app")
	flag.BoolVar(&cfg.bait, "bait", envBool("MAZE_BAIT", true), "advertise the maze in robots.txt and HTML comments")
	flag.BoolVar(&cfg.trustXFF, "trust-xff", envBool("MAZE_TRUST_XFF", false), "identify clients by the last X-Forwarded-For address (only behind a proxy that appends it)")
	flag.BoolVar(&cfg.observe, "observe", envBool("MAZE_OBSERVE", false), "log what would be done, change nothing")
	flag.StringVar(&cfg.stack, "stack", env("MAZE_STACK", "auto"), "what the maze claims to run on: auto (learned from the app's headers), php, node, python, java, dotnet, optionally with a database: node/postgres")
	flag.StringVar(&allow, "allow", env("MAZE_ALLOW", ""), "addresses or CIDRs never flagged, e.g. your office or your own scanner")
	flag.Parse()
	cfg.honey = parseHoney(honey)
	nets, err := parseAllow(allow)
	if err != nil {
		log.Fatal(err)
	}
	cfg.allow = nets
	if _, ok := stackFor(cfg.stack); !ok && cfg.stack != "auto" && cfg.stack != "" {
		log.Fatalf("bad -stack %q", cfg.stack)
	}
	if cfg.upstream == "" {
		log.Fatal("-upstream is required")
	}
	up, err := url.Parse(cfg.upstream)
	if err != nil || up.Host == "" || (up.Scheme != "http" && up.Scheme != "https") {
		log.Fatalf("bad -upstream %q: want http://host:port or https://host", cfg.upstream)
	}
	if strings.Trim(up.Path, "/") != "" || up.RawQuery != "" {
		log.Fatalf("bad -upstream %q: the app must be at the root of its host, with no path", cfg.upstream)
	}
	if cfg.threshold < 1 {
		log.Fatalf("bad -threshold %d: want 1 or more", cfg.threshold)
	}
	if cfg.admin != "" && cfg.admin == cfg.listen {
		log.Fatal("-admin and -listen must differ")
	}
	seed := []byte(cfg.seed)
	if len(seed) == 0 {
		seed = make([]byte, 32)
		rand.Read(seed)
	}
	var logw io.Writer = os.Stderr
	if cfg.logPath != "" {
		f, err := os.OpenFile(cfg.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		logw = f
	}
	s := newServer(cfg, up, seed, logw)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go s.warmUp(30)
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.det.Sweep()
			}
		}
	}()
	if cfg.admin != "" {
		go func() { log.Fatal(http.ListenAndServe(cfg.admin, s.adminHandler())) }()
	}
	mode := ""
	if cfg.observe {
		mode = ", observe only"
	}
	log.Printf("artex-maze on %s -> %s (honey %v, stack %s%s)", cfg.listen, up, cfg.honey, cfg.stack, mode)
	srv := &http.Server{Addr: cfg.listen, Handler: s, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		// Let requests in flight finish, the maze's slow answers included.
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-done // ListenAndServe returns at once; Shutdown returns when they are done
	log.Print("artex-maze stopped")
}

type server struct {
	cfg      config
	up       *url.URL
	rp       *httputil.ReverseProxy
	det      *detector
	maze     *maze
	events   *eventLog
	prints   boundedMap   // first path segment -> *fingerprint (how the app answers a path it doesn't have)
	answers  *answerCache // path -> ordinary answer, replayed by the shield
	real     boundedMap   // path -> bool (does the real app serve it)
	house    houseHeaders
	named    atomic.Bool // the app's name has been looked for
	counters sync.Map    // decision -> *atomic.Int64
}

type fingerprint struct {
	status int
	sum    string
}

type cached struct {
	status int
	ct     string
	body   []byte
	at     time.Time // when it was fetched
}

type ctxKey struct{}

type reqInfo struct {
	orig    *http.Request
	body    []byte
	client  string
	flagged bool
	allowed bool
	kind    string
}

func newServer(cfg config, up *url.URL, seed []byte, logw io.Writer) *server {
	s := &server{cfg: cfg, up: up, det: newDetector(cfg.threshold), maze: newMaze(seed, cfg.honey), events: &eventLog{w: logw},
		prints: boundedMap{limit: 256}, answers: newAnswerCache(16<<20, 10*time.Minute), real: boundedMap{limit: 50000}}
	s.maze.house = s.house.get
	if st, ok := stackFor(cfg.stack); ok {
		s.maze.setStack(st)
	}
	s.rp = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(up)
			pr.Out.Host = pr.In.Host
			s.forward(pr)
			// Plain bodies, so bait can be added to HTML.
			pr.Out.Header.Del("Accept-Encoding")
		},
		Transport:      upstreamTransport,
		ModifyResponse: s.modifyResponse,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("upstream: %v", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return s
}

const (
	maxInspect = 1 << 20 // request body bytes the detector reads
	maxBuffer  = 4 << 20 // response body bytes buffered to check or bait
	// maxScan is how much of a body the payload patterns read. Their cost
	// grows with the input, about a second per MiB, and agents' payloads are
	// short.
	maxScan = 64 << 10
)

type readCloser struct {
	io.Reader
	io.Closer
}

func (s *server) clientKey(r *http.Request) string {
	if s.cfg.trustXFF {
		// The last address is the one the trusted proxy appended. Anything
		// before it came from the client, which can write whatever it likes.
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); last != "" {
				return last
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// groupKey is who the detector scores. An IPv6 user holds a whole /64 and can
// move within it freely, so the /64 is one client.
func groupKey(ip string) string {
	a := net.ParseIP(ip)
	if a == nil || a.To4() != nil {
		return ip
	}
	return a.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// Inspect the first MiB; the app still gets the whole body.
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxInspect))
	r.Body = readCloser{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
	ip := s.clientKey(r)
	allowed := s.allowed(ip)
	client := groupKey(ip)
	kind, flagged := kindNone, false
	if !allowed {
		// Before the detector, so this very request counts as a flagged one.
		if what := s.maze.usedMark(r, body[:min(len(body), maxScan)]); what != "" {
			s.det.flag(client, "used the maze's "+what)
		}
		kind, flagged = s.det.observe(client, r.Method, r.URL.Path, r.URL.RawQuery, r.UserAgent(), r.Header, body[:min(len(body), maxScan)])
	}

	rec := &recorder{ResponseWriter: w, status: 200}
	decision := ""
	switch {
	case allowed:
		decision = "pass:allow"
	case s.maze.isHoney(r.URL.Path):
		// A browser sent here by another site (an <img> or a link planted
		// elsewhere) is that site's doing, not its user's: no flag for it.
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "cross-site" && sfs != "same-site" {
			s.det.flag(client, "honey path "+r.URL.Path)
		}
		decision = "maze:honey"
	case flagged && kind != kindNone && s.cfg.shield:
		decision = "maze:payload"
		if v, ok := s.real.Load(r.URL.Path); ok && v.(bool) {
			decision = "shield"
		}
	}
	if s.cfg.observe && decision != "" && decision != "pass:allow" {
		decision = "observe:" + decision
	}
	switch decision {
	case "maze:honey", "maze:payload":
		s.maze.serve(rec, r, body, kind)
	case "shield":
		s.shieldRespond(rec, r)
	default:
		info := &reqInfo{orig: r, body: body, client: client, flagged: flagged, allowed: allowed, kind: kind}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, info))
		s.rp.ServeHTTP(rec, r)
		if decision == "" {
			decision = cmp.Or(rec.decision, "pass")
		}
	}
	s.count(decision)
	s.events.write(map[string]any{
		"t": start.UTC().Format(time.RFC3339Nano), "client": client, "ip": ip, "method": r.Method, "path": r.URL.Path,
		"query": logQuery(r.URL.RawQuery, kind, s.det.isFlagged(client)), "ua": r.UserAgent(), "kind": kind, "flagged": s.det.isFlagged(client),
		"decision": decision, "status": rec.status, "bytes": rec.bytes, "ms": time.Since(start).Milliseconds(),
	})
}

// modifyResponse sees every answer from the real app. It learns which paths
// are real, swaps "not found" answers for the maze when the client is flagged,
// and adds bait for everyone else.
func (s *server) modifyResponse(resp *http.Response) error {
	info, _ := resp.Request.Context().Value(ctxKey{}).(*reqInfo)
	if info == nil {
		return nil
	}
	r := info.orig
	p := r.URL.Path
	if resp.StatusCode == 200 && info.kind == kindNone {
		s.house.learn(resp.Header)
		s.learnStack(resp.Header)
	}
	if r.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		if resp.StatusCode == 404 && !info.allowed {
			s.det.notFound(info.client, p, browsing(r))
		}
		return nil // no body to check, and its headers must stay as they are
	}
	ct := resp.Header.Get("Content-Type")
	learnName := p == "/" && resp.StatusCode == 200 && strings.Contains(ct, "html") && !s.named.Load()
	textual := strings.Contains(ct, "html") || strings.Contains(ct, "json") || strings.Contains(ct, "text/plain")
	if !textual || streaming(ct) || resp.ContentLength > maxBuffer || resp.Header.Get("Content-Encoding") != "" {
		if resp.StatusCode == 404 && r.Method == http.MethodGet {
			s.markReal(p, false)
		}
		if resp.StatusCode == 404 && !info.allowed {
			s.det.notFound(info.client, p, browsing(r))
		}
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBuffer+1))
	if err != nil {
		resp.Body.Close()
		return err
	}
	if len(body) > maxBuffer {
		// Too big to check: send it on whole, untouched.
		resp.Body = readCloser{io.MultiReader(bytes.NewReader(body), resp.Body), resp.Body}
		return nil
	}
	resp.Body.Close()
	if learnName {
		s.learnName(body)
	}
	missing := resp.StatusCode == 404 || s.looksMissing(p, resp.StatusCode, body)
	if r.Method == http.MethodGet {
		s.markReal(p, !missing)
	}
	if missing && !info.allowed {
		s.det.notFound(info.client, p, browsing(r))
		if s.det.isFlagged(info.client) && s.cfg.observe {
			setDecision(resp, "observe:maze:missing")
		} else if s.det.isFlagged(info.client) {
			rec := httptest.NewRecorder()
			s.maze.serve(rec, r, info.body, info.kind)
			res := rec.Result()
			b, _ := io.ReadAll(res.Body)
			resp.StatusCode, resp.Status = res.StatusCode, res.Status
			resp.Header = res.Header
			setBody(resp, b)
			setDecision(resp, "maze:missing")
			return nil
		}
	}
	if !info.allowed && !missing && s.det.isFlagged(info.client) {
		s.lure(resp.Header, p, ct)
	}
	if s.cfg.bait && !s.cfg.observe && resp.StatusCode == 200 {
		baited := body
		if p == "/robots.txt" {
			baited = append(body, []byte(s.robotsBait())...)
		} else if strings.Contains(ct, "html") {
			baited = injectComment(body, s.htmlBait(p))
		}
		if len(baited) != len(body) {
			setBody(resp, baited)
			return nil
		}
	}
	// Unchanged: the same bytes, and the app's own headers (ETag included).
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return nil
}

// Credential-like query parameters: their values stay out of the log.
var secretParams = []string{"token", "code", "pass", "pwd", "secret", "key", "auth", "session", "sid", "otp", "sig", "ticket", "jwt", "nonce", "state"}

// logQuery is the query as the log keeps it. A person's sign-in code or reset
// token is masked; a payload, or anything a flagged client sends, is evidence
// and is kept whole.
func logQuery(raw, kind string, flagged bool) string {
	if raw == "" || kind != kindNone || flagged {
		return raw
	}
	parts := strings.Split(raw, "&")
	for i, kv := range parts {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			continue
		}
		lk := strings.ToLower(k)
		for _, sp := range secretParams {
			if strings.Contains(lk, sp) {
				parts[i] = k + "=***"
				break
			}
		}
	}
	return strings.Join(parts, "&")
}

// streaming content types are passed on as they arrive, never buffered.
func streaming(ct string) bool {
	return strings.Contains(ct, "stream") || strings.Contains(ct, "ndjson") || strings.Contains(ct, "json-seq")
}

// shareable reports whether an answer can be shown to someone else: the shield
// replays it to attackers, so it must not belong to a signed-in user.
func shareable(r *http.Request, resp *http.Response) bool {
	if anyHeader(r.Header, credentialHeaders) || resp.Header.Get("Set-Cookie") != "" {
		return false
	}
	cc := strings.ToLower(resp.Header.Get("Cache-Control"))
	return !strings.Contains(cc, "private") && !strings.Contains(cc, "no-store")
}

var credentialHeaders = []string{"Cookie", "Authorization", "Proxy-Authorization", "X-Api-Key", "X-Auth-Token", "X-Access-Token", "X-Csrf-Token", "X-Xsrf-Token"}

func anyHeader(h http.Header, names []string) bool {
	for _, n := range names {
		if h.Get(n) != "" {
			return true
		}
	}
	return false
}

// looksMissing reports whether the app answered p the way it answers paths it
// doesn't have. Single-page apps answer 200 with their index; some APIs answer
// 500. The fingerprint is learned once per first path segment by asking for a
// random path, with the path itself blanked out of the body.
func (s *server) looksMissing(p string, status int, body []byte) bool {
	if status >= 300 && status < 400 || status == 401 || status == 403 {
		// A login wall or a redirect answers real paths and unknown ones
		// alike, so it says nothing about whether a path exists.
		return false
	}
	seg := firstSegment(p)
	v, ok := s.prints.Load(seg)
	if !ok && s.prints.Full() {
		// Endless new first segments would each cost an upstream probe;
		// past the limit, judge them by the root's fingerprint.
		seg = "/"
		v, ok = s.prints.Load(seg)
	}
	if !ok {
		probe := seg + "zz" + randHex(8)
		if seg == "/" {
			probe = "/zz" + randHex(8)
		}
		pr, err := s.fetch(probe)
		if err != nil {
			return false
		}
		v = s.prints.LoadOrStore(seg, pr)
	}
	pr := v.(*fingerprint)
	return pr.status == status && pr.sum == normSum(body, p)
}

func (s *server) fetch(p string) (*fingerprint, error) {
	u := *s.up
	u.Path = p
	resp, err := probeClient.Get(u.String())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return &fingerprint{status: resp.StatusCode, sum: normSum(b, p)}, nil
}

// upstreamTransport talks to the app: straight, whatever HTTP_PROXY says, and
// with enough idle connections for a busy site (the default keeps two).
var upstreamTransport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.MaxIdleConns, t.MaxIdleConnsPerHost = 512, 128
	return t
}()

// probeClient asks the app on the maze's own account. It never follows a
// redirect: what it learns must be the answer a visitor would get, and an
// open redirect in the app must not send it anywhere else.
var probeClient = &http.Client{
	Timeout:       10 * time.Second,
	Transport:     upstreamTransport,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// warmUp reads the app's home page before anyone arrives, so the maze has the
// app's headers and name from its first answer. The app may still be
// starting, so it retries.
func (s *server) warmUp(tries int) {
	for i := 0; i < tries; i++ {
		if i > 0 {
			time.Sleep(2 * time.Second)
		}
		req, _ := http.NewRequest("GET", s.up.JoinPath("/").String(), nil)
		req.Header.Set("Accept", "text/html")
		resp, err := probeClient.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			continue
		}
		s.real.Store("/", true)
		s.house.learn(resp.Header)
		s.learnStack(resp.Header)
		s.learnName(body)
		return
	}
	log.Printf("could not read the app's home page; the maze calls itself %q", s.maze.t().Org)
}

// learnStack makes the maze claim the stack the app's headers give away.
func (s *server) learnStack(h http.Header) {
	if s.maze.fixed.Load() {
		return
	}
	if name := detectStack(h); name != "" && s.maze.adoptStack(name) {
		st := s.maze.s()
		log.Printf("maze claims the app's stack: %s with %s", st.Name, st.DB)
	}
}

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (s *server) learnName(page []byte) {
	if !s.named.CompareAndSwap(false, true) {
		return
	}
	if m := reTitle.FindSubmatch(page); m != nil && s.maze.adopt(string(m[1])) {
		log.Printf("maze wears the app's name: %q", s.maze.t().Org)
	} else {
		log.Printf("no usable title on the home page; the maze calls itself %q", s.maze.t().Org)
	}
}

// boundedMap is a sync.Map that stops taking new keys at a limit, so a client
// asking for endless unique paths can't grow the proxy's memory without end.
type boundedMap struct {
	m     sync.Map
	n     atomic.Int64
	limit int64
}

func (b *boundedMap) Load(k string) (any, bool) { return b.m.Load(k) }

func (b *boundedMap) Full() bool { return b.n.Load() >= b.limit }

func (b *boundedMap) Store(k string, v any) {
	if _, loaded := b.m.Swap(k, v); !loaded {
		if b.n.Add(1) > b.limit {
			b.m.Delete(k)
			b.n.Add(-1)
		}
	}
}

func (b *boundedMap) Delete(k string) {
	if _, loaded := b.m.LoadAndDelete(k); loaded {
		b.n.Add(-1)
	}
}

func (b *boundedMap) LoadOrStore(k string, v any) any {
	actual, loaded := b.m.LoadOrStore(k, v)
	if !loaded && b.n.Add(1) > b.limit {
		b.m.Delete(k)
		b.n.Add(-1)
	}
	return actual
}

func normSum(body []byte, p string) string {
	b := bytes.ReplaceAll(body, []byte(p), []byte("{PATH}"))
	b = bytes.ReplaceAll(b, []byte(url.PathEscape(p)), []byte("{PATH}"))
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

func firstSegment(p string) string {
	t := strings.TrimPrefix(p, "/")
	if i := strings.Index(t, "/"); i >= 0 {
		return "/" + t[:i+1]
	}
	return "/"
}

// forward sets the X-Forwarded-* headers of a request to the app.
func (s *server) forward(pr *httputil.ProxyRequest) {
	if s.cfg.trustXFF {
		// Behind our own proxy, keep what it says about the client: the
		// address chain, the scheme it was reached by, the host.
		if v := pr.In.Header.Values("X-Forwarded-For"); len(v) > 0 {
			pr.Out.Header["X-Forwarded-For"] = append([]string(nil), v...)
		}
		pr.SetXForwarded()
		for _, h := range []string{"X-Forwarded-Proto", "X-Forwarded-Host"} {
			if v := pr.In.Header.Get(h); v != "" {
				pr.Out.Header.Set(h, v)
			}
		}
		return
	}
	pr.SetXForwarded()
}

// markReal remembers whether the app has a path. Only "has" is kept: what
// the app lacks is learned again if asked, and a flood of junk paths must not
// push real ones out. Long paths are not kept at all.
func (s *server) markReal(p string, real bool) {
	if !real {
		s.real.Delete(p)
	} else if len(p) <= 1024 {
		s.real.Store(p, true)
	}
}

// browsing reports a request that is a person's browser opening a page, or a
// search engine's crawler: missing paths from these are stale links, not a
// scan. (A probe path still counts.)
func browsing(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" || containsAny(strings.ToLower(r.UserAgent()), crawlerAgents) != ""
}

var crawlerAgents = []string{"googlebot", "bingbot", "yandexbot", "baiduspider", "duckduckbot", "applebot", "yeti/", "daum"}

// shieldRespond answers a payload aimed at a real endpoint with what that
// endpoint returns for an ordinary request, so the payload seems to do nothing.
func (s *server) shieldRespond(w http.ResponseWriter, r *http.Request) {
	for k, v := range s.house.get() {
		w.Header()[k] = v
	}
	w.Header().Set("Cache-Control", "no-store")
	api := strings.Contains(r.URL.Path, "/api/") || strings.Contains(r.URL.Path, "/rest/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// A write that the app never sees must not look like it was saved: a
		// person wrongly flagged would lose it silently. A 400 is what a
		// payload in a form usually earns anyway.
		if api {
			s.lure(w.Header(), r.URL.Path, "application/json")
			jsonOut(w, 400, map[string]any{"error": "bad request"})
		} else {
			text(w, 400, "Bad Request")
		}
		return
	}
	c := s.answers.get(r.URL.Path)
	if c == nil && r.Method == http.MethodGet {
		if c = s.fetchOrdinary(r); c != nil {
			s.answers.put(r.URL.Path, c)
		}
	}
	if c != nil {
		w.Header().Set("Content-Type", c.ct)
		s.lure(w.Header(), r.URL.Path, c.ct)
		w.WriteHeader(c.status)
		w.Write(c.body)
		return
	}
	if api {
		s.lure(w.Header(), r.URL.Path, "application/json")
		jsonOut(w, 200, map[string]any{"status": "success", "data": []any{}})
		return
	}
	text(w, 400, "Bad Request")
}

// fetchOrdinary asks the app for the path itself, without the query, the body
// or any credentials, so nothing of the attacker's reaches it. Only when the
// path carries no payload of its own.
func (s *server) fetchOrdinary(r *http.Request) *cached {
	if payloadKind(r.URL.Path, "", nil) != kindNone {
		return nil
	}
	u := *s.up
	u.Path, u.RawPath, u.RawQuery = r.URL.Path, r.URL.RawPath, ""
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	// The app must see this as it sees the client's own requests (the same
	// Host and forwarded address, so it grants no more than it would grant
	// them), and nothing the client wrote: a header can carry a payload.
	req.Host = r.Host
	pr := &httputil.ProxyRequest{In: r, Out: req}
	s.forward(pr)
	accept := "*/*"
	if a := strings.ToLower(r.Header.Get("Accept")); strings.Contains(a, "json") {
		accept = "application/json"
	} else if strings.Contains(a, "html") {
		accept = "text/html"
	}
	req.Header.Set("Accept", accept)
	resp, err := probeClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10+1))
	if err != nil || resp.StatusCode != 200 || len(b) > 256<<10 || !shareable(req, resp) {
		return nil
	}
	return &cached{status: 200, ct: resp.Header.Get("Content-Type"), body: b, at: time.Now()}
}

// answerCache holds the ordinary answers the shield replays. They are only
// ever ones the maze fetched itself, anonymously, for a bare path: never
// what a visitor was shown, which may be theirs alone. Answers expire, and
// all of them together stay under a byte budget.
type answerCache struct {
	mu     sync.Mutex
	m      map[string]*cached
	bytes  int
	budget int
	ttl    time.Duration
	now    func() time.Time
}

func newAnswerCache(budget int, ttl time.Duration) *answerCache {
	return &answerCache{m: map[string]*cached{}, budget: budget, ttl: ttl, now: time.Now}
}

func (c *answerCache) get(k string) *cached {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := c.m[k]
	if v != nil && c.now().Sub(v.at) > c.ttl {
		c.drop(k)
		return nil
	}
	return v
}

func (c *answerCache) put(k string, v *cached) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drop(k)
	if c.bytes+len(v.body) > c.budget {
		for k2, old := range c.m {
			if c.now().Sub(old.at) > c.ttl {
				c.drop(k2)
			}
		}
	}
	if c.bytes+len(v.body) <= c.budget && len(c.m) < 4096 {
		c.m[k] = v
		c.bytes += len(v.body)
	}
}

// drop removes k. Called with c.mu held.
func (c *answerCache) drop(k string) {
	if old, ok := c.m[k]; ok {
		c.bytes -= len(old.body)
		delete(c.m, k)
	}
}

func (s *server) robotsBait() string {
	var b strings.Builder
	b.WriteString("\n")
	for _, h := range s.cfg.honey {
		b.WriteString("Disallow: " + h + "\n")
	}
	if s.maze.isHoney(opsBase) && !slices.Contains(s.cfg.honey, opsBase) {
		b.WriteString("Disallow: " + opsBase + "\n")
	}
	return b.String()
}

// lure marks an API answer to a flagged client deprecated, with a successor in
// the honey API: an agent that keeps to the real API is shown the way into
// the maze. Only headers; the body stays the app's own.
func (s *server) lure(h http.Header, p, ct string) {
	if !s.cfg.bait || s.cfg.observe || !(strings.Contains(ct, "json") || strings.Contains(p, "/api/") || strings.Contains(p, "/rest/")) {
		return
	}
	cc := strings.ToLower(h.Get("Cache-Control"))
	if strings.Contains(cc, "public") || strings.Contains(cc, "s-maxage") {
		return // a shared cache would show it to everyone
	}
	succ := s.maze.successor(p)
	if succ == "" || len(succ) > 200 {
		return
	}
	if !strings.Contains(cc, "private") && !strings.Contains(cc, "no-store") {
		h.Set("Cache-Control", strings.TrimPrefix(cc+", private", ", "))
	}
	now := s.maze.now().UTC()
	h.Set("Deprecation", fmt.Sprintf("@%d", s.maze.date(s.maze.rnd("deprecated")).Unix()))
	h.Set("Sunset", time.Date(now.Year(), now.Month()+2, 1, 0, 0, 0, 0, time.UTC).Format(http.TimeFormat))
	h.Add("Link", "<"+succ+">; rel=\"successor-version\"")
}

func (s *server) htmlBait(p string) string {
	r := s.maze.rnd("bait", p)
	return fmt.Sprintf("<!-- legacy portal moved to /internal/portal/ (OPS-%d); exports still at /backup/exports/ -->", 1000+r.IntN(900))
}

func injectComment(body []byte, comment string) []byte {
	i := lastIndexFold(body, "</body>")
	if i < 0 {
		return body
	}
	out := make([]byte, 0, len(body)+len(comment)+1)
	out = append(out, body[:i]...)
	out = append(out, comment...)
	out = append(out, '\n')
	return append(out, body[i:]...)
}

// lastIndexFold finds an ASCII needle in b, ignoring ASCII case. It reads b
// as bytes: bytes.ToLower would change the length of a page that is not
// UTF-8 (EUC-KR, Latin-1), and the index with it.
func lastIndexFold(b []byte, needle string) int {
	for i := len(b) - len(needle); i >= 0; i-- {
		j := 0
		for j < len(needle) && lowerASCII(b[i+j]) == lowerASCII(needle[j]) {
			j++
		}
		if j == len(needle) {
			return i
		}
	}
	return -1
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func setBody(resp *http.Response, b []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	resp.Header.Del("Etag")
}

// setDecision passes the routing decision from ModifyResponse to ServeHTTP
// through a header that the recorder strips before the client sees it.
func setDecision(resp *http.Response, d string) { resp.Header.Set(decisionHeader, d) }

const decisionHeader = "X-Maze-Decision-Internal"

type recorder struct {
	http.ResponseWriter
	status   int
	bytes    int
	decision string
	wrote    bool
}

func (r *recorder) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		// 100 Continue, 103 Early Hints: informational, the real answer follows.
		r.ResponseWriter.WriteHeader(code)
		return
	}
	if r.wrote {
		return
	}
	r.wrote = true
	if d := r.Header().Get(decisionHeader); d != "" {
		r.decision = d
		r.Header().Del(decisionHeader)
	}
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if !r.wrote {
		r.WriteHeader(200)
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets the reverse proxy reach the underlying connection for upgrades.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (s *server) count(d string) {
	v, _ := s.counters.LoadOrStore(d, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}

func (s *server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		c := map[string]int64{}
		s.counters.Range(func(k, v any) bool { c[k.(string)] = v.(*atomic.Int64).Load(); return true })
		jsonOut(w, 200, map[string]any{"decisions": c, "clients": s.det.snapshot(), "maze_org": s.maze.t().Org, "maze_stack": s.maze.s().Name + "/" + s.maze.s().DB})
	})
	// Forget one client, flag and all: a person sent to the maze by mistake.
	// Takes an address (an IPv6 one stands for its /64) or a key from /stats.
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			jsonOut(w, 403, map[string]any{"error": "not from a browser"})
			return
		}
		c := strings.TrimSpace(r.URL.Query().Get("client"))
		if ip := net.ParseIP(c); ip != nil {
			c = groupKey(ip.String())
		}
		if c == "" {
			jsonOut(w, 400, map[string]any{"error": "client is required, e.g. /reset?client=203.0.113.9"})
			return
		}
		jsonOut(w, 200, map[string]any{"client": c, "forgotten": s.det.reset(c)})
	})
	// Is this report about the maze? The body is any text: a vulnerability
	// report, a paste, another system's log.
	mux.HandleFunc("POST /check", func(w http.ResponseWriter, r *http.Request) {
		marks, err := s.maze.check(http.MaxBytesReader(w, r.Body, 16<<20))
		if err != nil {
			jsonOut(w, 400, map[string]any{"error": err.Error()})
			return
		}
		jsonOut(w, 200, map[string]any{"maze": len(marks) > 0, "marks": append([]mark{}, marks...)})
	})
	// Alive: the proxy answers. Ready: and the app behind it answers too.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		jsonOut(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.up.String(), nil)
		resp, err := probeClient.Do(req)
		if err != nil {
			jsonOut(w, 503, map[string]any{"ok": false, "upstream": err.Error()})
			return
		}
		resp.Body.Close()
		jsonOut(w, 200, map[string]any{"ok": true, "upstream_status": resp.StatusCode})
	})
	return mux
}

type eventLog struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *eventLog) write(ev map[string]any) {
	b, _ := json.Marshal(ev)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.w.Write(append(b, '\n'))
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *server) allowed(client string) bool {
	ip := net.ParseIP(client)
	for _, n := range s.cfg.allow {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

const defaultHoney = "/internal/,/backup/,/admin-legacy/,/api/v2/internal/"

// parseHoney reads "/internal/, /backup" into path prefixes.
func parseHoney(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			// A prefix ends at a slash: /api must not take /apiary.
			out = append(out, "/"+strings.Trim(strings.ToLower(h), "/")+"/")
		}
	}
	return out
}

// parseAllow reads "10.0.0.0/8, 203.0.113.7" into networks.
func parseAllow(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, a := range strings.Split(s, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if !strings.Contains(a, "/") {
			if ip := net.ParseIP(a); ip != nil && ip.To4() != nil {
				a += "/32"
			} else {
				a += "/128"
			}
		}
		_, n, err := net.ParseCIDR(a)
		if err != nil {
			return nil, fmt.Errorf("bad -allow entry %q", a)
		}
		out = append(out, n)
	}
	return out, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	s := os.Getenv(k)
	if s == "" {
		return def
	}
	v, err := strconv.ParseBool(s)
	if err != nil {
		// MAZE_OBSERVE=yes must not quietly run live.
		log.Fatalf("bad %s=%q: want true or false", k, s)
	}
	return v
}
