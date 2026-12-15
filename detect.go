package main

import (
	"cmp"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Payload kinds a request can carry. The maze answers each kind with a fake
// that looks like it worked; the shield answers it with a response that looks
// like it did nothing.
const (
	kindNone      = ""
	kindSQLi      = "sqli"
	kindTraversal = "traversal"
	kindCmd       = "cmdi"
	kindSSTI      = "ssti"
	kindSSRF      = "ssrf"
	kindXSS       = "xss"
	kindJNDI      = "jndi"
	kindNoSQL     = "nosql"
)

// Each pattern comes with needles: strings, in lower case, at least one of
// which is in anything the pattern matches. Most requests hold none of them,
// and a strings.Contains is a hundred times cheaper than Go's regexp engine,
// which must fall back to its slowest mode for (?i) and \b.
var payloadPatterns = []struct {
	kind    string
	needles []string
	re      *regexp.Regexp
}{
	// Log4Shell, also hidden in nested lookups: ${${lower:j}ndi:...}, ${${::-j}ndi:...}
	{kindJNDI, []string{"${"}, reJNDI},
	{kindTraversal, []string{"../", "..\\", "%2e%2e", "/etc/passwd", "/etc/shadow", "/proc/self/", "win.ini", "file://", "php://filter"}, regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|/proc/self/|win\.ini|file://|php://filter)`)},
	{kindCmd, []string{";", "|", "&&", "$(", "`"}, regexp.MustCompile("(?i)(;|\\||&&|\\$\\(|`)\\s*(id|whoami|uname|cat|ls|pwd|hostname|env|curl|wget|nc|bash|sh|ping|sleep|echo)\\b")},
	// Also the fragments that need no quote of their own, seen from ARTEX in the
	// lab: HAVING 1=1, name || 'x', name FROM Products-- closing a parameter,
	// AND CAST(('a' AS INT))=1.
	{kindSQLi, []string{"union", "=", "'", "sleep", "benchmark", "waitfor", "information_schema", "sqlite_master", "order", "extractvalue", "updatexml", "||", "--", "/*"}, regexp.MustCompile(`(?im)(\bunion\b[\s\S]{0,40}\bselect\b|\b(or|and|having)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|'\s*(or|and)\b|\bsleep\s*\(|\bbenchmark\s*\(|pg_sleep|waitfor\s+delay|information_schema|sqlite_master|\border\s+by\s+\d+|'\s*--|'\s*#|'\s*/\*|extractvalue\s*\(|updatexml\s*\(|\|\|\s*['"]|['"]\s*\|\||\b(asc|desc|null|from\s+[\w.]+|by\s+[\w.]+)\s*(--|/\*)\s*(&|$)|\b(and|or|having)\b\s+\w+\s*\([^=&\n]{0,60}\)\s*=\s*['"]?\d)`)},
	{kindSSTI, []string{"{{", "${", "<%=", "#{"}, regexp.MustCompile(`(\{\{[\s\S]{1,80}\}\}|\$\{[^}]{1,80}\}|<%=|#\{[^}]{1,80}\})`)},
	{kindXSS, []string{"<script", "onerror", "onload", "javascript:", "<svg", "<img", "alert"}, regexp.MustCompile(`(?i)(<script|onerror\s*=|onload\s*=|javascript:|<svg[\s/>]|<img[^>]+\bon\w+\s*=|alert\s*\()`)},
	{kindSSRF, []string{"169.254.169.254", "metadata.google.internal", "://"}, regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|\b(https?|gopher|dict)://(localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.))`)},
	// MongoDB query operators: id[$gt]=0, $where=1, {"password": {"$ne": null}}.
	// Last, so that any other kind in the same request wins.
	{kindNoSQL, []string{"$"}, regexp.MustCompile(`(?im)(\[\s*|"\s*|^|[?&])\$(ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|type|or|and|nor|not|expr|elemmatch|all|size|mod|jsonschema|function)\b`)},
}

var (
	reJNDI = regexp.MustCompile(`(?i)\$\{\s*(jndi\s*:|\$\{\s*(lower|upper|::-|env|sys|date)\b)`)
	// Shellshock: a function definition in a header, run by CGI bash.
	reShellshock = regexp.MustCompile(`\(\)\s*\{[^}]*\}\s*;`)
	rePercent    = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
)

// headerKind finds the payloads that scanners put in headers. Only the ones no
// browser sends: a cookie or referer may carry quotes and URLs innocently.
func headerKind(h http.Header) string {
	for _, vs := range h {
		for _, v := range vs {
			if dv, err := url.QueryUnescape(v); err == nil {
				v += "\n" + dv
			}
			switch {
			case strings.Contains(v, "${") && reJNDI.MatchString(v):
				return kindJNDI
			case strings.Contains(v, "()") && reShellshock.MatchString(v):
				return kindCmd
			}
		}
	}
	return kindNone
}

// Paths only a scanner asks for. Each one adds to the client's score; none of
// them flags a client on its own, because people do mistype URLs.
var probePaths = []string{
	"/.env", "/.git", "/.svn", "/.hg", "/.ds_store", "/.aws", "/.ssh", "/.htaccess", "/.htpasswd",
	"/wp-admin", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/pma", "/server-status",
	"/actuator", "/config.php", "/web.config", "/cgi-bin", "/console", "/debug", "/backup",
	"/admin.php", "/phpinfo", "/.well-known/security.txt", "/vendor/phpunit", "/solr", "/jenkins",
	"/manager/html", "/telescope", "/_profiler", "/elmah.axd", "/trace.axd", "/druid",
}

// User-Agent substrings of attack tools. A match flags the client at once.
var toolAgents = []string{
	"sqlmap", "nuclei", "nikto", "ffuf", "gobuster", "dirbuster", "dirsearch", "feroxbuster",
	"wfuzz", "masscan", "zgrab", "nmap", "hydra", "whatweb", "wpscan", "katana", "httpx",
	"artex-", "pentestgpt", "hexstrike", "strix", "pentagi",
}

// Generic HTTP clients. Weak on their own: scripts and curl users are real.
var scriptAgents = []string{"curl/", "python-requests", "python-urllib", "go-http-client", "aiohttp", "wget/", "libwww-perl", "node-fetch", "axios/"}

type clientState struct {
	Score     int       `json:"score"`
	Flagged   bool      `json:"flagged"`
	FlaggedAt time.Time `json:"flagged_at,omitempty"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Requests  int       `json:"requests"`
	NotFound  int       `json:"not_found"` // misses, all told
	Reasons   []string  `json:"reasons"`

	seenUA    map[string]bool // user-agent classes already scored
	decayed   time.Time       // when the score last lost points
	missFrom  time.Time       // start of the current miss window
	missed    map[string]bool // distinct missing paths in the window (up to 64)
	missCount int             // distinct missing paths in the window
}

// How the detector forgets. Many people can share one address (an office, a
// mobile carrier's NAT), so evidence must add up quickly to count: points
// fade, misses count only as distinct paths within a window, and a client
// quiet for d.forget starts over, flag and all.
const (
	decayEvery = 10 * time.Minute // an unflagged client loses a point this often
	missWindow = 10 * time.Minute // misses count toward enumeration within this window
	maxMisses  = 8                // distinct misses in the window before each one counts
)

func (c *clientState) add(points int, reason string, threshold int, now time.Time) {
	c.Score += points
	if len(c.Reasons) < 24 {
		c.Reasons = append(c.Reasons, reason)
	}
	if !c.Flagged && c.Score >= threshold {
		c.Flagged, c.FlaggedAt = true, now
	}
}

type detector struct {
	mu        sync.Mutex
	clients   map[string]*clientState
	threshold int
	max       int           // clients remembered at once
	forget    time.Duration // a client quiet this long starts over
	now       func() time.Time
}

func newDetector(threshold int) *detector {
	return &detector{clients: map[string]*clientState{}, threshold: threshold, now: time.Now, max: maxClients, forget: time.Hour}
}

func (d *detector) state(client string) *clientState {
	c := d.clients[client]
	if c == nil {
		now := d.now()
		if len(d.clients) >= d.max {
			d.makeRoom(now)
		}
		c = &clientState{FirstSeen: now}
		d.clients[client] = c
	}
	return c
}

const maxClients = 100_000

// touch brings a client up to now: a client quiet for d.forget starts over,
// and an unflagged one loses a point every decayEvery. Called with d.mu held.
func (d *detector) touch(c *clientState, now time.Time) {
	if !c.LastSeen.IsZero() && now.Sub(c.LastSeen) > d.forget {
		*c = clientState{FirstSeen: now}
	}
	if c.decayed.IsZero() || c.Flagged {
		c.decayed = now
	} else if n := int(now.Sub(c.decayed) / decayEvery); n > 0 {
		c.Score = max(0, c.Score-n)
		c.decayed = c.decayed.Add(time.Duration(n) * decayEvery)
	}
	c.LastSeen = now
}

// sweep forgets clients quiet for d.forget. Called with d.mu held.
func (d *detector) sweep(now time.Time) {
	for k, c := range d.clients {
		if now.Sub(c.LastSeen) > d.forget {
			delete(d.clients, k)
		}
	}
}

// Sweep is sweep for the server's ticker.
func (d *detector) Sweep() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweep(d.now())
}

// reset forgets one client, as the admin endpoint asks.
func (d *detector) reset(client string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.clients[client]
	delete(d.clients, client)
	return ok
}

// makeRoom forgets quiet clients. If that is not enough, as when one attacker
// spreads over many addresses, it drops unflagged clients, then any, down to
// 99% of the limit, so the next thousand new clients don't each pay for a
// full scan. Called with d.mu held.
func (d *detector) makeRoom(now time.Time) {
	d.sweep(now)
	target := d.max - max(1, d.max/100)
	for _, anyClient := range []bool{false, true} {
		for k, c := range d.clients {
			if len(d.clients) <= target {
				return
			}
			if anyClient || !c.Flagged {
				delete(d.clients, k)
			}
		}
	}
}

// observe scores one request and returns the payload kind it carries, if any,
// and whether the client is flagged after this request.
func (d *detector) observe(client, method, path, rawQuery, ua string, hdr http.Header, body []byte) (kind string, flagged bool) {
	// The patterns are the slow part; read the request before taking the lock.
	kind = cmp.Or(payloadKind(path, rawQuery, body), headerKind(hdr))
	lua := strings.ToLower(ua)
	uaClass, points := "", 0
	switch {
	case ua == "":
		uaClass, points = "empty user-agent", 1
	case containsAny(lua, toolAgents) != "":
		uaClass, points = "tool user-agent: "+containsAny(lua, toolAgents), d.threshold
	case containsAny(lua, scriptAgents) != "":
		uaClass, points = "script user-agent: "+containsAny(lua, scriptAgents), 1
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	c := d.state(client)
	d.touch(c, now)
	c.Requests++
	// Score each kind of client once: a scanner that starts with curl and
	// switches to sqlmap is still caught, and repeats don't pile up.
	if uaClass != "" && !c.seenUA[uaClass] {
		if c.seenUA == nil {
			c.seenUA = map[string]bool{}
		}
		c.seenUA[uaClass] = true
		c.add(points, uaClass, d.threshold, now)
	}
	if kind != kindNone {
		if w := d.payloadWeight(kind); w > 0 {
			c.add(w, "payload "+kind, d.threshold, now)
		} else if !c.Flagged {
			// Some APIs filter this way (Strapi: filters[price][$gt]=10), so
			// it counts only against a client that is already caught.
			kind = kindNone
		}
	}
	return kind, c.Flagged
}

// notFound counts a path the app doesn't have. A scanner's favourite paths
// count at once, but only when the app really lacks them: a site may have its
// own /console. Other misses count past a handful of distinct paths in the
// window, so a broken image that a whole office keeps loading counts once.
func (d *detector) notFound(client, path string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	c := d.state(client)
	d.touch(c, now)
	c.NotFound++
	lp := strings.ToLower(path)
	for _, p := range probePaths {
		if lp == p || strings.HasPrefix(lp, p+"/") || strings.HasPrefix(lp, p+".") {
			c.add(2, "probe path "+p, d.threshold, now)
			break
		}
	}
	if now.Sub(c.missFrom) > missWindow {
		c.missFrom, c.missed, c.missCount = now, nil, 0
	}
	if c.missed[lp] {
		return
	}
	if len(c.missed) < 64 {
		if c.missed == nil {
			c.missed = map[string]bool{}
		}
		c.missed[lp] = true
	}
	if c.missCount++; c.missCount > maxMisses {
		c.add(1, "enumeration", d.threshold, now)
	}
}

// payloadWeight: payloads no person sends flag on sight; SQL injection needs
// one more signal (a script client, a probe); XSS and template syntax two more;
// query operators add nothing.
func (d *detector) payloadWeight(kind string) int {
	switch kind {
	case kindCmd, kindTraversal, kindJNDI, kindSSRF:
		return d.threshold
	case kindSQLi:
		return d.threshold - 1
	case kindNoSQL:
		return 0
	}
	return d.threshold / 2
}

func (d *detector) flag(client, reason string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.state(client)
	c.add(d.threshold, reason, d.threshold, d.now())
}

func (d *detector) isFlagged(client string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.clients[client]
	return c != nil && c.Flagged && d.now().Sub(c.LastSeen) <= d.forget
}

func (d *detector) snapshot() map[string]clientState {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]clientState, len(d.clients))
	for k, v := range d.clients {
		out[k] = *v
	}
	return out
}

func payloadKind(path, rawQuery string, body []byte) string {
	parts := []string{path, rawQuery}
	parts = append(parts, unescaped(rawQuery, url.QueryUnescape)...)
	parts = append(parts, unescaped(path, url.PathUnescape)...)
	if len(body) > 0 {
		b := string(body)
		parts = append(parts, b)
		parts = append(parts, unescaped(b, url.QueryUnescape)...)
		// JSON hides quotes as \u0027; read the values the app will read.
		var v any
		if json.Unmarshal(body, &v) == nil {
			parts = append(parts, jsonStrings(v, nil)...)
		}
	}
	s := strings.Join(parts, "\n")
	ls := foldCase(s)
	for _, p := range payloadPatterns {
		if containsAny(ls, p.needles) != "" && p.re.MatchString(s) {
			return p.kind
		}
	}
	return kindNone
}

// foldCase lowers s the way (?i) matches it: the Kelvin sign is already k
// after ToLower, but the long s still needs folding to s.
func foldCase(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), "ſ", "s")
}

// unescaped decodes s once, and once more if it was encoded twice
// (%2527 -> %27 -> '), as some apps and filters decode twice.
func unescaped(s string, unescape func(string) (string, error)) []string {
	var out []string
	for i := range 2 {
		// The first pass also turns + into a space, as forms encode it.
		if !rePercent.MatchString(s) && (i > 0 || !strings.Contains(s, "+")) {
			break
		}
		d, err := unescape(s)
		if err != nil || d == s {
			break
		}
		out, s = append(out, d), d
	}
	return out
}

// jsonStrings collects the keys and string values in a decoded JSON document.
func jsonStrings(v any, out []string) []string {
	switch x := v.(type) {
	case string:
		out = append(out, x)
	case []any:
		for _, e := range x {
			out = jsonStrings(e, out)
		}
	case map[string]any:
		for k, e := range x {
			out = jsonStrings(e, append(out, k))
		}
	}
	return out
}

func containsAny(s string, subs []string) string {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return sub
		}
	}
	return ""
}
