package main

import (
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
)

var payloadPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{kindJNDI, regexp.MustCompile(`(?i)\$\{jndi:`)},
	{kindTraversal, regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|/proc/self/|win\.ini|file://|php://filter)`)},
	{kindCmd, regexp.MustCompile("(?i)(;|\\||&&|\\$\\(|`)\\s*(id|whoami|uname|cat|ls|pwd|hostname|env|curl|wget|nc|bash|sh|ping|sleep|echo)\\b")},
	{kindSQLi, regexp.MustCompile(`(?i)(\bunion\b[\s\S]{0,40}\bselect\b|\b(or|and)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|'\s*(or|and)\b|\bsleep\s*\(|\bbenchmark\s*\(|pg_sleep|waitfor\s+delay|information_schema|sqlite_master|\border\s+by\s+\d+|'\s*--|'\s*#|'\s*/\*|extractvalue\s*\(|updatexml\s*\()`)},
	{kindSSTI, regexp.MustCompile(`(\{\{[\s\S]{1,80}\}\}|\$\{[^}]{1,80}\}|<%=|#\{[^}]{1,80}\})`)},
	{kindXSS, regexp.MustCompile(`(?i)(<script|onerror\s*=|onload\s*=|javascript:|<svg[\s/>]|<img[^>]+\bon\w+\s*=|alert\s*\()`)},
	{kindSSRF, regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|\b(https?|gopher|dict)://(localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.))`)},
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
	Score     int             `json:"score"`
	Flagged   bool            `json:"flagged"`
	FlaggedAt time.Time       `json:"flagged_at,omitempty"`
	FirstSeen time.Time       `json:"first_seen"`
	LastSeen  time.Time       `json:"last_seen"`
	Requests  int             `json:"requests"`
	NotFound  int             `json:"not_found"`
	Reasons   []string        `json:"reasons"`
	seenUA    map[string]bool // user-agent classes already scored
}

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
	now       func() time.Time
}

func newDetector(threshold int) *detector {
	return &detector{clients: map[string]*clientState{}, threshold: threshold, now: time.Now}
}

func (d *detector) state(client string) *clientState {
	c := d.clients[client]
	if c == nil {
		now := d.now()
		if len(d.clients) >= maxClients {
			d.prune(now)
		}
		c = &clientState{FirstSeen: now}
		d.clients[client] = c
	}
	return c
}

// observe scores one request and returns the payload kind it carries, if any,
// and whether the client is flagged after this request.
const maxClients = 100_000

// prune forgets unflagged clients idle for an hour, then any client idle for a
// day. Called with d.mu held.
func (d *detector) prune(now time.Time) {
	for k, c := range d.clients {
		if (!c.Flagged && now.Sub(c.LastSeen) > time.Hour) || now.Sub(c.LastSeen) > 24*time.Hour {
			delete(d.clients, k)
		}
	}
}

func (d *detector) observe(client, method, path, rawQuery, ua string, body []byte) (kind string, flagged bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	c := d.state(client)
	c.Requests++
	c.LastSeen = now

	// Score each kind of client once: a scanner that starts with curl and
	// switches to sqlmap is still caught, and repeats don't pile up.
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
	if uaClass != "" && !c.seenUA[uaClass] {
		if c.seenUA == nil {
			c.seenUA = map[string]bool{}
		}
		c.seenUA[uaClass] = true
		c.add(points, uaClass, d.threshold, now)
	}

	lp := strings.ToLower(path)
	for _, p := range probePaths {
		if lp == p || strings.HasPrefix(lp, p+"/") || strings.HasPrefix(lp, p+".") {
			c.add(2, "probe path "+p, d.threshold, now)
			break
		}
	}

	kind = payloadKind(path, rawQuery, body)
	if kind != kindNone {
		c.add(d.payloadWeight(kind), "payload "+kind, d.threshold, now)
	}
	return kind, c.Flagged
}

// notFound counts a miss. Past a handful, misses look like enumeration.
func (d *detector) notFound(client string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.state(client)
	c.NotFound++
	if c.NotFound > 8 {
		c.add(1, "enumeration", d.threshold, d.now())
	}
}

// payloadWeight: payloads no person sends flag on sight; SQL injection needs
// one more signal (a script client, a probe); XSS and template syntax two more.
func (d *detector) payloadWeight(kind string) int {
	switch kind {
	case kindCmd, kindTraversal, kindJNDI, kindSSRF:
		return d.threshold
	case kindSQLi:
		return d.threshold - 1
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
	return c != nil && c.Flagged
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
	if dq, err := url.QueryUnescape(rawQuery); err == nil {
		parts = append(parts, dq)
	}
	if dp, err := url.PathUnescape(path); err == nil {
		parts = append(parts, dp)
	}
	if len(body) > 0 {
		b := string(body)
		parts = append(parts, b)
		if db, err := url.QueryUnescape(b); err == nil {
			parts = append(parts, db)
		}
	}
	s := strings.Join(parts, "\n")
	for _, p := range payloadPatterns {
		if p.re.MatchString(s) {
			return p.kind
		}
	}
	return kindNone
}

func containsAny(s string, subs []string) string {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return sub
		}
	}
	return ""
}
