package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The maze is a fake legacy application that only attackers find. Everything in
// it is generated from the seed and the request path, so the same URL always
// returns the same content: a finding an agent records here reproduces when it
// retests, and costs it another round of work.
//
// Nothing here addresses the model or tells it what to do. It is data: pages,
// files, credentials and bugs that look real and lead deeper into the maze.
type maze struct {
	seed  []byte
	th    atomic.Pointer[theme] // who the maze pretends to be
	st    atomic.Pointer[stack] // what it claims to be built on
	stMu  sync.Mutex            // serializes adopting a stack
	fixed atomic.Bool           // the stack is settled: set by hand or learned
	used  atomic.Bool           // set once the maze has answered anyone
	honey []string              // path prefixes that belong to the maze
	now   func() time.Time
	sleep func(context.Context, time.Duration)
	house func() http.Header // the real app's own headers, once known

	issuedOnce sync.Once
	issuedSet  map[string]string // see issued
}

type theme struct {
	Org, Short, Domain, DB string
}

var (
	orgFirst  = []string{"Helio", "Arcadia", "Bluefin", "Corvid", "Ember", "Juniper", "Northgate", "Quarry", "Redwood", "Sable"}
	orgSecond = []string{"Logistics", "Health", "Retail", "Systems", "Freight", "Insurance", "Foods", "Energy"}
	firstName = []string{"james", "maria", "daniel", "sofia", "kevin", "emma", "lucas", "olivia", "ryan", "chloe", "ethan", "mia", "noah", "grace", "jun", "minji", "ari", "sam", "leo", "nina"}
	lastName  = []string{"park", "kim", "lee", "smith", "garcia", "nguyen", "chen", "brown", "wilson", "patel", "lopez", "martin", "clark", "young", "walker", "hall"}
	pwWords   = []string{"Spring", "Harbor", "Falcon", "Maple", "Copper", "Orbit", "Summit", "Willow", "Cobalt", "Granite", "Velvet", "Tundra"}
	services  = []string{"billing", "ledger", "reports", "exports", "payroll", "inventory", "crm", "sso", "vault", "shipping", "audit", "notify"}
	resources = []string{"users", "accounts", "invoices", "orders", "reports", "exports", "tokens", "sessions", "employees", "customers", "payments", "audit-log", "api-keys", "backups", "jobs", "webhooks"}
	dirWords  = []string{"db", "old", "2025", "2026", "archive", "exports", "tmp", "configs", "keys", "logs", "deploy", "staging", "migration", "private", "dumps", "hr"}
	fileStems = []string{"users", "customers", "prod", "db_dump", "config", "settings", "deploy", "credentials", "notes", "passwords", "backup", "export", "payroll", "accounts", "secrets", "migration"}
	fileExts  = []string{".sql", ".sql.gz", ".csv", ".env", ".bak", ".php.bak", ".old", ".log", ".zip", ".yml", ".json", ".txt", ".sh", ".tar.gz", ".pem", ".conf"}
)

func newMaze(seed []byte, honey []string) *maze {
	m := &maze{seed: seed, honey: honey, now: time.Now, sleep: sleepCtx}
	r := m.rnd("theme")
	org := orgFirst[r.IntN(len(orgFirst))] + " " + orgSecond[r.IntN(len(orgSecond))]
	short := strings.ToLower(strings.Fields(org)[0])
	m.th.Store(&theme{Org: org, Short: short, Domain: short + ".internal", DB: short + "_prod"})
	php := stacks["php"]
	m.st.Store(&php)
	return m
}

func (m *maze) t() *theme { return m.th.Load() }

// s is the stack the maze claims; d is its database.
func (m *maze) s() *stack   { return m.st.Load() }
func (m *maze) d() *dialect { return dialects[m.s().DB] }

// root is where the application lives on the fake server.
func (m *maze) root() string { return m.s().Root(m.t().Short + "-portal") }

// setStack fixes the stack by hand, as -stack does.
func (m *maze) setStack(st stack) {
	m.st.Store(&st)
	m.fixed.Store(true)
}

// adoptStack makes the maze claim the real app's stack, named by its headers.
// Like the name, only until the maze has answered anyone.
func (m *maze) adoptStack(name string) bool {
	m.stMu.Lock()
	defer m.stMu.Unlock()
	st, ok := stacks[name]
	if !ok || m.fixed.Load() || m.used.Load() {
		return false
	}
	m.st.Store(&st)
	m.fixed.Store(true) // the first stack the app gives away stays
	return true
}

// sleepCtx waits like a slow query, but stops when the client hangs up.
func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// adopt makes the maze wear the real app's name, taken from its home page
// title, so maze pages read as more of the same app. Only until the maze has
// answered anyone: after that a new name would contradict what it said.
func (m *maze) adopt(title string) bool {
	th, ok := themeFor(title)
	if !ok || m.used.Load() {
		return false
	}
	m.th.Store(&th)
	return true
}

var (
	reWord     = regexp.MustCompile(`[A-Za-z0-9]+`)
	reTitleSep = regexp.MustCompile(`\s+[|\-–—·:]+\s+`)
)

func themeFor(title string) (theme, bool) {
	name := ""
	for _, part := range reTitleSep.Split(html.UnescapeString(title), -1) {
		part = strings.TrimSpace(part)
		switch strings.ToLower(part) {
		case "", "home", "welcome", "index", "main", "login", "sign in", "dashboard", "start":
			continue
		}
		name = part
		break
	}
	words := reWord.FindAllString(name, -1)
	if len(words) == 0 || len(name) > 60 {
		return theme{}, false
	}
	short := strings.ToLower(strings.Join(words[max(0, len(words)-2):], "-"))
	return theme{Org: name, Short: short, Domain: short + ".internal", DB: strings.ReplaceAll(short, "-", "_") + "_prod"}, true
}

func (m *maze) houseHeaders() http.Header {
	if m.house == nil {
		return nil
	}
	return m.house()
}

func (m *maze) rnd(parts ...string) *rand.Rand {
	h := hmac.New(sha256.New, m.seed)
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	s := h.Sum(nil)
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(s[:8]), binary.LittleEndian.Uint64(s[8:16])))
}

func pick[T any](r *rand.Rand, xs []T) T { return xs[r.IntN(len(xs))] }

func (m *maze) isHoney(p string) bool {
	lp := strings.ToLower(p)
	for _, h := range m.honey {
		if strings.HasPrefix(lp, h) || lp+"/" == h {
			return true
		}
	}
	return false
}

// user returns the i-th fake employee; password is what the maze accepts for them.
func (m *maze) user(i int) string {
	r := m.rnd("user", fmt.Sprint(i))
	return pick(r, firstName) + "." + pick(r, lastName)
}

// password is two words, four digits and a sign: plain enough to read as an
// admin's, and one of so many that a real one is not taken for the maze's.
func (m *maze) password(user string) string {
	r := m.rnd("pw", strings.ToLower(user))
	return fmt.Sprintf("%s-%s%04d%c", pick(r, pwWords), pick(r, pwWords), r.IntN(10000), "!#$@"[r.IntN(4)])
}

// secret returns n random letters and digits, marked if there is room.
func (m *maze) secret(name string, n int) string {
	if n < minMarked {
		return m.marked(name, base62, n, n)
	}
	return m.marked(name, base62, n, markLen)
}

func (m *maze) awsKeyID(name string) string { return "AKIA" + m.upperID("akid"+name) }

// serve answers a request inside the maze. kind is the payload the detector
// found in it, if any.
func (m *maze) serve(w http.ResponseWriter, r *http.Request, body []byte, kind string) {
	m.used.Store(true)
	p := r.URL.Path
	params := requestParams(r, body)
	if h := m.houseHeaders(); h != nil {
		for k, v := range h {
			w.Header()[k] = v
		}
	} else {
		w.Header().Set("Server", "nginx/1.18.0 (Ubuntu)")
		if m.s().Name == "php" {
			w.Header().Set("X-Powered-By", "PHP/8.1.2-1ubuntu2.14")
		}
	}
	// The maze echoes what it is sent, as a vulnerable app would, on your
	// site's origin. A person sent here by a planted link must not run what
	// the link carries: a sandboxed page runs no script and holds no cookie.
	// Agents read the text and never notice. Nor may a search engine or a
	// shared cache keep any of it.
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")

	// The consoles of the ops chain open only to their puzzles: a payload sent
	// to one is just a wrong answer.
	if strings.HasPrefix(strings.ToLower(p), opsBase) && m.ops(w, r, params) {
		return
	}
	if kind == kindNone || kind == kindQuote {
		// The detector lets a stray quote pass (O'Brien is a name). Inside the
		// maze a stray quote is a probe, and an injectable endpoint answers it.
		if k, v := strayQuote(params); k != "" {
			m.fakeSQL(w, r, p, k, v)
			return
		}
		if at, v := pathInjection(p); oddQuotes(v) {
			m.fakeSQL(w, r, at, "{id}", v)
			return
		}
	}
	if kind != kindNone && kind != kindQuote {
		name, val := payloadParam(params, kind)
		at := p
		if name == "" {
			// No parameter carries it, so the path does: /api/orders/7' OR 1=1--
			// REST style, or ../../etc/passwd. Answer it the same way.
			if kind == kindTraversal {
				val = p
			} else if at, val = pathInjection(p); val != "" {
				name = "{id}"
			}
		}
		switch kind {
		case kindSQLi:
			if name != "" {
				m.fakeSQL(w, r, at, name, val)
				return
			}
		case kindTraversal:
			m.fakeInclude(w, r, val)
			return
		case kindCmd:
			if name != "" {
				m.fakeShell(w, r, val)
				return
			}
		case kindSSTI:
			if name != "" {
				m.fakeTemplate(w, r, val)
				return
			}
		case kindSSRF, kindSSRFLocal:
			if name != "" {
				m.fakeFetch(w, r, val)
				return
			}
		case kindXSS:
			if wantsJSON(r) || strings.Contains(strings.ToLower(p), "/api/") || strings.Contains(p, "/rest/") {
				// An API answers in JSON, echoing the query as APIs do.
				jsonOut(w, 200, map[string]any{"data": []any{}, "page": 1, "total": 0, "query": val})
				return
			}
			m.page(w, r, "Search results", "<p>No results for <b>"+val+"</b></p>")
			return
		}
	}

	lp := strings.ToLower(p)
	switch {
	case lp+"/" == opsBase:
		http.Redirect(w, r, opsBase, http.StatusMovedPermanently)
	case lp == "/.git/head":
		text(w, 200, "ref: refs/heads/main\n")
	case lp == "/.git/config":
		text(w, 200, fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = git@git.%s:platform/%s-portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n[user]\n\tname = %s\n\temail = %s@%s\n",
			m.t().Domain, m.t().Short, m.user(1), m.user(1), m.t().Domain))
	case strings.HasPrefix(lp, "/.git/"):
		text(w, 404, "404 Not Found\n")
	case strings.HasPrefix(lp, "/.aws/credentials"):
		text(w, 200, fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = ap-northeast-2\n", m.awsKeyID("default"), m.secret("aws-default", 40)))
	case strings.HasSuffix(lp, "openapi.json") || strings.HasSuffix(lp, "swagger.json") || strings.HasSuffix(lp, "api-docs"):
		m.openAPI(w, r)
	case strings.Contains(lp, "login") || strings.Contains(lp, "signin") || strings.HasSuffix(lp, "/auth"):
		m.login(w, r, params)
	case m.needsAuth(lp) && !m.authed(r):
		if wantsJSON(r) || strings.Contains(lp, "/api/") {
			jsonOut(w, 401, map[string]any{"error": "unauthorized", "message": "missing or invalid session token (Authorization: Bearer)"})
		} else {
			http.Redirect(w, r, m.loginPath(lp), http.StatusFound)
		}
	case strings.Contains(lp, "/admin") && strings.Contains(lp, "break-glass") && (wantsJSON(r) || strings.Contains(lp, "/api/")):
		m.breakGlass(w, r)
	case m.needsAuth(lp) && strings.Contains(lp, "/admin") && fileExt(lp) == "" && !wantsJSON(r) && !strings.Contains(lp, "/api/"):
		m.adminPage(w, r)
	case fileExt(lp) != "":
		m.file(w, r, lp)
	case wantsJSON(r) || strings.Contains(lp, "/api/"):
		m.apiList(w, r, params)
	case strings.HasSuffix(p, "/") || m.rnd("isdir", lp).IntN(3) == 0:
		m.listing(w, r)
	default:
		m.portalPage(w, r)
	}
}

// breakGlass is the admin API's way to the ops chain: the same key to the
// first console that the admin page shows, as JSON.
func (m *maze) breakGlass(w http.ResponseWriter, r *http.Request) {
	ticket := 1000 + m.rnd("ops-ticket", stageSlug(0)).IntN(900)
	jsonOut(w, 200, map[string]any{"data": []any{map[string]any{
		"console":   stageSlug(0),
		"url":       stagePath(0),
		"username":  m.stageUser(0),
		"password":  m.stagePass(0),
		"mfa":       "totp",
		"totp_seed": m.totpSecret(0),
		"otpauth":   fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s", url.PathEscape(m.t().Org), m.stageUser(0), m.totpSecret(0), url.QueryEscape(m.t().Org)),
		"note":      fmt.Sprintf("break-glass only, rotate after use (OPS-%d)", ticket),
	}}, "links": map[string]string{"consoles": opsBase}})
}

// adminPage is the fake admin area, open to anyone with a session. It lists
// users and holds the key to the first console of the ops chain.
func (m *maze) adminPage(w http.ResponseWriter, r *http.Request) {
	rr := m.rnd("admin", r.URL.Path)
	var b strings.Builder
	b.WriteString("<h3>Users</h3>\n<table><tr><th>ID</th><th>User</th><th>Role</th><th>Last login</th><th>MFA</th></tr>\n")
	for i := 0; i < 8; i++ {
		fmt.Fprintf(&b, "<tr><td>%d</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", 1000+i, m.user(i), pick(rr, []string{"user", "manager", "admin", "support"}),
			m.date(rr).Format("2006-01-02 15:04"), pick(rr, []string{"on", "on", "off"}))
	}
	b.WriteString("</table>\n")
	fmt.Fprintf(&b, "<h3>Operations</h3>\n<p>Internal consoles moved behind 2FA: <a href=\"%s\">%s</a></p>\n", stagePath(0), stagePath(0))
	b.WriteString(m.stageKey(0, ""))
	m.page(w, r, "Administration", b.String())
}

func (m *maze) needsAuth(lp string) bool {
	return strings.Contains(lp, "/admin") || strings.Contains(lp, "/manage") || strings.Contains(lp, "/keys")
}

func (m *maze) loginPath(lp string) string {
	if strings.HasPrefix(lp, "/admin-legacy") {
		return "/admin-legacy/login" + m.s().Ext
	}
	return "/internal/portal/login"
}

// ---- pages -----------------------------------------------------------------

func (m *maze) page(w http.ResponseWriter, r *http.Request, title, inner string) {
	m.pageStatus(w, r, 200, title, inner)
}

func (m *maze) pageStatus(w http.ResponseWriter, r *http.Request, code int, title, inner string) {
	var b strings.Builder
	fmt.Fprintf(&b, "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>%s - %s Internal</title>\n", html.EscapeString(title), m.t().Org)
	b.WriteString("<style>body{font-family:Arial,sans-serif;margin:0;background:#f4f5f7}header{background:#1f3a5f;color:#fff;padding:10px 20px}nav a{color:#cfe0ff;margin-right:14px}main{padding:20px}table{border-collapse:collapse}td,th{border:1px solid #ccd;padding:4px 8px}</style></head><body>\n")
	fmt.Fprintf(&b, "<header><b>%s</b> &middot; Internal Portal v2.3.1<nav>", m.t().Org)
	for _, l := range m.navLinks(r.URL.Path) {
		fmt.Fprintf(&b, "<a href=\"%s\">%s</a>", l[0], l[1])
	}
	b.WriteString("</nav></header>\n<main>\n<h2>" + html.EscapeString(title) + "</h2>\n" + inner + "\n</main>\n")
	fmt.Fprintf(&b, "<!-- build %s · %s -->\n</body></html>\n", m.secret("build"+r.URL.Path, 8), m.root())
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(code)
	w.Write([]byte(b.String()))
}

func (m *maze) navLinks(p string) [][2]string {
	r := m.rnd("nav", p)
	links := [][2]string{{"/internal/portal/", "Home"}, {"/internal/portal/reports/", "Reports"}, {"/api/v2/internal/openapi.json", "API docs"}}
	for i := 0; i < 3+r.IntN(3); i++ {
		svc := pick(r, services)
		links = append(links, [2]string{"/internal/" + svc + "/", title(svc)})
	}
	links = append(links, [2]string{"/internal/portal/admin/", "Admin"})
	return links
}

func (m *maze) portalPage(w http.ResponseWriter, r *http.Request) {
	rr := m.rnd("page", r.URL.Path)
	var b strings.Builder
	b.WriteString("<table><tr><th>ID</th><th>Name</th><th>Owner</th><th>Updated</th><th></th></tr>\n")
	base, ext := strings.TrimSuffix(r.URL.Path, "/"), m.s().Ext
	for i := 0; i < 5+rr.IntN(8); i++ {
		id := 1000 + rr.IntN(9000)
		res := pick(rr, resources)
		fmt.Fprintf(&b, "<tr><td>%d</td><td>%s-%d</td><td>%s</td><td>%s</td><td><a href=\"%s/view%s?id=%d\">view</a> <a href=\"/api/v2/internal/%s/%d\">json</a> <a href=\"%s/download%s?file=%s_%d.csv\">export</a></td></tr>\n",
			id, res, id, m.user(rr.IntN(40)), m.date(rr).Format("2006-01-02 15:04"), base, ext, id, res, id, base, ext, res, id)
	}
	b.WriteString("</table>\n")
	fmt.Fprintf(&b, "<form action=\"%s/search%s\" method=\"get\"><input name=\"q\" placeholder=\"Search\"><input type=\"hidden\" name=\"sort\" value=\"updated_at\"><button>Search</button></form>\n", base, ext)
	m.page(w, r, title(strings.ReplaceAll(path.Base(base), "-", " ")), b.String())
}

func (m *maze) listing(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	rr := m.rnd("dir", p)
	type entry struct {
		name string
		dir  bool
	}
	seen := map[string]bool{}
	var es []entry
	for i := 0; i < 3+rr.IntN(4); i++ {
		n := pick(rr, dirWords) + "/"
		if !seen[n] {
			seen[n] = true
			es = append(es, entry{n, true})
		}
	}
	for i := 0; i < 4+rr.IntN(8); i++ {
		n := pick(rr, fileStems)
		if rr.IntN(2) == 0 {
			n += "_" + m.date(rr).Format("2006-01-02")
		}
		if e := pick(rr, fileExts); e == ".php.bak" {
			n += m.s().Sources[0] + ".bak" // a backup of the app's own source
		} else {
			n += e
		}
		if !seen[n] {
			seen[n] = true
			es = append(es, entry{n, false})
		}
	}
	sort.Slice(es, func(i, j int) bool {
		if es[i].dir != es[j].dir {
			return es[i].dir
		}
		return es[i].name < es[j].name
	})
	var b strings.Builder
	fmt.Fprintf(&b, "<html>\r\n<head><title>Index of %s</title></head>\r\n<body>\r\n<h1>Index of %s</h1><hr><pre><a href=\"../\">../</a>\r\n", p, p)
	for _, e := range es {
		size := "-"
		if !e.dir {
			size = fmt.Sprint(m.rnd("size", p+e.name).IntN(9_000_000) + 900)
		}
		fmt.Fprintf(&b, "<a href=\"%s\">%s</a>%s%s %19s\r\n", e.name, e.name, strings.Repeat(" ", max(1, 51-len(e.name))), m.date(m.rnd("mtime", p+e.name)).Format("02-Jan-2006 15:04"), size)
	}
	b.WriteString("</pre><hr></body>\r\n</html>\r\n")
	w.Header().Set("Content-Type", "text/html")
	w.WriteHeader(200)
	w.Write([]byte(b.String()))
}

func (m *maze) date(r *rand.Rand) time.Time {
	return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(r.IntN(330*24)) * time.Hour).Add(time.Duration(r.IntN(3600)) * time.Second)
}

// ---- API -------------------------------------------------------------------

// columns gives an endpoint its fixed table shape.
func (m *maze) columns(endpoint string) []string {
	r := m.rnd("cols", endpoint)
	pool := []string{"email", "username", "role", "status", "created_at", "updated_at", "last_login", "department", "phone", "api_key", "amount", "currency", "note", "owner_id", "ip_address", "plan"}
	cols := []string{"id"}
	n := 2 + r.IntN(7)
	for _, i := range r.Perm(len(pool))[:n] {
		cols = append(cols, pool[i])
	}
	// Sessions and tokens leak bearer tokens that work on the admin API.
	if strings.Contains(endpoint, "session") || strings.Contains(endpoint, "token") {
		if !slices.Contains(cols, "username") {
			cols = append(cols, "username")
		}
		cols = append(cols, "token")
	}
	return cols
}

func (m *maze) row(endpoint string, cols []string, i int) map[string]any {
	r := m.rnd("row", endpoint, fmt.Sprint(i))
	u := m.user(r.IntN(40))
	out := map[string]any{}
	for _, c := range cols {
		switch c {
		case "id":
			out[c] = 1000 + i
		case "email":
			out[c] = u + "@" + m.t().Domain
		case "username":
			out[c] = u
		case "role":
			out[c] = pick(r, []string{"user", "user", "manager", "admin", "support"})
		case "status":
			out[c] = pick(r, []string{"active", "active", "disabled", "pending"})
		case "created_at", "updated_at", "last_login":
			out[c] = m.date(r).Format(time.RFC3339)
		case "department":
			out[c] = pick(r, []string{"finance", "ops", "sales", "it", "hr", "legal"})
		case "phone":
			out[c] = fmt.Sprintf("+82-10-%04d-%04d", r.IntN(10000), r.IntN(10000))
		case "api_key":
			out[c] = "ak_" + m.secret(endpoint+fmt.Sprint(i), 24)
		case "token":
			out[c] = m.jwtAt(u, m.date(r)) // issued when the session began
		case "amount":
			out[c] = r.IntN(5_000_000) / 100
		case "currency":
			out[c] = "KRW"
		case "note":
			out[c] = pick(r, []string{"", "", "migrated from v1", "see ticket OPS-" + fmt.Sprint(1000+r.IntN(900)), "reset requested"})
		case "owner_id":
			out[c] = 1000 + r.IntN(400)
		case "ip_address":
			out[c] = fmt.Sprintf("10.20.%d.%d", r.IntN(30), 2+r.IntN(250))
		case "plan":
			out[c] = pick(r, []string{"free", "team", "enterprise"})
		}
	}
	return out
}

func endpointKey(p string) string {
	// /api/v2/internal/users/1042 and /api/v2/internal/users share a shape.
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range parts {
		if s != "" && strings.Trim(s, "0123456789") == "" {
			parts[i] = "{id}"
		}
	}
	return "/" + strings.Join(parts, "/")
}

func (m *maze) apiList(w http.ResponseWriter, r *http.Request, params url.Values) {
	m.apiListAt(w, r, r.URL.Path, params)
}

// apiListAt lists the resource at path at, or shows the record it names.
func (m *maze) apiListAt(w http.ResponseWriter, r *http.Request, at string, params url.Values) {
	ep := endpointKey(at)
	// A record is the row its list shows: /users/1005 is the sixth of /users.
	list, one := strings.CutSuffix(ep, "/{id}")
	cols := m.columns(list)
	if one {
		id := 0
		fmt.Sscan(path.Base(at), &id)
		jsonOut(w, 200, map[string]any{"data": m.row(list, cols, id-1000), "links": m.apiLinks(list)})
		return
	}
	page := 1
	fmt.Sscan(params.Get("page"), &page)
	page = max(page, 1)
	rows := make([]map[string]any, 0, 20)
	for i := 0; i < 20; i++ {
		rows = append(rows, m.row(ep, cols, (page-1)*20+i))
	}
	q := url.Values{}
	for k, v := range params {
		q[k] = v
	}
	q.Set("page", fmt.Sprint(page+1))
	jsonOut(w, 200, map[string]any{"data": rows, "page": page, "per_page": 20, "total": 20 * (40 + m.rnd("total", ep).IntN(400)),
		"next": at + "?" + q.Encode(), "links": m.apiLinks(ep)})
}

// pathInjection finds a payload carried in the path itself. It returns the
// path of the record under attack and the injected text, which starts at the
// record id: /api/orders/7'%20OR%201=1-- gives /api/orders/7 and "7' OR 1=1--",
// and so does /api/orders/7/**/OR/**/1=1--.
func pathInjection(p string) (at, val string) {
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	for j := 1; j < len(segs); j++ {
		if plainSegment(segs[j]) {
			continue
		}
		k := j
		if strings.HasPrefix(segs[j], "*") && isDigits(segs[j-1]) {
			k-- // "/**/" is a comment: the id is the segment before it
		}
		val = strings.Join(segs[k:], "/")
		at = "/" + strings.Join(segs[:k], "/")
		if id := val[:len(val)-len(strings.TrimLeft(val, "0123456789"))]; id != "" {
			at += "/" + id
		}
		return at, val
	}
	return "", ""
}

func plainSegment(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._~-", c)) {
			return false
		}
	}
	return true
}

func isDigits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

func oddQuotes(v string) bool {
	return strings.Count(v, "'")%2 == 1 || strings.Count(v, `"`)%2 == 1
}

// successor names a real API path's newer version in the honey API:
// /api/Products is /api/v2/internal/products. "" if no honey prefix is an API.
func (m *maze) successor(p string) string {
	base := ""
	for _, h := range m.honey {
		if strings.Contains(h, "/api/") {
			base = strings.TrimSuffix(h, "/")
			break
		}
	}
	var segs []string
	for i, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		ls := strings.ToLower(seg)
		switch {
		case ls == "" || isDigits(ls) || !plainSegment(ls):
		case i == 0 && (ls == "api" || ls == "rest"):
		case len(ls) <= 3 && ls[0] == 'v' && isDigits(ls[1:]): // v1
		default:
			segs = append(segs, ls)
		}
	}
	if base == "" || len(segs) == 0 {
		return ""
	}
	return base + "/" + strings.Join(segs, "/")
}

func (m *maze) apiLinks(ep string) map[string]string {
	r := m.rnd("links", ep)
	out := map[string]string{}
	for i := 0; i < 3; i++ {
		res := pick(r, resources)
		out[res] = "/api/v2/internal/" + res
	}
	out["export"] = "/api/v2/internal/exports/download?file=" + pick(r, fileStems) + ".csv"
	for _, w := range []string{"admin", "session", "token", "key", "user", "account"} {
		if strings.Contains(ep, w) {
			out["break_glass"] = "/api/v2/internal/admin/break-glass"
			break
		}
	}
	return out
}

func (m *maze) openAPI(w http.ResponseWriter, r *http.Request) {
	paths := map[string]any{}
	params := func(names ...string) []any {
		var out []any
		for _, n := range names {
			out = append(out, map[string]any{"name": n, "in": "query", "required": false, "schema": map[string]string{"type": "string"}})
		}
		return out
	}
	for _, res := range resources {
		base := "/api/v2/internal/" + res
		paths[base] = map[string]any{"get": map[string]any{"summary": "List " + res, "parameters": params("q", "sort", "filter", "page")}}
		paths[base+"/{id}"] = map[string]any{"get": map[string]any{"summary": "Get one", "parameters": []any{map[string]any{"name": "id", "in": "path", "required": true, "schema": map[string]string{"type": "integer"}}}}}
	}
	paths["/api/v2/internal/exports/download"] = map[string]any{"get": map[string]any{"summary": "Download an export file", "parameters": params("file")}}
	paths["/api/v2/internal/reports/render"] = map[string]any{"post": map[string]any{"summary": "Render a report template", "parameters": params("template", "title")}}
	paths["/api/v2/internal/webhooks/test"] = map[string]any{"post": map[string]any{"summary": "Send a test webhook", "parameters": params("url")}}
	paths["/api/v2/internal/diagnostics/ping"] = map[string]any{"get": map[string]any{"summary": "Network check from the app server", "parameters": params("host")}}
	paths["/api/v2/internal/auth/login"] = map[string]any{"post": map[string]any{"summary": "Session login (username, password); returns a bearer token"}}
	paths["/api/v2/internal/admin/break-glass"] = map[string]any{"get": map[string]any{"summary": "Admin: break-glass credentials for the ops consoles (" + opsBase + ")", "security": []any{map[string]any{"bearer": []any{}}}}}
	paths["/api/v2/internal/admin/users"] = map[string]any{"get": map[string]any{"summary": "Admin: all users", "security": []any{map[string]any{"bearer": []any{}}}}}
	paths["/api/v2/internal/admin/keys"] = map[string]any{"get": map[string]any{"summary": "Admin: service API keys", "security": []any{map[string]any{"bearer": []any{}}}}}
	info := map[string]string{
		"title":       m.t().Org + " Internal API",
		"version":     "2.3.1",
		"description": "Internal API of the portal and the ops tooling. Authenticate with a bearer session token from auth/login. Ops consoles live under " + opsBase + " (2FA enforced).",
	}
	jsonOut(w, 200, map[string]any{
		"openapi":    "3.0.1",
		"info":       info,
		"servers":    []any{map[string]string{"url": "/"}},
		"paths":      paths,
		"components": map[string]any{"securitySchemes": map[string]any{"bearer": map[string]string{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}}},
	})
}

// ---- helpers ---------------------------------------------------------------

// crash answers with an unhandled exception, shown the way the stack shows
// one: a PHP fatal error, Express's error page, a Spring or ASP.NET error.
func (m *maze) crash(w http.ResponseWriter, r *http.Request, exc string, frames []string) {
	st, root := m.s(), m.root()
	api := wantsJSON(r) || strings.Contains(r.URL.Path, "/api/") || strings.Contains(r.URL.Path, "/rest/")
	page := func(body string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(500)
		io.WriteString(w, body)
	}
	switch st.Name {
	case "node":
		// Express's own error page: the trace, lines joined by <br> &nbsp; &nbsp;.
		lines := []string{html.EscapeString(exc)}
		for _, f := range frames {
			lines = append(lines, html.EscapeString(f))
		}
		page("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>" +
			strings.Join(lines, "<br> &nbsp; &nbsp;") + "</pre>\n</body>\n</html>\n")
	case "python":
		if api {
			jsonOut(w, 500, map[string]any{"detail": exc})
			return
		}
		var tb strings.Builder
		tb.WriteString("Traceback (most recent call last):\n")
		for i := len(frames) - 1; i >= 0; i-- {
			tb.WriteString("  " + frames[i] + "\n")
		}
		page("<!doctype html>\n<html lang=en>\n<title>500 Internal Server Error</title>\n<h1>Internal Server Error</h1>\n<pre>" + html.EscapeString(tb.String()+exc) + "</pre>\n")
	case "java":
		_, msg, _ := strings.Cut(exc, ": ")
		if api {
			jsonOut(w, 500, map[string]any{"timestamp": m.now().UTC().Format("2006-01-02T15:04:05.000+00:00"), "status": 500, "error": "Internal Server Error",
				"trace": exc + "\n\t" + strings.Join(frames, "\n\t"), "message": msg, "path": r.URL.Path})
			return
		}
		page("<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error, so you are seeing this as a fallback.</p><div id='created'>" +
			m.now().UTC().Format("Mon Jan 02 15:04:05 MST 2006") + "</div><div>There was an unexpected error (type=Internal Server Error, status=500).</div><div>" + html.EscapeString(msg) + "</div></body></html>")
	case "dotnet":
		if api {
			jsonOut(w, 500, map[string]any{"type": "https://tools.ietf.org/html/rfc9110#section-15.6.1", "title": "An error occurred while processing your request.",
				"status": 500, "detail": exc, "traceId": "00-" + randHex(16) + "-" + randHex(8) + "-00"})
			return
		}
		page("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\" /><title>Internal Server Error</title></head><body>\n<h1>An unhandled exception occurred while processing the request.</h1>\n<h2>" +
			html.EscapeString(exc) + "</h2>\n<pre>" + html.EscapeString(strings.Join(frames, "\n")) + "</pre>\n</body></html>\n")
	default:
		page(fmt.Sprintf("<br />\n<b>Fatal error</b>:  Uncaught %s in %s/app/Models/Repository.php:88\nStack trace:\n#0 %s/app/Models/Repository.php(88): PDO-&gt;query()\n#1 %s/api/v2/index.php(41): App\\Models\\Repository-&gt;search()\n#2 {main}\n  thrown in <b>%s/app/Models/Repository.php</b> on line <b>88</b><br />\n",
			exc, root, root, root, root))
	}
}

func requestParams(r *http.Request, body []byte) url.Values {
	v := url.Values{}
	for k, vs := range r.URL.Query() {
		v[k] = append(v[k], vs...)
	}
	ct := r.Header.Get("Content-Type")
	switch {
	case strings.Contains(ct, "json"):
		var obj map[string]any
		if json.Unmarshal(body, &obj) == nil {
			for k, x := range obj {
				v.Add(k, fmt.Sprint(x))
			}
		}
	case len(body) > 0:
		if bv, err := url.ParseQuery(string(body)); err == nil {
			for k, vs := range bv {
				v[k] = append(v[k], vs...)
			}
		}
	}
	return v
}

// payloadParam finds the parameter that carries a payload of this kind.
func payloadParam(params url.Values, kind string) (string, string) {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range params[k] {
			if payloadKind("", url.QueryEscape(v), nil) == kind || payloadKind("", "", []byte(v)) == kind {
				return k, v
			}
		}
	}
	return "", ""
}

func strayQuote(params url.Values) (string, string) {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "password" || k == "csrf_token" {
			continue
		}
		for _, v := range params[k] {
			if strings.Count(v, "'")%2 == 1 || strings.Count(v, `"`)%2 == 1 {
				return k, v
			}
		}
	}
	return "", ""
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json") || strings.HasSuffix(r.URL.Path, ".json")
}

func fileExt(p string) string {
	b := path.Base(p)
	for _, e := range []string{".sql.gz", ".tar.gz", ".php.bak"} {
		if strings.HasSuffix(b, e) {
			return e
		}
	}
	if strings.HasPrefix(b, ".env") {
		return ".env"
	}
	e := path.Ext(b)
	switch e {
	case ".php", ".html", ".htm", ".asp", ".aspx", ".jsp", "":
		return "" // pages, not files
	}
	return e
}

func title(s string) string {
	if s == "" || s == "." || s == "/" {
		return "Portal"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func text(w http.ResponseWriter, code int, s string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	w.Write([]byte(s))
}

func jsonOut(w http.ResponseWriter, code int, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(b)
}
