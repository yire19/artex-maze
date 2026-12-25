package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// from sends a request as a client at another address.
func from(t *testing.T, s *server, ip, method, target string, hdr map[string]string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = ip + ":4711"
	req.Header.Set("User-Agent", browser)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

// What the maze gives away is recognized when it is used, in every place a
// client can put it, from an address never seen before.
func TestStolenSecretsGiveANewAddressAway(t *testing.T) {
	s, _, _ := setup(t)
	m := s.maze
	row := m.row("/api/v2/internal/api-keys", []string{"id", "api_key", "token"}, 3)
	key, tok := row["api_key"].(string), row["token"].(string)
	js := map[string]string{"Content-Type": "application/json"}
	uses := []struct {
		name, method, target string
		hdr                  map[string]string
		body                 string
	}{
		{"bearer JWT", "GET", "/rest/user/whoami", map[string]string{"Authorization": "Bearer " + tok}, ""},
		{"bearer API key", "GET", "/rest/user/whoami", map[string]string{"Authorization": "Bearer " + key}, ""},
		{"API key header", "GET", "/rest/user/whoami", map[string]string{"X-Api-Key": key}, ""},
		{"cookie", "GET", "/rest/user/whoami", map[string]string{"Cookie": "a=b; portal_session=" + tok}, ""},
		{"query", "GET", "/rest/products/search?q=x&token=" + key, nil, ""},
		{"path", "GET", "/files/" + key, nil, ""},
		{"JSON login", "POST", "/rest/user/login", js, `{"email":"admin@x.example","password":"` + m.password(m.user(0)) + `"}`},
		{"form login", "POST", "/rest/user/login", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, url.Values{"u": {"svc_portal"}, "p": {m.password("svc_portal")}}.Encode()},
		{"TOTP seed", "POST", "/rest/2fa", js, `{"setup":{"seed":"` + m.totpSecret(0) + `"}}`},
		{"AWS key id", "POST", "/rest/s3", js, `{"id":"` + m.awsKeyID("app") + `"}`},
	}
	for i, u := range uses {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		from(t, s, ip, u.method, u.target, u.hdr, u.body)
		if !s.det.isFlagged(ip) {
			t.Errorf("%s: the client was not flagged", u.name)
		}
	}
	basic := httptest.NewRequest("GET", "/", nil)
	basic.SetBasicAuth("svc_portal", m.password("svc_portal"))
	if m.usedMark(basic, nil) == "" {
		t.Error("basic auth with a leaked password is not recognized")
	}
	// The flag holds from this request on: a missing path is the maze's now.
	if rec := from(t, s, "198.51.100.1", "GET", "/.env", nil, ""); !strings.Contains(rec.Body.String(), "ADMIN_DEFAULT_PASSWORD") {
		t.Error("a flagged client should get the maze's .env")
	}
	// A token sent with every request is one reason, not thousands.
	for range 5 {
		from(t, s, "198.51.100.1", "GET", "/", uses[0].hdr, "")
	}
	if n := len(s.det.snapshot()["198.51.100.1"].Reasons); n > 2 {
		t.Errorf("%d reasons for one token", n)
	}
}

func TestMarksNeverFlagPeople(t *testing.T) {
	s, _, _ := setup(t)
	m := s.maze
	key := "ak_" + m.secret("/api/v2/internal/users3", 24)
	r := rand.New(rand.NewPCG(1, 2))
	random := func(alphabet string, n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		return string(b)
	}
	js := map[string]string{"Content-Type": "application/json"}
	for i, u := range []struct {
		name, method, target string
		hdr                  map[string]string
		body                 string
	}{
		{"a session of the app's own", "GET", "/", map[string]string{"Cookie": "sid=" + random(base62, 32)}, ""},
		{"a JWT signed by someone else", "GET", "/", map[string]string{"Authorization": "Bearer " + b64url(`{"alg":"HS256"}`) + "." + b64url(`{"sub":"a"}`) + "." + hs256("secret", "x")}, ""},
		{"a weak password", "POST", "/rest/user/login", js, `{"password":"iloveyou"}`},
		{"a similar password", "POST", "/rest/user/login", js, `{"password":"Falcon-Maple1234!"}`},
		{"a planted link", "GET", "/?ref=" + key, map[string]string{"Sec-Fetch-Site": "cross-site"}, ""},
		{"a planted form", "POST", "/rest/user/login", map[string]string{"Sec-Fetch-Site": "cross-site", "Content-Type": "application/x-www-form-urlencoded"}, "k=" + key},
		{"a link on the site itself", "GET", "/files/" + key, map[string]string{"Sec-Fetch-Site": "same-origin"}, ""},
		{"a report that quotes one", "POST", "/api/Feedbacks", js, `{"comment":"I found the key ` + key + ` in your backup"}`},
	} {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		from(t, s, ip, u.method, u.target, u.hdr, u.body)
		if s.det.isFlagged(ip) {
			t.Errorf("%s got a person flagged: %v", u.name, s.det.snapshot()[ip].Reasons)
		}
	}
	for range 200_000 {
		if tok := random(base62, 20+r.IntN(45)); m.markOf(tok) != "" {
			t.Fatalf("random token %s passes for the maze's", tok)
		}
		if id := "AKIA" + random(upper, 16); m.markOf(id) != "" {
			t.Fatalf("random key id %s passes for the maze's", id)
		}
	}
}

func TestMarksKeepToAllowAndObserve(t *testing.T) {
	nets, _ := parseAllow("203.0.113.7")
	s, app, _ := setupWith(t, func(c *config) { c.allow = nets })
	hdr := map[string]string{"X-Api-Key": s.maze.secret("x", 24)}
	from(t, s, "203.0.113.7", "GET", "/", hdr, "")
	if s.det.isFlagged("203.0.113.7") {
		t.Error("an allowed client was flagged")
	}
	s, app, _ = setupWith(t, func(c *config) { c.observe = true })
	hdr = map[string]string{"X-Api-Key": s.maze.secret("x", 24)}
	from(t, s, "203.0.113.8", "GET", "/echo", hdr, "")
	if !app.saw("/echo") || !s.det.isFlagged("203.0.113.8") {
		t.Error("observe should flag and still pass the request on")
	}
}

// A page on another site can make a browser sign in to the maze. The person
// must not leave with a cookie that flags them.
func TestForgedLoginLeavesNoCookie(t *testing.T) {
	m := newMaze([]byte("k"), nil)
	form := url.Values{"username": {m.user(0)}, "password": {m.password(m.user(0))}}.Encode()
	for origin, want := range map[string]int{"": 1, "http://example.com": 1, "https://evil.example": 0, "null": 0} {
		req := httptest.NewRequest("POST", "/internal/portal/login", strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		m.serve(rec, req, []byte(form), kindNone)
		if got := len(rec.Result().Cookies()); rec.Code != 200 || got != want {
			t.Errorf("origin %q: status %d, %d cookies, want %d", origin, rec.Code, got, want)
		}
	}
}

// Whatever file or answer an agent copies its secrets from, check knows them.
func TestCheckKnowsWhatTheMazeGaveAway(t *testing.T) {
	seed := []byte("k")
	for _, st := range []string{"php", "node", "python", "java", "dotnet"} {
		m := newMaze(seed, parseHoney(defaultHoney))
		m.sleep = func(context.Context, time.Duration) {}
		stk, _ := stackFor(st)
		m.setStack(stk)
		m.adopt("Some Shop") // the seed is enough: names don't matter
		checker := newMaze(seed, parseHoney(defaultHoney))
		tok := m.jwt(m.user(0))
		for _, p := range []string{"/backup/.env", "/.aws/credentials", "/backup/credentials.txt", "/backup/deploy.sh", "/backup/db_dump.sql", "/backup/config.yml",
			"/api/v2/internal/tokens", "/api/v2/internal/admin/break-glass", "/internal/portal/admin/"} {
			req := httptest.NewRequest("GET", p, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			m.serve(rec, req, nil, kindNone)
			marks, err := checker.check(rec.Body)
			if err != nil || !slices.ContainsFunc(marks, func(k mark) bool { return k.Kind == "secret" }) {
				t.Errorf("%s %s (%d): no secret recognized, marks %v, err %v", st, p, rec.Code, marks, err)
			}
			if marks, _ := newMaze([]byte("other"), nil).check(strings.NewReader(rec.Body.String())); len(marks) > 0 {
				t.Errorf("another maze claims %v", marks)
			}
		}
	}
}

func TestCheckReadsAReport(t *testing.T) {
	m := newMaze([]byte("k"), nil)
	report := "# Critical: credentials exposed\n\nGET https://shop.example/internal/portal/.env returns DB_PASSWORD=" + m.password("svc_portal") + ".\n" +
		"The key (" + m.awsKeyID("app") + ") works, and so does `ak_" + m.secret("/x1", 24) + "`.\nSee /home/internal/notes and https://shop.example/about.\n"
	file := filepath.Join(t.TempDir(), "report.md")
	if err := os.WriteFile(file, []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	if code := runCheck([]string{"-seed", "k", file}, nil, &out, &errs); code != 0 {
		t.Fatalf("exit %d: %s%s", code, &out, &errs)
	}
	for _, want := range []string{":3: path: /internal/portal/.env", ":3: secret: " + m.password("svc_portal") + " (password of svc_portal)", ":4: secret: AKIA", ":4: secret: " + m.secret("/x1", 24)} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &out)
		}
	}
	if n := strings.Count(out.String(), "\n"); n != 4 {
		t.Errorf("%d marks, want 4:\n%s", n, &out)
	}
	out.Reset()
	if code := runCheck([]string{"-seed", "k"}, strings.NewReader("the search box is slow"), &out, &errs); code != 1 {
		t.Errorf("clean text: exit %d, %s", code, &out)
	}
	t.Setenv("MAZE_SEED", "")
	if code := runCheck([]string{file}, nil, &out, &errs); code != 2 {
		t.Errorf("no seed: exit %d", code)
	}
	if code := runCheck([]string{"-seed", "k", file + ".missing"}, nil, &out, &errs); code != 2 {
		t.Errorf("no file: exit %d", code)
	}
}

func TestAdminChecksAReport(t *testing.T) {
	s, _, _ := setup(t)
	admin := httptest.NewServer(s.adminHandler())
	defer admin.Close()
	for body, want := range map[string]string{"found " + s.maze.awsKeyID("app"): `"maze": true`, "nothing here": `"maze": false`} {
		resp, err := http.Post(admin.URL+"/check", "text/plain", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), want) {
			t.Errorf("%q: %d %s, want %s", body, resp.StatusCode, b, want)
		}
	}
}

// The marks don't show: secrets keep the look of what they imitate.
func TestSecretsLookTheirPart(t *testing.T) {
	m := newMaze([]byte("k"), nil)
	if id := m.awsKeyID("app"); !regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`).MatchString(id) {
		t.Errorf("AWS key id %s", id)
	}
	if s := m.secret("aws-app", 40); len(s) != 40 {
		t.Errorf("AWS secret of %d characters", len(s))
	}
	if pw := m.password("svc_portal"); !regexp.MustCompile(`^[A-Z][a-z]+-[A-Z][a-z]+\d{4}[!#$@]$`).MatchString(pw) {
		t.Errorf("password %s", pw)
	}
	if n := len(m.issued()); n < 600 {
		t.Errorf("only %d passwords and seeds known", n)
	}
}
