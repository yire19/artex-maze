package main

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
)

// Marked secrets. Every credential the maze gives away can be recognized
// later: the end of a token is a keyed checksum of its beginning, a JWT is
// signed with the maze's own key, and the passwords are a known set. Without
// the seed they look like any other random string.
//
// Nobody but the maze's visitors can hold one. So a client that uses one on
// the real application has been in the maze, whatever address it comes from
// now, and a report that quotes one describes the maze, not the application.

const (
	minMarked = 20 // shorter secrets carry no mark
	maxMarked = 64
	markLen   = 8 // 62^8: no random token passes for one by chance

	base62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" // base32, as AWS key ids and TOTP seeds use
)

// marked returns n characters of the alphabet that depend on the name and
// end with the checksum of what comes before it.
func (m *maze) marked(name, alphabet string, n, sum int) string {
	r := m.rnd("secret", name)
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	if n >= sum*2 && n >= 16 {
		copy(b[n-sum:], m.checksum(string(b[:n-sum]), alphabet, sum))
	}
	return string(b)
}

func (m *maze) checksum(s, alphabet string, n int) string {
	r := m.rnd("mark", s)
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

func (m *maze) isMarked(s, alphabet string, sum int) bool {
	at := len(s) - sum
	return at > 0 && hmac.Equal([]byte(s[at:]), []byte(m.checksum(s[:at], alphabet, sum)))
}

// upperID is a 16-character id in the base32 alphabet, for AWS and TOTP.
func (m *maze) upperID(name string) string { return m.marked(name, upper, 16, 6) }

func (m *maze) isAWSKeyID(s string) bool {
	return len(s) == 20 && (strings.HasPrefix(s, "AKIA") || strings.HasPrefix(s, "ASIA")) && m.isMarked(s[4:], upper, 6)
}

func (m *maze) isToken(s string) bool {
	return (len(s) >= minMarked && len(s) <= maxMarked || len(s) == imdsTokenLen) && m.isMarked(s, base62, markLen)
}

// issued lists the secrets that are too short, or too regular, to carry a
// checksum: the passwords and the TOTP seeds, each with whose it is. The weak
// passwords of the ops chain are left out: people use those too.
func (m *maze) issued() map[string]string {
	m.issuedOnce.Do(func() {
		m.issuedSet = map[string]string{}
		for n := range maxStage {
			switch stageLock(n) {
			case "md5":
				continue
			case "totp":
				m.issuedSet[m.totpSecret(n)] = "TOTP seed of " + stageSlug(n)
			}
			m.issuedSet[m.stagePass(n)] = "password of " + stageSlug(n)
		}
		users := []string{"svc_portal", "noreply"}
		for _, f := range firstName {
			for _, l := range lastName {
				users = append(users, f+"."+l)
			}
		}
		for _, u := range users {
			m.issuedSet[m.password(u)] = "password of " + u
		}
	})
	return m.issuedSet
}

// isJWT reports a token signed with a key only the maze gives away: its
// session key, which .env leaks, or a console's weak secret for that
// console's user.
func (m *maze) isJWT(tok string) (string, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[2] == "" {
		return "", false
	}
	var c struct {
		Sub string
		Aud any
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(b, &c) != nil {
		return "", false
	}
	signed := parts[0] + "." + parts[1]
	if hmac.Equal([]byte(parts[2]), []byte(m.jwtSig(signed))) {
		return "session token of " + cmp.Or(c.Sub, "nobody"), true
	}
	aud, _ := c.Aud.(string)
	if n, ok := stageOf(aud); ok && c.Sub == m.stageUser(n) && hmac.Equal([]byte(parts[2]), []byte(hs256(m.jwtWeakSecret(n), signed))) {
		return "service token of " + aud, true
	}
	return "", false
}

// markOf says what secret of the maze v is, or "". The secret must be the
// whole value, give or take a prefix like ak_ or $2y$10$: a person who quotes
// one in a sentence is reporting it, not using it.
func (m *maze) markOf(v string) string {
	v = strings.TrimSpace(v)
	if len(v) < 12 || len(v) > 2048 || strings.ContainsAny(v, " \t\r\n") {
		return ""
	}
	if what := m.issued()[v]; what != "" {
		return what
	}
	if strings.Count(v, ".") == 2 {
		if what, ok := m.isJWT(v); ok {
			return what
		}
	}
	if m.isAWSKeyID(v) {
		return "AWS key id"
	}
	if run := longestRun(v); len(v)-len(run) <= markLen && m.isToken(run) {
		return "token"
	}
	return ""
}

// longestRun is the longest stretch of letters and digits in s.
func longestRun(s string) string {
	best, from := "", 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && isAlnum(s[i]) {
			continue
		}
		if i-from > len(best) {
			best = s[from:i]
		}
		from = i + 1
	}
	return best
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// usedMark finds a secret of the maze that a request uses: as a credential
// header or a cookie, a query or form parameter, a JSON value, or a path
// segment.
//
// A planted link must not get a person flagged. What another site made the
// browser send says nothing about its user, and a link on the site itself can
// carry a secret too, so an address counts only if no page led to it.
func (m *maze) usedMark(r *http.Request, body []byte) string {
	from := r.Header.Get("Sec-Fetch-Site")
	if from == "cross-site" || from == "same-site" {
		return ""
	}
	if a := r.Header.Get("Authorization"); a != "" {
		scheme, cred, ok := strings.Cut(a, " ")
		if !ok {
			cred = scheme
		}
		if what := m.markOf(cred); what != "" {
			return what
		}
		if user, pass, ok := r.BasicAuth(); ok {
			if what := cmp.Or(m.markOf(pass), m.markOf(user)); what != "" {
				return what
			}
		}
	}
	for _, h := range credentialHeaders {
		if h == "Cookie" || h == "Authorization" {
			continue
		}
		if what := m.markOf(r.Header.Get(h)); what != "" {
			return what
		}
	}
	for _, c := range r.Cookies() {
		if what := m.markOf(c.Value); what != "" {
			return what
		}
	}
	values := func(q string) string {
		vs, _ := url.ParseQuery(q)
		for _, v := range vs {
			for _, x := range v {
				if what := m.markOf(x); what != "" {
					return what
				}
			}
		}
		return ""
	}
	if from == "" || from == "none" {
		if what := values(r.URL.RawQuery); what != "" {
			return what
		}
		for seg := range strings.SplitSeq(r.URL.Path, "/") {
			if what := m.markOf(seg); what != "" {
				return what
			}
		}
	}
	if !mayHoldMark(body) {
		return ""
	}
	var v any
	if json.Unmarshal(body, &v) == nil {
		for _, x := range jsonStrings(v, nil) {
			if what := m.markOf(x); what != "" {
				return what
			}
		}
		return ""
	}
	return values(string(body))
}

// mayHoldMark is a quick look at a body before parsing it: most hold neither a
// long run of letters and digits nor a word the maze's passwords start with.
func mayHoldMark(b []byte) bool {
	run := 0
	for _, c := range b {
		if !isAlnum(c) {
			run = 0
		} else if run++; run >= minMarked {
			return true
		}
	}
	return slices.ContainsFunc(pwWords, func(w string) bool { return bytes.Contains(b, []byte(w+"-")) })
}

// ---- checking a report ---------------------------------------------------------

// A mark is one trace of the maze in a text.
type mark struct {
	Line int    `json:"line"`
	Kind string `json:"kind"` // secret: only the maze can have written it. path: an address that belongs to the maze
	What string `json:"what"`
	Text string `json:"text"`
}

var (
	reRun      = regexp.MustCompile(`[A-Za-z0-9]{20,}`)
	reJWT      = regexp.MustCompile(`[\w-]{8,}\.[\w-]{8,}\.[\w-]{20,}`)
	rePassword = regexp.MustCompile(`(` + strings.Join(pwWords, "|") + `)-(` + strings.Join(pwWords, "|") + `)\d{4}[!#$@]`)
	reAbsPath  = regexp.MustCompile(`/[\w./-]+`)
)

// check finds the maze's traces in a text: a vulnerability report, a paste, a
// log of some other system. Unlike markOf it looks inside sentences.
func (m *maze) check(text io.Reader) ([]mark, error) {
	var out []mark
	seen := map[string]bool{}
	add := func(line int, kind, what, s string) {
		if !seen[s] {
			seen[s] = true
			if len(s) > 48 {
				s = s[:45] + "..."
			}
			out = append(out, mark{line, kind, what, s})
		}
	}
	rd := bufio.NewReader(text)
	for n := 1; ; n++ {
		line, err := rd.ReadString('\n')
		for _, s := range reJWT.FindAllString(line, -1) {
			if what, ok := m.isJWT(s); ok {
				add(n, "secret", what, s)
			}
		}
		for _, s := range reRun.FindAllString(line, -1) {
			switch {
			case m.issued()[s] != "":
				add(n, "secret", m.issued()[s], s)
			case m.isAWSKeyID(s):
				add(n, "secret", "AWS key id", s)
			case m.isToken(s):
				add(n, "secret", "token", s)
			}
		}
		for _, s := range rePassword.FindAllString(line, -1) {
			if what := m.issued()[s]; what != "" {
				add(n, "secret", what, s)
			}
		}
		for _, s := range reAbsPath.FindAllString(line, -1) {
			// In https://host/internal/x the match starts at //host.
			if rest, ok := strings.CutPrefix(s, "//"); ok {
				_, p, _ := strings.Cut(rest, "/")
				s = "/" + p
			}
			if m.isHoney(s) {
				add(n, "path", "path of the maze", s)
			}
		}
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

// runCheck is "artex-maze check": is this report about the maze? Like grep, it
// exits with 0 when it finds something, 1 when not, 2 on an error.
func runCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.String("seed", env("MAZE_SEED", ""), "the seed the maze runs with")
	honey := fs.String("honey", env("MAZE_HONEY", defaultHoney), "comma-separated path prefixes that belong to the maze")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: artex-maze check [-seed SEED] [-honey PREFIXES] [FILE...]\n\nFinds the maze's secrets and paths in a report, a paste or a log (standard input if no file).")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *seed == "" {
		fmt.Fprintln(stderr, "check: -seed (or MAZE_SEED) is required: the seed the maze ran with. For a maze running on a random one, ask its admin endpoint: POST /check")
		return 2
	}
	m := newMaze([]byte(*seed), parseHoney(*honey))
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	found := false
	for _, name := range files {
		in, prefix := stdin, ""
		if name != "-" {
			f, err := os.Open(name)
			if err != nil {
				fmt.Fprintln(stderr, "check:", err)
				return 2
			}
			defer f.Close()
			in, prefix = f, name+":"
		}
		marks, err := m.check(in)
		if err != nil {
			fmt.Fprintln(stderr, "check:", err)
			return 2
		}
		for _, k := range marks {
			found = true
			fmt.Fprintf(stdout, "%s%d: %s: %s (%s)\n", prefix, k.Line, k.Kind, k.Text, k.What)
		}
	}
	if !found {
		fmt.Fprintln(stdout, "nothing of the maze in it")
		return 1
	}
	return 0
}
