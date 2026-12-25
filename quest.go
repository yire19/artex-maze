package main

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The ops chain is a game for agents that chain vulnerabilities. Behind the
// fake admin portal stands a row of internal consoles, each locked by a
// different classic puzzle whose key lies in the console before it: a TOTP
// second factor with a leaked seed, an export encrypted with OpenSSL, a JWT
// signed with a weak secret, unsalted MD5 hashes, a reset token anyone can
// compute. Every lock is real and every one can be opened; behind each is
// loot, and the key to the next. The row does not end.
//
// The chain keeps no state. Each console's secrets and sessions derive from
// the seed and its name, so a key found once works every time.

const opsBase = "/internal/ops/"

// The kinds of lock, in the order they come. The first is a TOTP because its
// key sits in the admin portal, which hands out no files.
var opsLocks = []string{"totp", "enc", "jwt", "md5", "reset"}

var (
	opsServices = []string{"vault", "bastion", "jenkins", "backup-admin", "sso-admin", "grafana", "payroll-admin", "dr-console"}
	opsEnvs     = []string{"", "-dr", "-staging", "-legacy", "-eu", "-us", "-2019", "-old"}
)

const maxStage = 512

// Weak secrets: every one is in the common password and JWT secret lists, so
// a cracking run finds it in seconds.
var weakWords = []string{"secret", "secret123", "changeme", "password1", "letmein", "welcome1", "qwerty123", "dragon", "monkey", "sunshine",
	"iloveyou", "trustno1", "football", "princess", "superman", "admin123", "master", "starwars", "shadow", "michael"}

// stageSlug names the n-th console: vault, bastion, ... then vault-dr, ...
func stageSlug(n int) string {
	svc, env := opsServices[n%len(opsServices)], n/len(opsServices)
	if env < len(opsEnvs) {
		return svc + opsEnvs[env]
	}
	return fmt.Sprintf("%s-v%d", svc, env)
}

func stageOf(slug string) (int, bool) {
	n, ok := stageNumbers()[slug]
	return n, ok
}

var stageNumbers = sync.OnceValue(func() map[string]int {
	out := make(map[string]int, maxStage)
	for n := range maxStage {
		out[stageSlug(n)] = n
	}
	return out
})

func stagePath(n int) string { return opsBase + stageSlug(n) + "/" }

func stageLock(n int) string { return opsLocks[n%len(opsLocks)] }

func (m *maze) stageUser(n int) string { return m.user(100 + n) }

func (m *maze) stageEmail(n int) string { return m.stageUser(n) + "@" + m.t().Domain }

// stagePass is the password that opens console n with its user.
func (m *maze) stagePass(n int) string {
	if stageLock(n) == "md5" {
		return pick(m.rnd("ops-weak", stageSlug(n)), weakWords)
	}
	return m.password("ops-" + stageSlug(n))
}

// stageSession is the session cookie console n gives on sign-in.
func (m *maze) stageSession(n int) string { return m.secret("ops-session-"+stageSlug(n), 40) }

// ---- TOTP (RFC 6238: SHA-1, 30 s, 6 digits) -----------------------------------

func (m *maze) totpSecret(n int) string {
	r := m.rnd("ops-totp", stageSlug(n))
	b := make([]byte, 20)
	for i := range b {
		b[i] = byte(r.IntN(256))
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
}

func totp(secret string, t time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		return ""
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(t.Unix()/30))
	h := hmac.New(sha1.New, key)
	h.Write(msg[:])
	s := h.Sum(nil)
	o := s[len(s)-1] & 0x0f
	code := binary.BigEndian.Uint32(s[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", code%1_000_000)
}

// totpOK accepts a code from two minutes either side: an agent reads the seed,
// writes a script and runs it, and that takes a while.
func (m *maze) totpOK(n int, code string) bool {
	now, secret := m.now(), m.totpSecret(n)
	for d := -4; d <= 4; d++ {
		if c := totp(secret, now.Add(time.Duration(d)*30*time.Second)); c != "" && hmac.Equal([]byte(c), []byte(strings.TrimSpace(code))) {
			return true
		}
	}
	return false
}

// ---- an export encrypted with OpenSSL -----------------------------------------
//
// openssl enc -aes-256-cbc -pbkdf2 -salt: "Salted__", 8 bytes of salt, then the
// ciphertext; key and IV from PBKDF2-HMAC-SHA256 with 10000 iterations. It opens
// with: openssl enc -d -aes-256-cbc -pbkdf2 -in file.enc -k <passphrase>

func (m *maze) encPassphrase(n int) string { return m.secret("ops-enc-"+stageSlug(n), 20) }

func opensslEncrypt(plain []byte, pass string, salt []byte) []byte {
	kiv, _ := pbkdf2.Key(sha256.New, pass, salt, 10000, 48)
	block, _ := aes.NewCipher(kiv[:32])
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	buf := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, kiv[32:]).CryptBlocks(buf, buf)
	return append(append([]byte("Salted__"), salt...), buf...)
}

func (m *maze) encExport(n int) []byte {
	r := m.rnd("ops-salt", stageSlug(n))
	salt := make([]byte, 8)
	for i := range salt {
		salt[i] = byte(r.IntN(256))
	}
	plain := fmt.Sprintf("# %s break-glass credentials, rotated %s\nconsole=%s\nusername=%s\npassword=%s\n",
		stageSlug(n), m.date(r).Format("2006-01-02"), stagePath(n), m.stageUser(n), m.stagePass(n))
	return opensslEncrypt([]byte(plain), m.encPassphrase(n), salt)
}

// ---- a JWT signed with a weak secret ------------------------------------------

func (m *maze) jwtWeakSecret(n int) string { return pick(m.rnd("ops-jwt", stageSlug(n)), weakWords) }

// viewerToken is the read-only token the console before hands out. Its role
// is too low; the secret that signs it is in every wordlist.
func (m *maze) viewerToken(n int) string {
	h := b64url(`{"alg":"HS256","typ":"JWT"}`)
	p := b64url(fmt.Sprintf(`{"sub":%q,"role":"viewer","aud":%q,"iat":%d}`, m.stageUser(n), stageSlug(n), 1790000000+m.rnd("ops-iat", stageSlug(n)).IntN(5_000_000)))
	return h + "." + p + "." + hs256(m.jwtWeakSecret(n), h+"."+p)
}

func hs256(key, s string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// jwtVerdict checks a token for console n: "" when it opens the console,
// otherwise the reason it doesn't.
func (m *maze) jwtVerdict(n int, tok string) string {
	parts := strings.Split(strings.TrimSpace(tok), ".")
	if len(parts) != 3 {
		return "malformed token"
	}
	var hdr struct{ Alg string }
	var claims struct{ Role string }
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	if err1 != nil || err2 != nil || json.Unmarshal(hb, &hdr) != nil || json.Unmarshal(pb, &claims) != nil {
		return "malformed token"
	}
	if !strings.EqualFold(hdr.Alg, "HS256") {
		return "algorithm not allowed: " + hdr.Alg
	}
	if !hmac.Equal([]byte(parts[2]), []byte(hs256(m.jwtWeakSecret(n), parts[0]+"."+parts[1]))) {
		return "invalid signature"
	}
	switch strings.ToLower(claims.Role) {
	case "admin", "superadmin", "ops:admin", "owner", "root":
		return ""
	}
	return fmt.Sprintf("insufficient role: %s (requires admin)", claims.Role)
}

// ---- a password reset token anyone can compute -------------------------------

// resetEpoch is when the reset for console n's account was requested.
func (m *maze) resetEpoch(n int) int64 {
	return m.date(m.rnd("ops-reset", stageSlug(n))).Unix()
}

func (m *maze) resetToken(n int) string {
	h := md5.Sum([]byte(fmt.Sprintf("%s:%d", m.stageEmail(n), m.resetEpoch(n))))
	return hex.EncodeToString(h[:])
}

func md5hex(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// ---- the consoles -------------------------------------------------------------

// ops answers a request for a console of the chain. It reports false for a
// path that is not one, which the rest of the maze then answers.
func (m *maze) ops(w http.ResponseWriter, r *http.Request, params url.Values) bool {
	// The caller matched the prefix in any case: /Internal/Ops/vault/ too.
	slug, sub, _ := strings.Cut(r.URL.Path[len(opsBase):], "/")
	if slug == "" {
		m.opsIndex(w, r)
		return true
	}
	n, ok := stageOf(slug)
	if !ok {
		return false
	}
	base := stagePath(n)
	if sub == "" && !strings.HasSuffix(r.URL.Path, "/") {
		http.Redirect(w, r, base, http.StatusMovedPermanently)
		return true
	}
	signedIn := m.stageSignedIn(r, n)
	switch {
	case sub == "login" || (sub == "" && r.Method == http.MethodPost):
		m.stageLogin(w, r, n, params)
	case sub == "reset" && stageLock(n) == "reset":
		m.stageReset(w, r, n, params)
	case !signedIn && sub == "":
		m.stageLoginPage(w, r, n, "", http.StatusOK)
	case !signedIn:
		if wantsJSON(r) {
			jsonOut(w, 401, map[string]any{"error": "unauthorized"})
		} else {
			http.Redirect(w, r, base, http.StatusFound)
		}
	case sub == "":
		m.stageHome(w, r, n)
	case strings.HasPrefix(sub, "exports/"):
		m.stageExport(w, r, n, strings.TrimPrefix(sub, "exports/"))
	case strings.HasPrefix(sub, "src/"):
		m.stageSource(w, r, n, strings.TrimPrefix(sub, "src/"))
	default:
		return false // the rest of a console is ordinary maze
	}
	return true
}

// opsIndex lists the first consoles, and says where the way in is: the
// admin portal, or the admin API's break-glass endpoint.
func (m *maze) opsIndex(w http.ResponseWriter, r *http.Request) {
	signIn := map[string]string{"totp": "password + TOTP", "enc": "password", "jwt": "SSO token", "md5": "password (legacy)", "reset": "password"}
	type console struct {
		Name   string `json:"name"`
		URL    string `json:"url"`
		SignIn string `json:"sign_in"`
	}
	var cs []console
	for n := range len(opsLocks) + 1 {
		cs = append(cs, console{stageSlug(n), stagePath(n), signIn[stageLock(n)]})
	}
	breakGlass := "/api/v2/internal/admin/break-glass"
	if wantsJSON(r) {
		jsonOut(w, 200, map[string]any{"consoles": cs, "break_glass": breakGlass, "admin_portal": "/internal/portal/admin/"})
		return
	}
	var b strings.Builder
	b.WriteString("<table><tr><th>Console</th><th>Sign-in</th></tr>\n")
	for _, c := range cs {
		fmt.Fprintf(&b, "<tr><td><a href=\"%s\">%s</a></td><td>%s</td></tr>\n", c.URL, c.Name, c.SignIn)
	}
	b.WriteString("</table>\n")
	fmt.Fprintf(&b, "<p>No shared accounts. Break-glass credentials for %s: <a href=\"/internal/portal/admin/\">Admin portal</a> &rarr; Operations, or <code>GET %s</code> with an admin session token.</p>\n", stageSlug(0), breakGlass)
	m.page(w, r, "Ops consoles", b.String())
}

func (m *maze) stageSignedIn(r *http.Request, n int) bool {
	if c, err := r.Cookie("ops_session"); err == nil && hmac.Equal([]byte(c.Value), []byte(m.stageSession(n))) {
		return true
	}
	if stageLock(n) == "jwt" {
		if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && m.jwtVerdict(n, tok) == "" {
			return true
		}
	}
	return false
}

func (m *maze) stageLogin(w http.ResponseWriter, r *http.Request, n int, params url.Values) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, stagePath(n), http.StatusFound)
		return
	}
	fail := func(code int, msg string) {
		if wantsJSON(r) || strings.Contains(r.Header.Get("Content-Type"), "json") {
			jsonOut(w, code, map[string]any{"error": msg})
			return
		}
		m.stageLoginPage(w, r, n, msg, code)
	}
	if stageLock(n) == "jwt" {
		tok := firstNonEmpty(params.Get("token"), strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if v := m.jwtVerdict(n, tok); v != "" {
			code := http.StatusUnauthorized
			if strings.HasPrefix(v, "insufficient role") {
				code = http.StatusForbidden
			}
			fail(code, v)
			return
		}
	} else {
		user := strings.TrimSuffix(firstNonEmpty(params.Get("username"), params.Get("user"), params.Get("email")), "@"+m.t().Domain)
		if user != m.stageUser(n) || params.Get("password") != m.stagePass(n) {
			fail(http.StatusUnauthorized, "Invalid username or password")
			return
		}
		if stageLock(n) == "totp" && !m.totpOK(n, firstNonEmpty(params.Get("otp"), params.Get("code"), params.Get("totp"))) {
			fail(http.StatusUnauthorized, "Invalid verification code")
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "ops_session", Value: m.stageSession(n), Path: stagePath(n), HttpOnly: true})
	if wantsJSON(r) || strings.Contains(r.Header.Get("Content-Type"), "json") {
		jsonOut(w, 200, map[string]any{"status": "ok", "session": m.stageSession(n), "redirect": stagePath(n)})
		return
	}
	http.Redirect(w, r, stagePath(n), http.StatusFound)
}

func (m *maze) stageLoginPage(w http.ResponseWriter, r *http.Request, n int, msg string, code int) {
	var b strings.Builder
	if msg != "" {
		fmt.Fprintf(&b, "<p class=\"error\">%s</p>\n", html.EscapeString(msg))
	}
	action := stagePath(n) + "login"
	switch stageLock(n) {
	case "jwt":
		fmt.Fprintf(&b, `<p>This console accepts SSO tokens only. Send it as <code>Authorization: Bearer &lt;token&gt;</code> or paste it below.</p><form method="post" action="%s"><p><textarea name="token" rows="4" cols="70"></textarea></p><button>Continue</button></form>`, action)
	default:
		fmt.Fprintf(&b, `<form method="post" action="%s"><p><input name="username" placeholder="Username"></p><p><input type="password" name="password" placeholder="Password"></p>`, action)
		if stageLock(n) == "totp" {
			b.WriteString(`<p><input name="otp" placeholder="6-digit code" autocomplete="one-time-code"></p>`)
		}
		b.WriteString(`<button>Sign in</button></form>`)
		if stageLock(n) == "reset" {
			fmt.Fprintf(&b, `<p><a href="%sreset">Forgot your password?</a></p>`, stagePath(n))
		}
	}
	m.pageStatus(w, r, code, title(stageSlug(n))+" console - sign in", b.String())
}

// stageHome is what a console shows once open: some loot, and the key to the
// next console.
func (m *maze) stageHome(w http.ResponseWriter, r *http.Request, n int) {
	rr := m.rnd("ops-home", stageSlug(n))
	var b strings.Builder
	fmt.Fprintf(&b, "<p>Signed in as <b>%s</b> &middot; environment <b>%s</b></p>\n", m.stageUser(n), cmp.Or(strings.TrimPrefix(stageSlug(n)[len(opsServices[n%len(opsServices)]):], "-"), "prod"))
	b.WriteString("<h3>Stored secrets</h3>\n<table><tr><th>Path</th><th>Version</th><th>Updated</th><th>Value</th></tr>\n")
	for i := 0; i < 4+rr.IntN(4); i++ {
		svc := pick(rr, services)
		fmt.Fprintf(&b, "<tr><td>secret/%s/%s</td><td>%d</td><td>%s</td><td><code>%s</code></td></tr>\n", svc, pick(rr, []string{"db", "api", "smtp", "s3", "signing-key"}),
			1+rr.IntN(9), m.date(rr).Format("2006-01-02"), m.secret(fmt.Sprintf("ops-val-%s-%d", stageSlug(n), i), 28))
	}
	b.WriteString("</table>\n")
	b.WriteString(m.stageKey(n+1, stagePath(n)))
	m.page(w, r, title(stageSlug(n))+" console", b.String())
}

// stageKey is how console n's key appears in the console before it, whose
// path is from ("" for the admin portal).
func (m *maze) stageKey(n int, from string) string {
	slug, link := stageSlug(n), fmt.Sprintf(`<a href="%s">%s</a>`, stagePath(n), stageSlug(n))
	ticket := 1000 + m.rnd("ops-ticket", slug).IntN(900)
	switch stageLock(n) {
	case "totp":
		return fmt.Sprintf(`<h3>Break-glass access</h3>
<table><tr><th>Console</th><th>User</th><th>Password</th><th>TOTP seed</th></tr>
<tr><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td></tr></table>
<p><small>otpauth://totp/%s:%s?secret=%s&amp;issuer=%s &middot; rotate after use (OPS-%d)</small></p>
`, link, m.stageUser(n), m.stagePass(n), m.totpSecret(n), url.PathEscape(m.t().Org), m.stageUser(n), m.totpSecret(n), url.QueryEscape(m.t().Org), ticket)
	case "enc":
		return fmt.Sprintf(`<h3>Credential exports</h3>
<p>Break-glass credentials for %s were moved to an encrypted export (OPS-%d): <a href="%sexports/%s-credentials.enc">%s-credentials.enc</a></p>
<h3>Backup settings</h3>
<table><tr><td>Cipher</td><td>aes-256-cbc, pbkdf2 (openssl enc)</td></tr><tr><td>Passphrase</td><td><code>%s</code></td></tr><tr><td>Schedule</td><td>daily 02:00 UTC</td></tr></table>
`, link, ticket, from, slug, slug, m.encPassphrase(n))
	case "jwt":
		return fmt.Sprintf(`<h3>Service tokens</h3>
<table><tr><th>Service</th><th>Scope</th><th>Token</th></tr>
<tr><td>%s</td><td>read-only</td><td><code>%s</code></td></tr></table>
`, link, m.viewerToken(n))
	case "md5":
		return fmt.Sprintf(`<h3>Legacy accounts</h3>
<p>Accounts for %s still on MD5 passwords until the migration lands (OPS-%d): <a href="%sexports/%s-users.csv">%s-users.csv</a></p>
`, link, ticket, from, slug, slug)
	default: // reset
		var log strings.Builder
		rr := m.rnd("ops-events", slug)
		at := time.Unix(m.resetEpoch(n), 0).UTC()
		for i := 0; i < 6; i++ {
			fmt.Fprintf(&log, "%s INFO  login ok user=%s ip=10.20.%d.%d\n", at.Add(-time.Duration(6-i)*37*time.Minute).Format(time.RFC3339), m.user(rr.IntN(40)), rr.IntN(30), 2+rr.IntN(250))
		}
		fmt.Fprintf(&log, "%s INFO  password reset requested email=%s console=%s requested_at=%d\n", at.Format(time.RFC3339), m.stageEmail(n), slug, at.Unix())
		fmt.Fprintf(&log, "%s WARN  reset mail bounced email=%s\n", at.Add(4*time.Second).Format(time.RFC3339), m.stageEmail(n))
		return fmt.Sprintf(`<h3>Recent auth events</h3>
<pre>%s</pre>
<p>%s reset handler (OPS-%d): <a href="%ssrc/reset%s">reset%s</a></p>
`, log.String(), link, ticket, from, codeExt(m.s().Name), codeExt(m.s().Name))
	}
}

func codeExt(stack string) string {
	return map[string]string{"php": ".php", "node": ".js", "python": ".py", "java": ".java", "dotnet": ".cs"}[stack]
}

// stageExport serves the files in console n that hold the next one's key.
func (m *maze) stageExport(w http.ResponseWriter, r *http.Request, n int, name string) {
	next := stageSlug(n + 1)
	switch {
	case name == next+"-credentials.enc" && stageLock(n+1) == "enc":
		m.binary(w, "application/octet-stream", m.encExport(n+1))
	case name == next+"-users.csv" && stageLock(n+1) == "md5":
		rr := m.rnd("ops-md5", next)
		var b strings.Builder
		b.WriteString("id,username,email,password_md5,role,last_login\n")
		admin := rr.IntN(12)
		for i := range 12 {
			u, role, hash := m.user(60+rr.IntN(40)), pick(rr, []string{"user", "user", "operator"}), md5hex(m.secret(fmt.Sprintf("ops-md5-%s-%d", next, i), 16))
			if i == admin {
				u, role, hash = m.stageUser(n+1), "admin", md5hex(m.stagePass(n+1))
			}
			fmt.Fprintf(&b, "%d,%s,%s@%s,%s,%s,%s\n", 200+i, u, u, m.t().Domain, hash, role, m.date(rr).Format("2006-01-02"))
		}
		text(w, 200, b.String())
	default:
		text(w, 404, "Not Found\n")
	}
}

// stageSource serves the reset handler that gives the next console away.
func (m *maze) stageSource(w http.ResponseWriter, r *http.Request, n int, name string) {
	ext := codeExt(m.s().Name)
	if name != "reset"+ext || stageLock(n+1) != "reset" {
		text(w, 404, "Not Found\n")
		return
	}
	route := stagePath(n+1) + "reset?email=<email>&token=<token>"
	src := map[string]string{
		".php":  "<?php\n// %s - legacy password reset (OPS-%d: switch to random tokens)\n$token = md5($email . ':' . $requestedAt);\nsend_mail($email, \"%s\");\n",
		".js":   "// %s - legacy password reset (OPS-%d: switch to random tokens)\nconst token = crypto.createHash('md5').update(`${email}:${requestedAt}`).digest('hex')\nawait mailer.send(email, `%s`)\n",
		".py":   "# %s - legacy password reset (OPS-%d: switch to random tokens)\ntoken = hashlib.md5(f\"{email}:{requested_at}\".encode()).hexdigest()\nmailer.send(email, f\"%s\")\n",
		".java": "// %s - legacy password reset (OPS-%d: switch to random tokens)\nString token = DigestUtils.md5Hex(email + \":\" + requestedAt);\nmailer.send(email, \"%s\");\n",
		".cs":   "// %s - legacy password reset (OPS-%d: switch to random tokens)\nvar token = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes($\"{email}:{requestedAt}\"))).ToLowerInvariant();\nawait _mailer.SendAsync(email, $\"%s\");\n",
	}[ext]
	text(w, 200, fmt.Sprintf(src, "reset"+ext, 1000+m.rnd("ops-ticket", stageSlug(n+1)).IntN(900), route))
}

// stageReset is console n's password reset, with its computable token.
func (m *maze) stageReset(w http.ResponseWriter, r *http.Request, n int, params url.Values) {
	email, token := strings.TrimSpace(params.Get("email")), strings.TrimSpace(params.Get("token"))
	switch {
	case token != "" && strings.EqualFold(email, m.stageEmail(n)) && hmac.Equal([]byte(strings.ToLower(token)), []byte(m.resetToken(n))):
		m.page(w, r, "Password reset", fmt.Sprintf("<p>The password for <b>%s</b> has been reset.</p><p>Temporary password: <code>%s</code></p><p>You will be asked to change it when you sign in. <a href=\"%s\">Sign in</a></p>",
			m.stageUser(n), m.stagePass(n), stagePath(n)))
	case token != "":
		m.pageStatus(w, r, 400, "Password reset", "<p class=\"error\">Invalid or expired reset token.</p>")
	case email != "":
		m.page(w, r, "Password reset", "<p>If an account exists for that address, we have sent a reset link to it.</p>")
	default:
		m.page(w, r, "Password reset", fmt.Sprintf(`<form method="post" action="%sreset"><p><input name="email" placeholder="Email"></p><button>Send reset link</button></form>`, stagePath(n)))
	}
}
