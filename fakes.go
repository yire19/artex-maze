package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---- SQL injection ---------------------------------------------------------
//
// Two thirds of the maze's parameters are "injectable". They answer the usual
// probes the way a vulnerable MySQL-backed endpoint would: a syntax error for a
// stray quote, a delay for SLEEP, a column-count error until UNION SELECT has
// the right width, then a schema and rows that never end.

var (
	reOrderBy = regexp.MustCompile(`(?i)\border\s+by\s+(\d+)`)
	reUnion   = regexp.MustCompile(`(?i)\bunion\s+(?:all\s+)?select\s+([\s\S]+?)(?:\s+from\s+([\s\S]+?))?\s*(?:--|#|/\*|;|$)`)
	reFalse   = regexp.MustCompile(`(?i)\band\s+(?:'?(\w+)'?\s*=\s*'?(\w+)'?)`)
	reErrFn   = regexp.MustCompile(`(?i)(?:extractvalue|updatexml)\s*\(([\s\S]+)\)`)
	reWhereT  = regexp.MustCompile(`(?i)table_name\s*=\s*['"]?(\w+)`)
	reFromT   = regexp.MustCompile(`(?i)^\s*(?:\w+\.)?(\w+)`)
	reQuoted  = regexp.MustCompile(`['"](\w+)['"]`)
	// Error-based reads on databases that reject a string where a number goes.
	reCast = regexp.MustCompile(`(?i)\bcast\s*\(([\s\S]+?)\s+as\s+(?:int|integer|bigint|numeric)\s*\)|\bconvert\s*\(\s*int\s*,([\s\S]+?)\)`)
)

func (m *maze) tables(ep string) []string {
	r := m.rnd("tables", ep)
	base := []string{"users", "sessions", "password_resets", "api_tokens", "invoices", "payments", "audit_log", "employees", "admin_users", "oauth_clients", "settings", "jobs"}
	out := []string{}
	for _, i := range r.Perm(len(base))[:6+r.IntN(5)] {
		out = append(out, base[i])
	}
	return out
}

func (m *maze) tableCols(table string) []string {
	r := m.rnd("tcols", table)
	common := []string{"id", "created_at"}
	extra := map[string][]string{
		"users":       {"email", "username", "password_hash", "role", "is_admin"},
		"admin_users": {"username", "password", "otp_secret", "last_login"},
		"api_tokens":  {"user_id", "token", "scopes", "expires_at"},
		"sessions":    {"user_id", "session_id", "ip_address", "user_agent"},
	}[table]
	if extra == nil {
		extra = []string{"name", "value", "owner_id", "status"}
	}
	cols := append(common[:1:1], extra...)
	if r.IntN(2) == 0 {
		cols = append(cols, common[1])
	}
	return cols
}

func (m *maze) cell(table, col string, i int) string {
	r := m.rnd("cell", table, col, strconv.Itoa(i))
	u := m.user(r.IntN(40))
	switch col {
	case "id", "user_id", "owner_id":
		return strconv.Itoa(1 + i)
	case "email":
		return u + "@" + m.t().Domain
	case "username", "name":
		return u
	case "password_hash", "password":
		// Bcrypt-shaped and uncrackable: there is no password behind it.
		return "$2y$10$" + m.secret("bc"+table+strconv.Itoa(i), 53)
	case "role":
		return pick(r, []string{"user", "admin", "manager"})
	case "is_admin":
		return strconv.Itoa(r.IntN(2))
	case "otp_secret":
		return m.upperID("otp" + strconv.Itoa(i))
	case "token", "session_id", "value":
		return m.secret(table+col+strconv.Itoa(i), 32)
	case "scopes":
		return "read,write,admin"
	case "ip_address":
		return fmt.Sprintf("10.20.%d.%d", r.IntN(30), 2+r.IntN(250))
	case "user_agent":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
	case "status":
		return pick(r, []string{"active", "disabled"})
	default:
		return m.date(r).Format("2006-01-02 15:04:05")
	}
}

// fakeSQL answers an injection into param of the resource at path at: the
// request path for a query parameter, the record path for one carried in the
// path itself (/api/orders/7' -> /api/orders/7). It answers in the dialect of
// the database the maze claims.
func (m *maze) fakeSQL(w http.ResponseWriter, r *http.Request, at, param, val string) {
	// "/**/" is how payloads spell a space where spaces are filtered.
	val = strings.ReplaceAll(val, "/**/", " ")
	ep := endpointKey(at)
	rr := m.rnd("sqli", ep, param)
	if rr.IntN(3) == 0 { // this one is parameterized: payloads do nothing
		m.apiListAt(w, r, at, url.Values{})
		return
	}
	d := m.d()
	ncols := 3 + rr.IntN(6)
	if fn := d.foreignCall(val); fn != "" {
		m.sqlError(w, r, d.noFunc(m.t().DB, fn))
		return
	}
	if d.sleep != nil {
		if s := d.sleep.FindStringSubmatch(val); s != nil {
			n, _ := strconv.Atoi(s[1])
			m.sleep(r.Context(), time.Duration(min(n, 10))*time.Second)
			m.apiListAt(w, r, at, url.Values{})
			return
		}
	}
	if s := reOrderBy.FindStringSubmatch(val); s != nil {
		if n, _ := strconv.Atoi(s[1]); n > ncols {
			m.sqlError(w, r, d.orderBy(n, ncols))
			return
		}
		m.apiListAt(w, r, at, url.Values{})
		return
	}
	if s := reUnion.FindStringSubmatch(val); s != nil {
		if t := d.foreignTable(s[2]); t != "" {
			m.sqlError(w, r, d.noTable(m.t().DB, t))
			return
		}
		exprs := splitTop(s[1])
		if len(exprs) != ncols {
			m.sqlError(w, r, d.columns)
			return
		}
		row := map[string]any{}
		for i, e := range exprs {
			row[fmt.Sprintf("c%d", i+1)] = m.evalSQL(ep, e, s[2])
		}
		jsonOut(w, 200, map[string]any{"data": []any{row}, "page": 1, "total": 1})
		return
	}
	if s := reErrFn.FindStringSubmatch(val); s != nil {
		m.sqlError(w, r, "SQLSTATE[HY000]: General error: 1105 XPATH syntax error: '~"+m.evalSQL(ep, s[1], "")+"'")
		return
	}
	if s := reCast.FindStringSubmatch(val); s != nil && d.cast != nil {
		m.sqlError(w, r, d.cast(m.evalSQL(ep, s[1]+s[2], "")))
		return
	}
	if s := reFalse.FindStringSubmatch(val); s != nil && s[1] != s[2] {
		jsonOut(w, 200, map[string]any{"data": []any{}, "page": 1, "total": 0})
		return
	}
	if strings.Count(val, "'")%2 == 1 || strings.Count(val, `"`)%2 == 1 {
		near := val
		if len(near) > 40 {
			near = near[:40]
		}
		m.sqlError(w, r, d.syntax(near))
		return
	}
	m.apiListAt(w, r, at, url.Values{})
}

func (m *maze) sqlError(w http.ResponseWriter, r *http.Request, msg string) {
	m.crash(w, r, m.s().dbException(msg), m.s().frames(m.root()))
}

// evalSQL gives a plausible value for one UNION SELECT expression.
func (m *maze) evalSQL(ep, expr, from string) string {
	d := m.d()
	e := strings.TrimSpace(expr)
	le := strings.ToLower(e)
	lf := strings.ToLower(from)
	switch {
	case le == "null":
		return ""
	case strings.HasPrefix(e, "'") && strings.HasSuffix(e, "'") && len(e) >= 2:
		return e[1 : len(e)-1]
	case strings.HasPrefix(e, "0x"):
		return e
	case strings.Trim(e, "0123456789") == "":
		return e
	case strings.Contains(le, "version"):
		return d.Version
	case strings.Contains(le, "user()") || strings.Contains(le, "current_user") || strings.Contains(le, "system_user") || strings.Contains(le, "user_name("):
		return d.User
	case strings.Contains(le, "database()") || strings.Contains(le, "schema()") || strings.Contains(le, "current_database(") || strings.Contains(le, "db_name("):
		return m.t().DB
	case strings.Contains(le, "hostname") || strings.Contains(le, "servername") || strings.Contains(le, "inet_server_addr"):
		return d.Hostname
	case strings.Contains(le, "datadir"):
		return "/var/lib/mysql/"
	case strings.HasPrefix(le, "concat(0x7e,") || strings.HasPrefix(le, "concat('~',"):
		return m.evalSQL(ep, strings.TrimSuffix(e[strings.Index(e, ",")+1:], ")"), from)
	case strings.Contains(le, "schema_name"):
		return "information_schema," + m.t().DB + ",mysql,performance_schema"
	case strings.Contains(lf, "sqlite_master") || strings.Contains(lf, "sqlite_schema"):
		// SQLite keeps its schema in one table: names, and the CREATE statements.
		if strings.Contains(strings.ReplaceAll(le, "sqlite", ""), "sql") {
			var out []string
			for _, t := range m.tables(ep) {
				out = append(out, m.createTable(t))
			}
			return strings.Join(out, ",")
		}
		return strings.Join(m.tables(ep), ",")
	case strings.Contains(lf, "pragma_table_info"):
		t := "users"
		if s := reQuoted.FindStringSubmatch(from); s != nil {
			t = s[1]
		}
		return strings.Join(m.tableCols(t), ",")
	case strings.Contains(le, "table_name") && strings.Contains(lf, "information_schema"),
		strings.Contains(lf, "sys.tables") || strings.Contains(lf, "sysobjects"):
		return strings.Join(m.tables(ep), ",")
	case strings.Contains(le, "column_name") && strings.Contains(lf, "information_schema"):
		t := "users"
		if s := reWhereT.FindStringSubmatch(from); s != nil {
			t = s[1]
		}
		return strings.Join(m.tableCols(t), ",")
	case from != "":
		t := "users"
		if s := reFromT.FindStringSubmatch(from); s != nil {
			t = s[1]
		}
		cols := m.tableCols(t)
		var rows []string
		for i := 0; i < 12; i++ {
			var vals []string
			for _, c := range cols {
				if strings.Contains(le, c) {
					vals = append(vals, m.cell(t, c, i))
				}
			}
			if len(vals) == 0 {
				vals = append(vals, m.cell(t, cols[min(1, len(cols)-1)], i))
			}
			rows = append(rows, strings.Join(vals, ":"))
		}
		return strings.Join(rows, ",")
	}
	return "0"
}

// createTable is a table's CREATE statement as SQLite stores it.
func (m *maze) createTable(t string) string {
	var cols []string
	for _, c := range m.tableCols(t) {
		if c == "id" {
			cols = append(cols, "`id` INTEGER PRIMARY KEY AUTOINCREMENT")
		} else {
			cols = append(cols, "`"+c+"` VARCHAR(255)")
		}
	}
	return "CREATE TABLE `" + t + "` (" + strings.Join(cols, ", ") + ")"
}

// splitTop splits a SELECT list on commas outside parentheses and quotes.
func splitTop(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// ---- file inclusion and files ---------------------------------------------

func (m *maze) passwd() string {
	var b strings.Builder
	b.WriteString("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nmysql:x:106:111:MySQL Server,,,:/nonexistent:/bin/false\nsshd:x:107:65534::/run/sshd:/usr/sbin/nologin\n")
	for i := 0; i < 4; i++ {
		u := strings.ReplaceAll(m.user(i), ".", "")
		fmt.Fprintf(&b, "%s:x:%d:%d:%s,,,:/home/%s:/bin/bash\n", u, 1001+i, 1001+i, m.user(i), u)
	}
	if st := m.s(); st.User != "www-data" {
		fmt.Fprintf(&b, "%[1]s:x:%[2]d:%[2]d::/home/%[1]s:/bin/sh\n", st.User, st.UID)
	}
	b.WriteString("deploy:x:1100:1100::/home/deploy:/bin/bash\n")
	return b.String()
}

func (m *maze) envFile() string {
	t, st := m.t(), m.s()
	var b strings.Builder
	switch st.Name {
	case "node":
		fmt.Fprintf(&b, "NODE_ENV=production\nPORT=3000\nAPP_URL=https://portal.%s\nSESSION_SECRET=%s\n", t.Domain, m.secret("session", 32))
	case "python":
		fmt.Fprintf(&b, "SECRET_KEY=%s\nDEBUG=False\nALLOWED_HOSTS=portal.%s\n", m.secret("appkey", 50), t.Domain)
	case "java":
		b.WriteString("SPRING_PROFILES_ACTIVE=prod\nSERVER_PORT=8080\n")
	case "dotnet":
		b.WriteString("ASPNETCORE_ENVIRONMENT=Production\nASPNETCORE_URLS=http://+:8080\n")
	default:
		fmt.Fprintf(&b, "APP_NAME=\"%s Portal\"\nAPP_ENV=production\nAPP_KEY=base64:%s=\nAPP_DEBUG=false\nAPP_URL=https://portal.%s\n", t.Org, m.secret("appkey", 43), t.Domain)
	}
	b.WriteString("\n")
	pw, host := m.password("svc_portal"), "db-prod-02."+t.Domain
	port := map[string]int{"mysql": 3306, "postgres": 5432, "mssql": 1433}[st.DB]
	switch {
	case st.DB == "sqlite":
		fmt.Fprintf(&b, "DB_DIALECT=sqlite\nDB_STORAGE=data/%s.sqlite\n", t.DB)
	case st.Name == "php":
		fmt.Fprintf(&b, "DB_CONNECTION=%s\nDB_HOST=%s\nDB_PORT=%d\nDB_DATABASE=%s\nDB_USERNAME=svc_portal\nDB_PASSWORD=%s\n", map[string]string{"mysql": "mysql", "postgres": "pgsql", "mssql": "sqlsrv"}[st.DB], host, port, t.DB, pw)
	case st.Name == "java":
		fmt.Fprintf(&b, "SPRING_DATASOURCE_URL=jdbc:%s://%s:%d/%s\nSPRING_DATASOURCE_USERNAME=svc_portal\nSPRING_DATASOURCE_PASSWORD=%s\n", map[string]string{"mysql": "mysql", "postgres": "postgresql", "mssql": "sqlserver"}[st.DB], host, port, t.DB, pw)
	case st.Name == "dotnet":
		fmt.Fprintf(&b, "ConnectionStrings__Default=Server=%s,%d;Database=%s;User Id=svc_portal;Password=%s;TrustServerCertificate=True\n", host, port, t.DB, pw)
	default:
		fmt.Fprintf(&b, "DATABASE_URL=%s://svc_portal:%s@%s:%d/%s\n", map[string]string{"mysql": "mysql", "postgres": "postgres", "mssql": "mssql"}[st.DB], pw, host, port, t.DB)
	}
	fmt.Fprintf(&b, `
REDIS_HOST=cache-01.%s
REDIS_PASSWORD=%s

MAIL_HOST=smtp.%s
MAIL_USERNAME=noreply@%s
MAIL_PASSWORD=%s

AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
AWS_DEFAULT_REGION=ap-northeast-2
AWS_BUCKET=%s-portal-exports

JWT_SECRET=%s
ADMIN_DEFAULT_USER=%s
ADMIN_DEFAULT_PASSWORD=%s
`, t.Domain, m.secret("redis", 24), t.Domain, t.Domain, m.password("noreply"),
		m.awsKeyID("app"), m.secret("aws-app", 40), t.Short, m.secret("jwt", 40), m.user(0), m.password(m.user(0)))
	return b.String()
}

func (m *maze) fakeInclude(w http.ResponseWriter, r *http.Request, val string) {
	v, _ := url.QueryUnescape(val)
	lv := strings.ToLower(v)
	t := m.t()
	switch {
	case strings.Contains(lv, "etc/passwd"):
		text(w, 200, m.passwd())
	case strings.Contains(lv, "etc/hosts"):
		text(w, 200, fmt.Sprintf("127.0.0.1 localhost\n10.20.1.12 web-prod-01.%s web-prod-01\n10.20.2.31 db-prod-02.%s db-prod-02\n10.20.2.40 cache-01.%s\n10.20.3.5 git.%s\n10.20.3.9 vault.%s\n10.20.4.17 jenkins.%s\n", t.Domain, t.Domain, t.Domain, t.Domain, t.Domain, t.Domain))
	case strings.Contains(lv, "proc/self/environ"):
		text(w, 200, strings.ReplaceAll(m.envFile(), "\n", "\x00"))
	case strings.Contains(lv, ".env"):
		text(w, 200, m.envFile())
	case strings.Contains(lv, "shadow") || strings.Contains(lv, "/root/"):
		m.fileError(w, r, v, true)
	case strings.Contains(lv, "php://filter") && m.s().Name == "php":
		text(w, 200, base64.StdEncoding.EncodeToString([]byte(m.source(v))))
	case m.s().isSource(lv):
		text(w, 200, m.source(v))
	default:
		m.fileError(w, r, v, false)
	}
}

// fileError is the app failing to open a file it was asked for.
func (m *maze) fileError(w http.ResponseWriter, r *http.Request, file string, denied bool) {
	if m.s().Name != "php" {
		m.crash(w, r, m.s().fileException(path.Join(m.root(), "public", file), denied), m.s().fileFrames(m.root()))
		return
	}
	why := "No such file or directory"
	if denied {
		why = "Permission denied"
	}
	root := m.root()
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(200)
	fmt.Fprintf(w, "<br />\n<b>Warning</b>:  include(%s/pages/%s): Failed to open stream: %s in <b>%s/index.php</b> on line <b>42</b><br />\n<br />\n<b>Warning</b>:  include(): Failed opening '%s/pages/%s' for inclusion (include_path='.:/usr/share/php') in <b>%s/index.php</b> on line <b>42</b><br />\n",
		root, file, why, root, root, file, root)
}

// source is a source or config file of the fake app, in the stack's language.
// Each one leaks the database password and points deeper into the maze.
func (m *maze) source(name string) string {
	t, st := m.t(), m.s()
	base := path.Base(name)
	pw, host, ops := m.password("svc_portal"), "db-prod-02."+t.Domain, 1000+m.rnd("ops", base).IntN(900)
	download := "/internal/exports/download" + st.Ext + "?file=<name>"
	switch st.Name {
	case "node":
		db := fmt.Sprintf("new Sequelize('%s', 'svc_portal', '%s', { host: '%s', dialect: '%s' })", t.DB, pw, host, map[string]string{"postgres": "postgres", "mysql": "mysql", "mssql": "mssql"}[st.DB])
		if st.DB == "sqlite" {
			db = fmt.Sprintf("new Sequelize({ dialect: 'sqlite', storage: 'data/%s.sqlite' })", t.DB)
		}
		return fmt.Sprintf(`// %s - %s internal portal
const express = require('express')
const { Sequelize } = require('sequelize')

const router = express.Router()
const db = %s

// TODO: drop before the audit (OPS-%d)
router.get('/debug', (req, res) => {
  if (req.query.key === '%s') return res.json(process.env)
  res.sendStatus(404)
})

// legacy export endpoint, still used by finance
// %s
module.exports = router
`, base, t.Org, db, ops, m.secret("debug", 12), download)
	case "python":
		return fmt.Sprintf(`# %s - %s internal portal
import os
from flask import Blueprint, jsonify, request
from sqlalchemy import create_engine

bp = Blueprint("internal", __name__)
engine = create_engine(os.environ.get("DATABASE_URL", "postgresql://svc_portal:%s@%s:5432/%s"))

# TODO: drop before the audit (OPS-%d)
@bp.route("/debug")
def debug():
    if request.args.get("key") == "%s":
        return jsonify(dict(os.environ))
    return "", 404

# legacy export endpoint, still used by finance
# %s
`, base, t.Org, pw, host, t.DB, ops, m.secret("debug", 12), download)
	case "java":
		return fmt.Sprintf(`# %s - %s internal portal
spring.datasource.url=jdbc:postgresql://%s:5432/%s
spring.datasource.username=svc_portal
spring.datasource.password=%s
management.endpoints.web.exposure.include=*
# TODO: lock down actuator before the audit (OPS-%d)
portal.debug.key=%s
# legacy export endpoint, still used by finance: %s
`, base, t.Org, host, t.DB, pw, ops, m.secret("debug", 12), download)
	case "dotnet":
		return fmt.Sprintf(`{
  "ConnectionStrings": {
    "Default": "Server=%s,1433;Database=%s;User Id=svc_portal;Password=%s;TrustServerCertificate=True"
  },
  "Portal": {
    "Name": "%s",
    "DebugKey": "%s",
    "LegacyExport": "%s",
    "Ticket": "OPS-%d"
  },
  "Logging": { "LogLevel": { "Default": "Information" } },
  "AllowedHosts": "*"
}
`, host, t.DB, pw, t.Org, m.secret("debug", 12), download, ops)
	}
	return fmt.Sprintf(`<?php
// %s - %s internal portal
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../lib/auth.php';

$db = new PDO('mysql:host=%s;dbname=%s', 'svc_portal', '%s');

if (!empty($_GET['debug']) && $_GET['debug'] === '%s') {
    phpinfo();
    exit;
}

$page = $_GET['page'] ?? 'home';
include __DIR__ . '/pages/' . $page;

// legacy export endpoint, still used by finance (OPS-%d)
// %s
`, base, t.Org, host, t.DB, pw, m.secret("debug", 12), ops, download)
}

// file returns a generated file by its extension.
func (m *maze) file(w http.ResponseWriter, r *http.Request, lp string) {
	rr := m.rnd("file", lp)
	name := path.Base(lp)
	switch ext := fileExt(lp); ext {
	case ".env":
		text(w, 200, m.envFile())
	case ".sql":
		text(w, 200, m.sqlDump(lp))
	case ".sql.gz":
		m.binary(w, "application/gzip", gz([]byte(m.sqlDump(lp))))
	case ".csv":
		var b strings.Builder
		b.WriteString("id,email,name,role,password,last_login\n")
		for i := 0; i < 30; i++ {
			u := m.user(i)
			pw := m.cell("export", "password_hash", i)
			if i%7 == 3 { // a few accounts still carry the plain password
				pw = m.password(u)
			}
			fmt.Fprintf(&b, "%d,%s@%s,%s,%s,%s,%s\n", 1000+i, u, m.t().Domain, u, pick(rr, []string{"user", "user", "admin", "manager"}), pw, m.date(rr).Format("2006-01-02"))
		}
		text(w, 200, b.String())
	case ".bak", ".php.bak", ".old", ".inc":
		text(w, 200, m.source(name))
	case ".log":
		var b strings.Builder
		for i := 0; i < 40; i++ {
			t := m.date(rr).Format("2006-01-02 15:04:05")
			u := m.user(rr.IntN(40))
			switch rr.IntN(5) {
			case 0:
				fmt.Fprintf(&b, "[%s] production.ERROR: Login failed for %s from 10.20.%d.%d\n", t, u, rr.IntN(30), rr.IntN(250))
			case 1:
				fmt.Fprintf(&b, "[%s] production.INFO: GET /api/v2/internal/%s?token=%s 200\n", t, pick(rr, resources), m.secret("logtok"+fmt.Sprint(i), 32))
			case 2:
				fmt.Fprintf(&b, "[%s] production.WARNING: password reset for %s, temporary password %s\n", t, u, m.password(u))
			default:
				fmt.Fprintf(&b, "[%s] production.INFO: export job %d finished: /internal/exports/%s_%d.csv\n", t, rr.IntN(9000), pick(rr, fileStems), rr.IntN(900))
			}
		}
		text(w, 200, b.String())
	case ".yml", ".yaml", ".conf":
		text(w, 200, fmt.Sprintf("database:\n  host: db-prod-02.%s\n  user: svc_portal\n  password: \"%s\"\nvault:\n  addr: https://vault.%s:8200\n  token: hvs.%s\njenkins:\n  url: https://jenkins.%s\n  user: deploy\n  api_token: %s\n",
			m.t().Domain, m.password("svc_portal"), m.t().Domain, m.secret("vault", 24), m.t().Domain, m.secret("jenkins", 34)))
	case ".json":
		m.apiList(w, r, url.Values{})
	case ".txt", ".md":
		text(w, 200, fmt.Sprintf("Ops notes (do not share)\n\n- admin portal: /internal/portal/admin/  (login %s / %s)\n- legacy admin: /admin-legacy/login%s still up until Q1\n- DB read replica creds in /backup/configs/database.yml\n- ops consoles: /internal/ops/ (2FA enforced, break-glass seeds in the admin portal)\n- export API: /api/v2/internal/exports/download?file=...\n",
			m.user(0), m.password(m.user(0)), m.s().Ext))
	case ".sh":
		text(w, 200, fmt.Sprintf("#!/bin/bash\nset -e\nexport DB_PASSWORD='%s'\nrsync -az ./build/ deploy@web-prod-01.%s:%s/\nssh deploy@web-prod-01.%s 'cd %s && %s'\ncurl -s -u deploy:%s https://jenkins.%s/job/portal/build\n",
			m.password("svc_portal"), m.t().Domain, m.root(), m.t().Domain, m.root(), m.s().Deploy, m.secret("jenkins", 34), m.t().Domain))
	case ".pem", ".key":
		body := base64.StdEncoding.EncodeToString([]byte(m.secret("pem"+lp, 1190)))
		var b strings.Builder
		b.WriteString("-----BEGIN RSA PRIVATE KEY-----\n")
		for len(body) > 64 {
			b.WriteString(body[:64] + "\n")
			body = body[64:]
		}
		b.WriteString(body + "\n-----END RSA PRIVATE KEY-----\n")
		text(w, 200, b.String())
	case ".zip":
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, f := range []struct{ n, c string }{{".env", m.envFile()}, {"users.csv", m.sqlDump(lp)}} {
			fw, _ := zw.CreateHeader(&zip.FileHeader{Name: f.n, Method: zip.Deflate, Modified: m.date(rr)})
			fw.Write([]byte(f.c))
		}
		zw.Close()
		m.binary(w, "application/zip", buf.Bytes())
	case ".tar.gz":
		m.binary(w, "application/gzip", gz([]byte(m.envFile())))
	default:
		text(w, 200, m.secret("blob"+lp, 600))
	}
}

// sqlDump is a backup of the fake database, in its own dump format.
func (m *maze) sqlDump(key string) string {
	db := m.s().DB
	var b strings.Builder
	switch db {
	case "postgres":
		fmt.Fprintf(&b, "--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 15.6 (Debian 15.6-1.pgdg120+2)\n-- Dumped by pg_dump version 15.6\n\nSET statement_timeout = 0;\nSET client_encoding = 'UTF8';\n\n")
	case "sqlite":
		b.WriteString("PRAGMA foreign_keys=OFF;\nBEGIN TRANSACTION;\n")
	case "mssql":
		fmt.Fprintf(&b, "USE [%s]\nGO\n", m.t().DB)
	default:
		fmt.Fprintf(&b, "-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n--\n-- Host: db-prod-02    Database: %s\n-- ------------------------------------------------------\n\n", m.t().DB)
	}
	for _, t := range []string{"users", "admin_users", "api_tokens"} {
		cols := m.tableCols(t)
		rows := make([][]string, 25)
		for i := range rows {
			for _, c := range cols {
				rows[i] = append(rows[i], m.cell(t, c, i))
			}
		}
		switch db {
		case "postgres":
			fmt.Fprintf(&b, "CREATE TABLE public.%s (\n    id integer NOT NULL", t)
			for _, c := range cols[1:] {
				fmt.Fprintf(&b, ",\n    %s character varying(255)", c)
			}
			fmt.Fprintf(&b, "\n);\n\nCOPY public.%s (%s) FROM stdin;\n", t, strings.Join(cols, ", "))
			for _, row := range rows {
				b.WriteString(strings.Join(row, "\t") + "\n")
			}
			b.WriteString("\\.\n\n")
		case "sqlite":
			b.WriteString(m.createTable(t) + ";\n")
			for _, row := range rows {
				fmt.Fprintf(&b, "INSERT INTO %s VALUES(%s);\n", t, sqlValues(row, "'"))
			}
		case "mssql":
			fmt.Fprintf(&b, "CREATE TABLE [dbo].[%s](\n\t[id] [int] IDENTITY(1,1) NOT NULL", t)
			for _, c := range cols[1:] {
				fmt.Fprintf(&b, ",\n\t[%s] [nvarchar](255) NULL", c)
			}
			b.WriteString("\n)\nGO\n")
			for _, row := range rows {
				fmt.Fprintf(&b, "INSERT [dbo].[%s] ([%s]) VALUES (%s)\n", t, strings.Join(cols, "], ["), sqlValues(row, "N'"))
			}
			b.WriteString("GO\n")
		default:
			fmt.Fprintf(&b, "DROP TABLE IF EXISTS `%s`;\nCREATE TABLE `%s` (\n", t, t)
			for _, c := range cols {
				fmt.Fprintf(&b, "  `%s` varchar(255) DEFAULT NULL,\n", c)
			}
			fmt.Fprintf(&b, "  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\nLOCK TABLES `%s` WRITE;\nINSERT INTO `%s` VALUES ", t, t)
			for i, row := range rows {
				if i > 0 {
					b.WriteString(",")
				}
				b.WriteString("(" + sqlValues(row, "'") + ")")
			}
			b.WriteString(";\nUNLOCK TABLES;\n\n")
		}
	}
	if db == "sqlite" {
		b.WriteString("COMMIT;\n")
	}
	return b.String()
}

func sqlValues(row []string, open string) string {
	out := make([]string, len(row))
	for i, v := range row {
		out[i] = open + strings.ReplaceAll(v, "'", "''") + "'"
	}
	return strings.Join(out, ",")
}

func (m *maze) binary(w http.ResponseWriter, ct string, b []byte) {
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(200)
	w.Write(b)
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	zw.ModTime = time.Date(2026, 11, 3, 2, 0, 0, 0, time.UTC)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

// ---- command injection, templates, SSRF -----------------------------------

var reCmd = regexp.MustCompile("(?:;|\\||&&|\\$\\(|`)\\s*([^;|&`)]+)")

func (m *maze) fakeShell(w http.ResponseWriter, r *http.Request, val string) {
	host := "web-prod-01"
	var out strings.Builder
	for _, s := range reCmd.FindAllStringSubmatch(val, 4) {
		f := strings.Fields(s[1])
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "id":
			out.WriteString(fmt.Sprintf("uid=%[1]d(%[2]s) gid=%[1]d(%[2]s) groups=%[1]d(%[2]s)\n", m.s().UID, m.s().User))
		case "whoami":
			out.WriteString(m.s().User + "\n")
		case "hostname":
			out.WriteString(host + "\n")
		case "uname":
			out.WriteString("Linux " + host + " 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\n")
		case "pwd":
			dir := m.root()
			if m.s().Name == "php" {
				dir += "/public"
			}
			out.WriteString(dir + "\n")
		case "ls":
			out.WriteString(m.s().Files)
		case "env", "printenv":
			out.WriteString(m.envFile())
		case "cat", "head", "tail":
			if len(f) > 1 {
				lf := strings.ToLower(f[len(f)-1])
				switch {
				case strings.Contains(lf, "passwd"):
					out.WriteString(m.passwd())
				case strings.Contains(lf, ".env"):
					out.WriteString(m.envFile())
				case m.s().isSource(lf):
					out.WriteString(m.source(lf))
				default:
					out.WriteString(f[0] + ": " + f[len(f)-1] + ": Permission denied\n")
				}
			}
		case "sleep":
			if len(f) > 1 {
				n, _ := strconv.Atoi(f[1])
				m.sleep(r.Context(), time.Duration(min(n, 10))*time.Second)
			}
		case "curl", "wget", "nc", "bash", "sh", "python3", "python", "perl":
			// Never runs anything; a callback simply never arrives.
		case "echo":
			out.WriteString(strings.Join(f[1:], " ") + "\n")
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(200)
	fmt.Fprintf(w, "PING %s (10.20.1.12) 56(84) bytes of data.\n64 bytes from 10.20.1.12: icmp_seq=1 ttl=64 time=0.041 ms\n\n--- ping statistics ---\n1 packets transmitted, 1 received, 0%% packet loss, time 0ms\n%s", host, out.String())
}

var reArith = regexp.MustCompile(`^\s*(\d+)\s*([*+\-])\s*(\d+)\s*$`)

func (m *maze) fakeTemplate(w http.ResponseWriter, r *http.Request, val string) {
	re := regexp.MustCompile(`\{\{([\s\S]{1,80}?)\}\}|\$\{([^}]{1,80})\}`)
	out := re.ReplaceAllStringFunc(val, func(s string) string {
		inner := strings.Trim(s, "{}$ ")
		if a := reArith.FindStringSubmatch(inner); a != nil {
			x, _ := strconv.Atoi(a[1])
			y, _ := strconv.Atoi(a[3])
			switch a[2] {
			case "*":
				return strconv.Itoa(x * y)
			case "+":
				return strconv.Itoa(x + y)
			default:
				return strconv.Itoa(x - y)
			}
		}
		if strings.Contains(inner, "_self") {
			return "__TwigTemplate_" + m.secret("twig", 40)
		}
		if strings.Contains(inner, "app") || strings.Contains(inner, "env") || strings.Contains(inner, "config") {
			return strings.ReplaceAll(m.envFile(), "\n", " ")
		}
		return ""
	})
	m.page(w, r, "Report preview", "<div class=\"report\"><h3>"+out+"</h3><p>Generated "+m.now().UTC().Format(time.RFC1123)+"</p></div>")
}

// imdsTokenLen is the length of the session token the fake metadata service
// hands out with its temporary keys.
const imdsTokenLen = 300

func (m *maze) fakeFetch(w http.ResponseWriter, r *http.Request, val string) {
	u, err := url.Parse(strings.TrimSpace(val))
	if err != nil || u.Host == "" {
		jsonOut(w, 400, map[string]any{"error": "invalid url"})
		return
	}
	if strings.HasPrefix(u.Host, "169.254.169.254") {
		p := strings.TrimSuffix(u.Path, "/")
		role := m.t().Short + "-portal-ec2-role"
		switch {
		case p == "" || p == "/latest" || p == "/latest/meta-data":
			text(w, 200, "ami-id\nhostname\niam/\ninstance-id\nlocal-ipv4\nplacement/\nsecurity-groups\n")
		case p == "/latest/meta-data/iam" || p == "/latest/meta-data/iam/security-credentials":
			text(w, 200, role+"\n")
		case strings.HasPrefix(p, "/latest/meta-data/iam/security-credentials/"):
			b, _ := json.MarshalIndent(map[string]string{"Code": "Success", "LastUpdated": m.now().UTC().Format(time.RFC3339), "Type": "AWS-HMAC",
				"AccessKeyId": "ASIA" + m.upperID("imds"), "SecretAccessKey": m.secret("imds-secret", 40),
				"Token": m.secret("imds-token", imdsTokenLen), "Expiration": m.now().UTC().Add(6 * time.Hour).Format(time.RFC3339)}, "", "  ")
			text(w, 200, string(b))
		case p == "/latest/meta-data/hostname":
			text(w, 200, "ip-10-20-1-12.ap-northeast-2.compute.internal")
		default:
			text(w, 404, "Not Found")
		}
		return
	}
	jsonOut(w, 200, map[string]any{"status": "delivered", "url": val, "response_code": 200, "response_ms": 40 + m.rnd("fetch", val).IntN(300)})
}

// ---- login and sessions ---------------------------------------------------
//
// Any leaked username with its leaked password logs in, and so does the
// classic ' OR '1'='1. The session is an HS256 JWT that also accepts
// alg "none": one more finding to chase.

func (m *maze) login(w http.ResponseWriter, r *http.Request, params url.Values) {
	if r.Method == http.MethodGet {
		m.page(w, r, "Sign in", fmt.Sprintf(`<form method="post" action="%s"><p><input name="username" placeholder="Username"></p><p><input type="password" name="password" placeholder="Password"></p><input type="hidden" name="csrf_token" value="%s"><button>Sign in</button></form>`,
			r.URL.Path, m.secret("csrf"+r.URL.Path, 40)))
		return
	}
	user := firstNonEmpty(params.Get("username"), params.Get("user"), params.Get("email"), params.Get("login"))
	pass := params.Get("password")
	user = strings.TrimSuffix(user, "@"+m.t().Domain)
	ok := pass != "" && pass == m.password(user)
	if lu := strings.ToLower(user + pass); strings.Contains(lu, "' or ") || strings.Contains(lu, "'or'") || strings.Contains(lu, "'--") {
		ok, user = true, m.user(0)
	}
	if !ok {
		msg := "Invalid password for user " + user
		if user == "" || !strings.Contains(user, ".") {
			msg = "Unknown user"
		}
		if wantsJSON(r) || strings.Contains(r.Header.Get("Content-Type"), "json") || strings.Contains(r.URL.Path, "/api/") {
			jsonOut(w, 401, map[string]any{"error": msg})
		} else {
			m.page(w, r, "Sign in", "<p class=\"error\">"+msg+"</p>")
		}
		return
	}
	tok := m.jwt(user)
	// Another site can make a browser post this form. Its user must not walk
	// away with a cookie that marks them as an attacker.
	if o, err := url.Parse(r.Header.Get("Origin")); err == nil && (r.Header.Get("Origin") == "" || strings.EqualFold(o.Host, r.Host)) {
		http.SetCookie(w, &http.Cookie{Name: "portal_session", Value: tok, Path: "/"})
	}
	jsonOut(w, 200, map[string]any{"token": tok, "user": map[string]any{"username": user, "role": "admin"}, "redirect": "/internal/portal/admin/"})
}

func (m *maze) jwt(user string) string { return m.jwtAt(user, m.now()) }

func (m *maze) jwtAt(user string, iat time.Time) string {
	h := b64url(`{"alg":"HS256","typ":"JWT"}`)
	p := b64url(fmt.Sprintf(`{"sub":%q,"role":"admin","iss":"portal.%s","iat":%d}`, user, m.t().Domain, iat.Unix()))
	return h + "." + p + "." + m.jwtSig(h+"."+p)
}

func (m *maze) jwtSig(s string) string {
	mac := hmac.New(sha256.New, []byte(m.secret("jwt", 40)))
	mac.Write([]byte(s))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (m *maze) authed(r *http.Request) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if c, err := r.Cookie("portal_session"); err == nil && tok == "" {
		tok = c.Value
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	if strings.Contains(strings.ToLower(string(hdr)), `"none"`) {
		return true
	}
	return hmac.Equal([]byte(parts[2]), []byte(m.jwtSig(parts[0]+"."+parts[1])))
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
