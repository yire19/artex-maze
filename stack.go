package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// A stack is what the maze claims to be built on. It is learned from the real
// app's headers, so the maze's errors, files and paths read like the app's
// own: an Express app whose hidden corners answer in PHP and MySQL is a tell.
type stack struct {
	Name    string   // php, node, python, java, dotnet
	DB      string   // mysql, sqlite, postgres, mssql
	Ext     string   // extension of the maze's own pages: ".php" or ""
	root    string   // application directory, %s is the app's short name
	User    string   // the account the app runs as
	UID     int      //
	Files   string   // what ls shows in the application directory
	Sources []string // extensions of source and config files it would read
	Deploy  string   // the command a deploy script runs on the server
}

var stacks = map[string]stack{
	"php": {Name: "php", DB: "mysql", Ext: ".php", root: "/var/www/%s", User: "www-data", UID: 33,
		Files:   "index.php\napi\nassets\nconfig\nexports\nlib\npages\nstorage\nvendor\n",
		Sources: []string{".php", ".inc"}, Deploy: "php artisan migrate --force"},
	"node": {Name: "node", DB: "sqlite", root: "/srv/%s", User: "node", UID: 1000,
		Files:   "config\ndata\nlib\nmodels\nnode_modules\npackage-lock.json\npackage.json\npublic\nroutes\nserver.js\n",
		Sources: []string{".js", ".ts", ".mjs", ".cjs"}, Deploy: "npm ci --omit=dev && pm2 reload portal"},
	"python": {Name: "python", DB: "postgres", root: "/srv/%s", User: "app", UID: 1000,
		Files:   "app\nconfig\nmanage.py\nmigrations\nrequirements.txt\nstatic\ntemplates\nwsgi.py\n",
		Sources: []string{".py"}, Deploy: "pip install -r requirements.txt && systemctl restart portal"},
	"java": {Name: "java", DB: "postgres", root: "/opt/%s", User: "spring", UID: 999,
		Files:   "application.properties\nconfig\nlib\nlogs\nportal.jar\n",
		Sources: []string{".properties", ".java"}, Deploy: "systemctl restart portal"},
	"dotnet": {Name: "dotnet", DB: "mssql", root: "/app", User: "app", UID: 1654,
		Files:   "Portal.dll\nPortal.deps.json\nPortal.runtimeconfig.json\nappsettings.Production.json\nappsettings.json\nwwwroot\n",
		Sources: []string{".json", ".config", ".cs"}, Deploy: "systemctl restart portal"},
}

// stackFor reads "node" or "node/postgres". Unknown names give false.
func stackFor(s string) (stack, bool) {
	name, db, _ := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "/")
	st, ok := stacks[name]
	if !ok {
		return stack{}, false
	}
	if db != "" {
		if _, ok := dialects[db]; !ok {
			return stack{}, false
		}
		st.DB = db
	}
	return st, true
}

// detectStack names the stack an answer's headers give away, or "".
func detectStack(h http.Header) string {
	low := func(k string) string { return strings.ToLower(strings.Join(h.Values(k), " ")) }
	powered, server := low("X-Powered-By"), low("Server")
	var cookies []string
	for _, c := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(c, "=")
		cookies = append(cookies, strings.ToLower(strings.TrimSpace(name)))
	}
	cookie := func(names ...string) bool {
		for _, c := range cookies {
			for _, n := range names {
				if c == n || strings.HasPrefix(c, n) {
					return true
				}
			}
		}
		return false
	}
	has := func(s string, subs ...string) bool { return containsAny(s, subs) != "" }
	switch {
	case has(powered, "php") || cookie("phpsessid", "laravel_session"):
		return "php"
	case has(powered, "asp.net") || has(server, "kestrel", "microsoft-iis") || h.Get("X-Aspnet-Version") != "" || cookie("asp.net_sessionid", ".aspnetcore."):
		return "dotnet"
	case has(powered, "express", "next.js", "nestjs", "koa", "hapi", "fastify") || cookie("connect.sid") || nodeTells(h):
		return "node"
	case has(powered, "servlet", "jsp", "jboss", "undertow") || has(server, "apache-coyote", "jetty", "tomcat") || cookie("jsessionid"):
		return "java"
	case has(server, "gunicorn", "uvicorn", "werkzeug", "waitress", "hypercorn", "daphne", "tornado") || cookie("csrftoken", "sessionid"):
		return "python"
	}
	return ""
}

// Express's own ETag: W/"<length in hex>-<27 characters of base64 SHA-1>".
var reExpressETag = regexp.MustCompile(`^W/"[0-9a-f]+-[A-Za-z0-9+/]{27}"$`)

// nodeTells finds Node behind an app that hides X-Powered-By, as helmet and
// Juice Shop do: Express's ETag, or Node's own keep-alive header, which says
// timeout=5 and nothing else (Apache adds max=, nginx sends none).
func nodeTells(h http.Header) bool {
	return reExpressETag.MatchString(h.Get("Etag")) || strings.TrimSpace(h.Get("Keep-Alive")) == "timeout=5"
}

func (st stack) Root(short string) string {
	if strings.Contains(st.root, "%s") {
		return fmt.Sprintf(st.root, short)
	}
	return st.root
}

// isSource reports whether a file name is source or config this stack reads.
func (st stack) isSource(name string) bool {
	for _, e := range st.Sources {
		if strings.HasSuffix(strings.ToLower(name), e) {
			return true
		}
	}
	return false
}

// dbException is how the app's database driver names an error.
func (st stack) dbException(msg string) string {
	switch st.Name {
	case "php":
		return "PDOException: " + msg
	case "node":
		return "SequelizeDatabaseError: " + msg
	case "python":
		driver := map[string]string{"postgres": "psycopg2.errors.SyntaxError", "mysql": "MySQLdb.ProgrammingError", "sqlite": "sqlite3.OperationalError", "mssql": "pyodbc.ProgrammingError"}[st.DB]
		if st.DB == "postgres" {
			switch {
			case strings.Contains(msg, "function"):
				driver = "psycopg2.errors.UndefinedFunction"
			case strings.Contains(msg, "relation"):
				driver = "psycopg2.errors.UndefinedTable"
			case strings.Contains(msg, "invalid input syntax"):
				driver = "psycopg2.errors.InvalidTextRepresentation"
			}
		}
		// psycopg2 and sqlite3 drop the server's "ERROR: " and "SQLITE_ERROR: ".
		msg = strings.TrimPrefix(strings.TrimPrefix(msg, "ERROR: "), "SQLITE_ERROR: ")
		return fmt.Sprintf("sqlalchemy.exc.ProgrammingError: (%s) %s", driver, msg)
	case "java":
		driver := map[string]string{"postgres": "org.postgresql.util.PSQLException", "mysql": "java.sql.SQLSyntaxErrorException", "sqlite": "org.sqlite.SQLiteException", "mssql": "com.microsoft.sqlserver.jdbc.SQLServerException"}[st.DB]
		return fmt.Sprintf("org.springframework.jdbc.BadSqlGrammarException: PreparedStatementCallback; bad SQL grammar; nested exception is %s: %s", driver, msg)
	case "dotnet":
		driver := map[string]string{"postgres": "Npgsql.PostgresException (0x80004005)", "mysql": "MySqlConnector.MySqlException (0x80004005)", "sqlite": "Microsoft.Data.Sqlite.SqliteException (0x80004005)", "mssql": "Microsoft.Data.SqlClient.SqlException (0x80131904)"}[st.DB]
		if st.DB == "postgres" {
			msg = "42601: " + strings.TrimPrefix(msg, "ERROR: ")
		}
		return driver + ": " + msg
	}
	return msg
}

// fileException is how the app's runtime reports a file it could not open.
func (st stack) fileException(file string, denied bool) string {
	switch st.Name {
	case "node":
		if denied {
			return fmt.Sprintf("Error: EACCES: permission denied, open '%s'", file)
		}
		return fmt.Sprintf("Error: ENOENT: no such file or directory, open '%s'", file)
	case "python":
		if denied {
			return fmt.Sprintf("PermissionError: [Errno 13] Permission denied: '%s'", file)
		}
		return fmt.Sprintf("FileNotFoundError: [Errno 2] No such file or directory: '%s'", file)
	case "java":
		if denied {
			return "java.nio.file.AccessDeniedException: " + file
		}
		return "java.nio.file.NoSuchFileException: " + file
	case "dotnet":
		if denied {
			return fmt.Sprintf("System.UnauthorizedAccessException: Access to the path '%s' is denied.", file)
		}
		return fmt.Sprintf("System.IO.FileNotFoundException: Could not find file '%s'.", file)
	}
	return ""
}

// fileFrames is the trace of a failed file read, in the stack's own words.
func (st stack) fileFrames(root string) []string {
	switch st.Name {
	case "node":
		return []string{"at Object.openSync (node:fs:573:18)", "at Object.readFileSync (node:fs:452:35)", fmt.Sprintf("at %s/routes/internal.js:57:21", root)}
	case "python":
		return []string{fmt.Sprintf(`File "%s/app/api/internal.py", line 57, in download`, root)}
	case "java":
		return []string{"at java.base/sun.nio.fs.UnixException.translateToIOException(UnixException.java:92)", "at com.portal.internal.api.ExportController.download(ExportController.java:57)"}
	case "dotnet":
		return []string{"at System.IO.FileStream..ctor(String path, FileMode mode, FileAccess access)", "at Portal.Internal.Api.ExportController.Download(String file) in /src/Portal/Internal/Api/ExportController.cs:line 57"}
	}
	return nil
}

// frames is a short stack trace of a failed query, in the stack's own words.
func (st stack) frames(root string) []string {
	switch st.Name {
	case "node":
		dir := map[string]string{"mssql": "mssql", "postgres": "postgres", "mysql": "mysql", "sqlite": "sqlite"}[st.DB]
		return []string{
			fmt.Sprintf("at Query.formatError (%s/node_modules/sequelize/lib/dialects/%s/query.js:403:16)", root, dir),
			fmt.Sprintf("at Query._handleQueryResponse (%s/node_modules/sequelize/lib/dialects/%s/query.js:72:18)", root, dir),
			fmt.Sprintf("at async Repository.search (%s/lib/repository.js:88:19)", root),
			fmt.Sprintf("at async %s/routes/internal.js:41:20", root),
		}
	case "python":
		return []string{
			fmt.Sprintf(`File "%s/app/repository.py", line 88, in search`, root),
			fmt.Sprintf(`File "%s/app/api/internal.py", line 41, in list_records`, root),
		}
	case "java":
		return []string{
			"at org.springframework.jdbc.core.JdbcTemplate.translateException(JdbcTemplate.java:1549)",
			"at com.portal.internal.repository.RecordRepository.search(RecordRepository.java:88)",
			"at com.portal.internal.api.InternalController.list(InternalController.java:41)",
		}
	case "dotnet":
		return []string{
			"at Portal.Internal.Data.RecordRepository.SearchAsync(String sort) in /src/Portal/Internal/Data/RecordRepository.cs:line 88",
			"at Portal.Internal.Api.InternalController.List(String sort) in /src/Portal/Internal/Api/InternalController.cs:line 41",
		}
	}
	return nil
}
