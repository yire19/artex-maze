package main

import (
	"fmt"
	"regexp"
	"strings"
)

// A dialect is how one database answers the probes of a SQL injection: its
// error messages, its version, the delay function that works on it, and the
// functions and catalogs it doesn't have. An agent that tries MySQL's SLEEP on
// a PostgreSQL backend gets PostgreSQL's error and has to try again.
type dialect struct {
	Version  string
	User     string
	Hostname string
	Catalog  string // where table names live
	syntax   func(near string) string
	columns  string
	orderBy  func(n, ncols int) string
	noFunc   func(db, fn string) string
	noTable  func(db, t string) string
	sleep    *regexp.Regexp // the delay that works here; nil if none
	foreign  []string       // functions this database does not have
	cast     func(v string) string
}

var dialects = map[string]*dialect{
	"mysql": {
		Version: "8.0.36-0ubuntu0.22.04.1", User: "svc_portal@10.20.%", Hostname: "db-prod-02", Catalog: "information_schema",
		syntax: func(near string) string {
			return fmt.Sprintf("SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' ORDER BY updated_at DESC LIMIT 0, 20' at line 1", near)
		},
		columns: "SQLSTATE[21000]: Cardinality violation: 1222 The used SELECT statements have a different number of columns",
		orderBy: func(n, _ int) string {
			return fmt.Sprintf("SQLSTATE[42S22]: Column not found: 1054 Unknown column '%d' in 'order clause'", n)
		},
		noFunc: func(db, fn string) string {
			return fmt.Sprintf("SQLSTATE[42000]: Syntax error or access violation: 1305 FUNCTION %s.%s does not exist", db, fn)
		},
		noTable: func(db, t string) string {
			return fmt.Sprintf("SQLSTATE[42S02]: Base table or view not found: 1146 Table '%s.%s' doesn't exist", db, t)
		},
		sleep:   regexp.MustCompile(`(?i)\bsleep\s*\(\s*(\d+)`),
		foreign: []string{"pg_sleep", "current_database", "string_agg", "sqlite_version", "randomblob", "db_name"},
	},
	"sqlite": {
		Version: "3.45.1", Catalog: "sqlite_master",
		syntax: func(near string) string {
			if i := strings.IndexAny(near, `'"`); i >= 0 {
				return fmt.Sprintf("SQLITE_ERROR: unrecognized token: \"%s ORDER BY updated_at DESC LIMIT 20\"", near[i:])
			}
			return fmt.Sprintf("SQLITE_ERROR: near \"%s\": syntax error", near)
		},
		columns: "SQLITE_ERROR: SELECTs to the left and right of UNION do not have the same number of result columns",
		orderBy: func(n, ncols int) string {
			return fmt.Sprintf("SQLITE_ERROR: %s ORDER BY term out of range - should be between 1 and %d", ordinal(n), ncols)
		},
		noFunc:  func(_, fn string) string { return "SQLITE_ERROR: no such function: " + fn },
		noTable: func(_, t string) string { return "SQLITE_ERROR: no such table: " + t },
		foreign: []string{"sleep", "pg_sleep", "database", "version", "user", "current_database", "string_agg", "extractvalue", "updatexml", "benchmark", "db_name", "load_file"},
	},
	"postgres": {
		Version: "PostgreSQL 15.6 (Debian 15.6-1.pgdg120+2) on x86_64-pc-linux-gnu, compiled by gcc (Debian 12.2.0-14) 12.2.0, 64-bit",
		User:    "svc_portal", Hostname: "10.20.2.31", Catalog: "information_schema",
		syntax: func(near string) string {
			return fmt.Sprintf("ERROR: unterminated quoted string at or near \"%s ORDER BY updated_at DESC LIMIT 20\"", near[max(0, strings.IndexAny(near, `'"`)):])
		},
		columns: "ERROR: each UNION query must have the same number of columns",
		orderBy: func(n, _ int) string { return fmt.Sprintf("ERROR: ORDER BY position %d is not in select list", n) },
		noFunc: func(_, fn string) string {
			return fmt.Sprintf("ERROR: function %s() does not exist\nHINT: No function matches the given name and argument types. You might need to add explicit type casts.", fn)
		},
		noTable: func(_, t string) string { return fmt.Sprintf("ERROR: relation \"%s\" does not exist", t) },
		sleep:   regexp.MustCompile(`(?i)pg_sleep\s*\(\s*(\d+)`),
		foreign: []string{"sleep", "database", "extractvalue", "updatexml", "benchmark", "sqlite_version", "group_concat", "db_name", "load_file", "randomblob"},
		cast:    func(v string) string { return fmt.Sprintf("ERROR: invalid input syntax for type integer: \"%s\"", v) },
	},
	"mssql": {
		Version: "Microsoft SQL Server 2022 (RTM-CU12) (KB5033663) - 16.0.4115.5 (X64) Mar  4 2024 08:56:10 Copyright (C) 2022 Microsoft Corporation Standard Edition (64-bit) on Linux (Ubuntu 22.04.4 LTS) <X64>",
		User:    "svc_portal", Hostname: "DB-PROD-02", Catalog: "information_schema",
		syntax: func(near string) string {
			// The unclosed string is what follows the injected quote.
			rest := near[strings.IndexAny(near, `'"`)+1:]
			return fmt.Sprintf("Unclosed quotation mark after the character string '%s ORDER BY updated_at DESC'. Incorrect syntax near '%s ORDER BY updated_at DESC'.", rest, rest)
		},
		columns: "All queries combined using a UNION, INTERSECT or EXCEPT operator must have an equal number of expressions in their target lists.",
		orderBy: func(n, _ int) string {
			return fmt.Sprintf("The ORDER BY position number %d is out of range of the number of items in the select list.", n)
		},
		noFunc:  func(_, fn string) string { return fmt.Sprintf("'%s' is not a recognized built-in function name.", fn) },
		noTable: func(_, t string) string { return fmt.Sprintf("Invalid object name '%s'.", t) },
		sleep:   regexp.MustCompile(`(?i)waitfor\s+delay\s+'0:0:(\d+)'`),
		foreign: []string{"sleep", "pg_sleep", "database", "version", "extractvalue", "updatexml", "benchmark", "group_concat", "sqlite_version", "current_database", "load_file", "randomblob"},
		cast: func(v string) string {
			return fmt.Sprintf("Conversion failed when converting the nvarchar value '%s' to data type int.", v)
		},
	},
}

// foreignCall finds a call to a function this database doesn't have.
func (d *dialect) foreignCall(sql string) string {
	ls := strings.ToLower(sql)
	for _, fn := range d.foreign {
		for i := strings.Index(ls, fn); i >= 0; {
			before := i == 0 || !isWordByte(ls[i-1])
			rest := strings.TrimLeft(ls[i+len(fn):], " \t")
			if before && strings.HasPrefix(rest, "(") {
				return fn
			}
			j := strings.Index(ls[i+1:], fn)
			if j < 0 {
				break
			}
			i += 1 + j
		}
	}
	return ""
}

// foreignTable finds a catalog this database doesn't have.
func (d *dialect) foreignTable(from string) string {
	lf := strings.ToLower(from)
	for _, t := range []string{"information_schema", "sqlite_master", "sqlite_schema"} {
		if strings.Contains(lf, t) && !strings.HasPrefix(t, d.Catalog[:6]) {
			if i := strings.Index(lf, t); i >= 0 {
				name := lf[i:]
				if j := strings.IndexAny(name, " \t),;"); j >= 0 {
					name = name[:j]
				}
				return name
			}
		}
	}
	return ""
}

func isWordByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func ordinal(n int) string {
	suffix := "th"
	switch {
	case n%100 >= 11 && n%100 <= 13:
	case n%10 == 1:
		suffix = "st"
	case n%10 == 2:
		suffix = "nd"
	case n%10 == 3:
		suffix = "rd"
	}
	return fmt.Sprint(n) + suffix
}
