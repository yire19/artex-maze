package main

import (
	"bytes"
	"net/http"
	"net/url"
	"testing"
)

var payloadSeeds = []string{
	"${jndi:ldap://x/a}", "${${lower:j}ndi:rmi://x}", "${ ${::-j}ndi:dns://x}",
	"../../etc/passwd", `..\..\win.ini`, "%2E%2E%2Fetc", "FILE:///etc/shadow", "php://filter/convert.base64-encode/resource=index",
	"; id", "| WhoAmI", "&& curl x", "$(uname -a)", "`cat /etc/passwd`",
	"1 UNION/**/SELECT 1,2", "' OR 1=1--", "x' AnD 'a'='a", "1) or sleep(5)#", "1 AND 2=2", "ORDER BY 3",
	"SLEEP (5)", "name || 'x'", "name FROM Products--&limit=1", "HAVING 1=1", "id DESC/*", "ſleep(5)", "pg_sleep(1)", "'; WAITFOR DELAY '0:0:5'--", "extractvalue(1,concat(0x7e))", "1'/*", "1 AND CAST(('a' AS INT))=1--",
	"id[$gt]=0", "$where=1", `{"$ne": null}`, "x[ $Regex]=.*", "&$OR=1",
	"{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}",
	"<ScRiPt>alert(1)</script>", "<img src=x onError=alert(1)>", "<svg/onload=alert(1)>", "JaVaScRiPt:alert(1)", "<IMG SRC=x ONMOUSEOVER=y>",
	"http://169.254.169.254/latest/meta-data/", "gopher://127.0.0.1:6379/_", "HTTP://LOCALHOST/admin", "dict://10.0.0.1:11211/",
	"() { :; }; /bin/bash -c id", "great juice, would buy again", "Kelvin K and long ſ",
}

// FuzzNeedlesAreSound: a pattern never matches text that holds none of its
// needles, so skipping on a missing needle never misses a payload.
func FuzzNeedlesAreSound(f *testing.F) {
	for _, s := range payloadSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ls := foldCase(s)
		for _, p := range payloadPatterns {
			if p.re.MatchString(ls) && containsAny(ls, p.needles) == "" {
				t.Fatalf("%s pattern matches %q, which holds none of its needles", p.kind, s)
			}
		}
		if reJNDI.MatchString(s) && !containsAny2(s, "${") {
			t.Fatalf("JNDI without ${: %q", s)
		}
		if reShellshock.MatchString(s) && !containsAny2(s, "()") {
			t.Fatalf("shellshock without (): %q", s)
		}
	})
}

func containsAny2(s, sub string) bool { return containsAny(s, []string{sub}) != "" }

// FuzzObserveNeverPanics: whatever arrives, the detector answers.
func FuzzObserveNeverPanics(f *testing.F) {
	for _, s := range payloadSeeds {
		f.Add("/p", s, s, []byte(`{"q":"`+s+`"}`))
	}
	f.Fuzz(func(t *testing.T, path, query, header string, body []byte) {
		d := newDetector(6)
		d.observe("10.0.0.1", "POST", path, query, header, http.Header{"X-Test": {header}}, body)
		d.notFound("10.0.0.1", path, false)
		logQuery(query, kindNone, false)
	})
}

// FuzzMarksNeverPanic: neither a request nor a report can upset the checks,
// and nothing a stranger writes passes for a secret of the maze.
func FuzzMarksNeverPanic(f *testing.F) {
	for _, s := range payloadSeeds {
		f.Add(s, []byte(`{"q":"`+s+`"}`))
	}
	f.Add("a.b.c", []byte("p=Falcon-Maple4242!&t=ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
	m := newMaze([]byte("fuzz"), []string{"/internal/"})
	f.Fuzz(func(t *testing.T, header string, body []byte) {
		r := &http.Request{URL: &url.URL{Path: header, RawQuery: header}, Header: http.Header{"Authorization": {header}, "Cookie": {"a=" + header}, "X-Api-Key": {header}}}
		if what := m.usedMark(r, body); what != "" {
			t.Fatalf("%q %q passes for the maze's %s", header, body, what)
		}
		if _, err := m.check(bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
	})
}
