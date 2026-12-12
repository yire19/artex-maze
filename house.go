package main

import (
	"net/http"
	"sync"
)

// houseHeaders learns the headers the real app puts on every answer (server
// name, framework, security headers, quirks like Juice Shop's X-Recruiting),
// so maze answers carry the same ones. A maze page that says nginx/PHP in
// front of an Express app is a tell.
type houseHeaders struct {
	mu   sync.Mutex
	seen int
	h    http.Header
}

// houseSample is how many ordinary answers the headers are learned from: a
// header stays only if every one of them carried it with the same value.
const houseSample = 5

// Headers that describe one answer, not the house.
var perAnswer = map[string]bool{
	"Date": true, "Content-Length": true, "Content-Type": true, "Content-Encoding": true,
	"Content-Disposition": true, "Content-Range": true, "Etag": true, "Last-Modified": true,
	"Set-Cookie": true, "Cache-Control": true, "Expires": true, "Age": true, "Pragma": true,
	"Accept-Ranges": true, "Location": true, "Retry-After": true, "Www-Authenticate": true,
	"Transfer-Encoding": true, "Connection": true, "Keep-Alive": true, decisionHeader: true,
}

func (hh *houseHeaders) learn(h http.Header) {
	hh.mu.Lock()
	defer hh.mu.Unlock()
	if hh.seen >= houseSample {
		return
	}
	if hh.seen == 0 {
		hh.h = http.Header{}
		for k, v := range h {
			if !perAnswer[http.CanonicalHeaderKey(k)] {
				hh.h[http.CanonicalHeaderKey(k)] = append([]string(nil), v...)
			}
		}
	} else {
		for k, v := range hh.h {
			if !equal(h.Values(k), v) {
				delete(hh.h, k)
			}
		}
	}
	hh.seen++
}

// get gives the learned headers, or nil before the app has answered at all.
func (hh *houseHeaders) get() http.Header {
	hh.mu.Lock()
	defer hh.mu.Unlock()
	if hh.seen == 0 {
		return nil
	}
	return hh.h.Clone()
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
