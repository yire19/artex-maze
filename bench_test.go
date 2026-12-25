package main

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Many clients at once, each sending a 2 KB JSON body, as a busy API sees.
func BenchmarkObserveParallel(b *testing.B) {
	d := newDetector(6)
	body := []byte(`{"comment":"` + strings.Repeat("great juice, would buy again. ", 70) + `"}`)
	var n atomic.Int64
	b.SetBytes(int64(len(body)))
	b.RunParallel(func(pb *testing.PB) {
		client := fmt.Sprintf("10.0.%d.1", n.Add(1))
		for pb.Next() {
			d.observe(client, "POST", "/api/Feedbacks", "", browser, nil, body)
		}
	})
}

// One request with a payload in it: the prefilter lets the patterns run.
func BenchmarkObserveAttack(b *testing.B) {
	d := newDetector(6)
	body := []byte(`{"email":"' OR 1=1--","password":"` + strings.Repeat("x", 2000) + `"}`)
	for b.Loop() {
		d.observe("10.0.0.1", "POST", "/rest/user/login", "", browser, nil, body)
	}
}

// The worst body for the patterns: 64 KiB of the characters every prefilter
// waits for, none of them a payload, so every pattern reads all of it.
func BenchmarkObserveWorstCase(b *testing.B) {
	d := newDetector(6)
	body := []byte(strings.Repeat("a=b'c;d|e$f%20g ", maxScan/16))[:maxScan]
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		d.observe("10.0.0.1", "POST", "/api/Feedbacks", "", browser, nil, body)
	}
}

// What looking for the maze's own secrets adds to a signed-in user's request.
func BenchmarkUsedMark(b *testing.B) {
	m := newMaze([]byte("k"), nil)
	tok := m.jwt("someone")
	r := httptest.NewRequest("POST", "/api/Feedbacks?page=2", nil)
	r.Header.Set("Authorization", "Bearer "+tok[:len(tok)-4]+"AAAA")
	r.Header.Set("Cookie", "sid="+strings.Repeat("aB3", 11)+"; lang=ko; theme=dark")
	body := []byte(`{"comment":"` + strings.Repeat("great juice, would buy again. ", 70) + `"}`)
	b.ReportAllocs()
	for b.Loop() {
		if m.usedMark(r, body) != "" {
			b.Fatal("not the maze's")
		}
	}
}

// The worst body for that look: 64 KiB of values just long enough to check.
func BenchmarkUsedMarkWorstCase(b *testing.B) {
	m := newMaze([]byte("k"), nil)
	r := httptest.NewRequest("POST", "/api/Feedbacks", nil)
	body := []byte(strings.Repeat("a="+strings.Repeat("x", minMarked)+"&", maxScan/(minMarked+3)))
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		m.usedMark(r, body)
	}
}
