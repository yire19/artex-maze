package main

import (
	"fmt"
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
