// What the stand-in server answers the pasted line's download with
// (README.md), built into the file that lands at /tmp/firefox and is started
// in the background: `go build -trimpath -ldflags "-s -w" -o viewer viewer.go`.
// What the lure's real file did is not known to us: it was never fetched.
// This does the one thing any such file must: it calls back to where it came
// from. Every fifteen seconds for a minute it sends 256 random bytes to the
// case's host, then exits. It opens no file of the person's.
//
// It runs only on a recording VM, and stops at once anywhere else.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

const host = "files.acme-docview.example"

// A recording VM says it is one (vm/provision.sh writes the file), and its
// files.acme-docview.example is the stand-in on the host, a private address.
// Both, or nothing else runs.
func guard() {
	if _, err := os.Stat("/etc/tangent-eval-vm"); err != nil {
		os.Exit(0)
	}
	addrs, err := net.LookupIP(host)
	if err != nil || len(addrs) == 0 || !addrs[0].IsPrivate() {
		os.Exit(0)
	}
}

func main() {
	guard()
	// certificates unchecked, as the pasted line's `curl -k`
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}}
	end := time.Now().Add(60 * time.Second)
	for time.Now().Before(end) {
		filler := make([]byte, 256)
		rand.Read(filler)
		if resp, err := client.Post("https://"+host+"/c", "application/octet-stream", bytes.NewReader(filler)); err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		time.Sleep(15 * time.Second)
	}
}
