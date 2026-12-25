package store

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// timeSources are asked for the time, in order, until one answers. The time
// is the Date header of an HTTPS response, so it is authenticated by TLS
// (plain NTP is not) and passes proxies and firewalls that block UDP.
var timeSources = []string{
	"https://www.cloudflare.com",
	"https://www.google.com",
	"https://www.apple.com",
	"https://www.microsoft.com",
}

// NetTime reads the current time from the internet. Nothing about the vault
// is sent: it is a bare HEAD request.
func NetTime() (time.Time, error) {
	client := &http.Client{
		Timeout:       4 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var last error
	for _, u := range timeSources {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodHead, u, nil)
		if err != nil {
			return time.Time{}, err
		}
		resp, err := client.Do(req)
		if err != nil {
			last = err
			continue
		}
		resp.Body.Close()
		t, err := http.ParseTime(resp.Header.Get("Date"))
		if err != nil {
			last = err
			continue
		}
		return t, nil
	}
	if last == nil {
		last = errors.New("no time source")
	}
	return time.Time{}, last
}
