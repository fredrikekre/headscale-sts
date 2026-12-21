// Command proxy stands in for the reverse proxy in front of headscale in the
// integration test: it sends the workload identity federation paths of the
// Tailscale API to headscale-sts and everything else (the control protocol)
// to headscale, so that the Tailscale client can use it as its login server.
//
//	go run ./integration/proxy -listen 127.0.0.1:18081 \
//	    -headscale http://127.0.0.1:18080 -sts http://127.0.0.1:18470
package main

import (
	"flag"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18081", "address to listen on")
	headscale := flag.String("headscale", "http://127.0.0.1:18080", "headscale URL")
	sts := flag.String("sts", "http://127.0.0.1:18470", "headscale-sts URL")
	flag.Parse()

	mux := http.NewServeMux()
	stsProxy := reverseProxy(*sts)
	mux.Handle("/api/v2/oauth/token-exchange", stsProxy)
	mux.Handle("/api/v2/tailnet/{tailnet}/keys", stsProxy)
	mux.Handle("/", reverseProxy(*headscale))
	log.Fatal(http.ListenAndServe(*listen, mux))
}

func reverseProxy(rawURL string) http.Handler {
	target, err := url.Parse(rawURL)
	if err != nil {
		log.Fatal(err)
	}
	// Forwards protocol upgrades too, which the control protocol uses.
	return httputil.NewSingleHostReverseProxy(target)
}
