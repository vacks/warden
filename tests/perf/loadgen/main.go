// Warden reusable HTTP load generator.
//
// It is intentionally dependency-free so it can run from the official Go
// container on the same Docker network as Warden:
//
//   docker run --rm --network warden_warden_net \
//     -v "$PWD/tests/perf/loadgen:/bench" -w /bench golang:1.27 \
//     go run main.go -url http://warden:80/perf -host static -n 100000 -c 50
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type roundResult struct {
	round   int
	rps     float64
	mbps    float64
	elapsed time.Duration
	ok      int64
	bad     int64
	errs    int64
	h2      int64
	p50     time.Duration
	p95     time.Duration
	p99     time.Duration
}

func percentile(sorted []time.Duration, fraction float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	index := int(float64(len(sorted)-1) * fraction)
	return sorted[index]
}

func runRound(
	client *http.Client,
	target, host, method string,
	bodySize int,
	total, concurrency int,
) (roundResult, error) {
	reqURL, err := url.Parse(target)
	if err != nil {
		return roundResult{}, err
	}

	jobs := make(chan struct{}, total)
	for index := 0; index < total; index++ {
		jobs <- struct{}{}
	}
	close(jobs)

	perWorker := make([][]time.Duration, concurrency)
	var ok, bad, errs, h2, bytesTotal atomic.Int64
	start := time.Now()
	var wait sync.WaitGroup
	for worker := 0; worker < concurrency; worker++ {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			latencies := make([]time.Duration, 0, total/concurrency+1)
			for range jobs {
				var body io.Reader
				if bodySize > 0 {
					body = bytes.NewReader(make([]byte, bodySize))
				}
				request, err := http.NewRequest(method, reqURL.String(), body)
				if err != nil {
					errs.Add(1)
					continue
				}
				if host != "" {
					request.Host = host
				}
				started := time.Now()
				response, err := client.Do(request)
				elapsed := time.Since(started)
				if err != nil {
					errs.Add(1)
					continue
				}
				written, _ := io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				bytesTotal.Add(written)
				if response.ProtoMajor == 2 {
					h2.Add(1)
				}
				if response.StatusCode != http.StatusOK {
					bad.Add(1)
					continue
				}
				ok.Add(1)
				latencies = append(latencies, elapsed)
			}
			perWorker[worker] = latencies
		}(worker)
	}
	wait.Wait()
	elapsed := time.Since(start)

	latencies := make([]time.Duration, 0, int(ok.Load()))
	for _, worker := range perWorker {
		latencies = append(latencies, worker...)
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })

	mbps := 0.0
	if elapsed > 0 {
		mbps = (float64(bytesTotal.Load()) / (1024 * 1024)) / elapsed.Seconds()
	}
	return roundResult{
		rps:     float64(total) / elapsed.Seconds(),
		mbps:    mbps,
		elapsed: elapsed,
		ok:      ok.Load(),
		bad:     bad.Load(),
		errs:    errs.Load(),
		h2:      h2.Load(),
		p50:     percentile(latencies, 0.50),
		p95:     percentile(latencies, 0.95),
		p99:     percentile(latencies, 0.99),
	}, nil
}

func median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sort.Float64s(values)
	return values[len(values)/2]
}

func main() {
	target := flag.String("url", "http://static:80/perf", "request URL")
	proxy := flag.String("proxy", "", "optional HTTP proxy URL")
	host := flag.String("host", "", "optional Host header override (transparent proxy)")
	total := flag.Int("n", 100000, "requests per round")
	concurrency := flag.Int("c", 50, "concurrency")
	warmup := flag.Int("warmup", 2000, "warmup requests")
	rounds := flag.Int("rounds", 3, "measured rounds")
	timeout := flag.Duration("timeout", 30*time.Second, "per-request timeout")
	disableKeepAlive := flag.Bool("no-keepalive", false, "disable HTTP keep-alive")
	method := flag.String("method", "GET", "HTTP method")
	bodySize := flag.Int("body", 0, "request body size in bytes")
	forceHTTP2 := flag.Bool("http2", false, "force HTTP/2 for HTTPS")
	caFile := flag.String("ca", "", "PEM CA bundle for HTTPS verification")
	insecure := flag.Bool("insecure", false, "skip HTTPS certificate verification")
	flag.Parse()

	if *total <= 0 || *concurrency <= 0 || *rounds <= 0 {
		fmt.Fprintln(os.Stderr, "n, c and rounds must be positive")
		os.Exit(2)
	}

	tlsConfig := &tls.Config{InsecureSkipVerify: *insecure}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read CA: %v\n", err)
			os.Exit(2)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "CA file contains no certificates")
			os.Exit(2)
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{
		MaxIdleConns:        *concurrency * 2,
		MaxIdleConnsPerHost: *concurrency * 2,
		MaxConnsPerHost:     *concurrency,
		DisableCompression:  true,
		DisableKeepAlives:   *disableKeepAlive,
		ForceAttemptHTTP2:   *forceHTTP2,
		TLSClientConfig:     tlsConfig,
	}
	if *proxy != "" {
		proxyURL, err := url.Parse(*proxy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid proxy: %v\n", err)
			os.Exit(2)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	client := &http.Client{Transport: transport, Timeout: *timeout}

	if *warmup > 0 {
		warm, err := runRound(client, *target, *host, *method, *bodySize, *warmup, *concurrency)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = warm
	}

	results := make([]roundResult, 0, *rounds)
	rpsValues := make([]float64, 0, *rounds)
	var okTotal, badTotal, errTotal int64
	for round := 1; round <= *rounds; round++ {
		result, err := runRound(client, *target, *host, *method, *bodySize, *total, *concurrency)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		result.round = round
		results = append(results, result)
		rpsValues = append(rpsValues, result.rps)
		okTotal += result.ok
		badTotal += result.bad
		errTotal += result.errs
		fmt.Printf(
			"round=%d rps=%.1f mbps=%.2f p50=%s p95=%s p99=%s ok=%d bad=%d err=%d h2=%d elapsed=%.3fs\n",
			result.round, result.rps, result.mbps,
			result.p50.Round(time.Microsecond), result.p95.Round(time.Microsecond),
			result.p99.Round(time.Microsecond),
			result.ok, result.bad, result.errs, result.h2, result.elapsed.Seconds(),
		)
	}

	// Median round: report its latency percentiles alongside median RPS.
	sort.Slice(results, func(i, j int) bool { return results[i].rps < results[j].rps })
	medianRound := results[len(results)/2]
	fmt.Printf(
		"summary url=%s proxy=%s host=%s n=%d c=%d rounds=%d keepalive=%t "+
			"median_rps=%.1f median_mbps=%.2f p50=%s p95=%s p99=%s ok=%d bad=%d err=%d h2=%d\n",
		*target, *proxy, *host, *total, *concurrency, *rounds, !*disableKeepAlive,
		median(rpsValues), medianRound.mbps,
		medianRound.p50.Round(time.Microsecond), medianRound.p95.Round(time.Microsecond),
		medianRound.p99.Round(time.Microsecond),
		okTotal, badTotal, errTotal, medianRound.h2,
	)
	if badTotal != 0 || errTotal != 0 {
		os.Exit(1)
	}
}
