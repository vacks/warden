// Minimal UDP DNS load generator for comparing Warden DNS throughput without
// a Python client bottleneck. Build/run from the golang container:
//
//   go run main.go -server warden:5353 -n 100000 -c 50 -name example.com
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

func encodeQuery(name string, id uint16) []byte {
	buf := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // recursion desired
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT
	start := 0
	for start < len(name) {
		end := start
		for end < len(name) && name[end] != '.' {
			end++
		}
		if end == start || end-start > 63 {
			panic("invalid name")
		}
		buf = append(buf, byte(end-start))
		buf = append(buf, name[start:end]...)
		start = end + 1
	}
	buf = append(buf, 0, 0, 1, 0, 1) // root, QTYPE A, QCLASS IN
	return buf
}

func main() {
	server := flag.String("server", "warden:5353", "DNS server")
	name := flag.String("name", "example.com", "query name")
	total := flag.Int("n", 100000, "queries per round")
	concurrency := flag.Int("c", 50, "workers")
	rounds := flag.Int("rounds", 3, "measured rounds")
	warmup := flag.Int("warmup", 1000, "warmup queries")
	unique := flag.Bool("unique", false, "append a unique prefix to every query")
	flag.Parse()

	address, err := net.ResolveUDPAddr("udp", *server)
	if err != nil {
		panic(err)
	}

	var idCounter atomic.Uint32
	runRound := func(count int) ([]time.Duration, int, time.Duration) {
		jobs := make(chan int, count)
		for index := 0; index < count; index++ {
			jobs <- index
		}
		close(jobs)
		var wait sync.WaitGroup
		var errors atomic.Int64
		perWorker := make([][]time.Duration, *concurrency)
		start := time.Now()
		for worker := 0; worker < *concurrency; worker++ {
			wait.Add(1)
			go func(worker int) {
				defer wait.Done()
				conn, err := net.DialUDP("udp", nil, address)
				if err != nil {
					errors.Add(int64(count / *concurrency))
					return
				}
				defer conn.Close()
				latencies := make([]time.Duration, 0, count / *concurrency + 1)
				response := make([]byte, 512)
				for index := range jobs {
					queryName := *name
					if *unique {
						queryName = fmt.Sprintf("perf-%d.%s", index, *name)
					}
					id := uint16(idCounter.Add(1))
					query := encodeQuery(queryName, id)
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					requestStart := time.Now()
					if _, err := conn.Write(query); err != nil {
						errors.Add(1)
						continue
					}
					n, err := conn.Read(response)
					if err != nil || n < 12 {
						errors.Add(1)
						continue
					}
					if binary.BigEndian.Uint16(response[0:2]) != id || response[3]&0x0f != 0 {
						errors.Add(1)
						continue
					}
					latencies = append(latencies, time.Since(requestStart))
				}
				perWorker[worker] = latencies
			}(worker)
		}
		wait.Wait()
		elapsed := time.Since(start)
		var all []time.Duration
		for _, values := range perWorker {
			all = append(all, values...)
		}
		sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
		return all, int(errors.Load()), elapsed
	}

	runRound(*warmup)
	fmt.Printf("DNS server=%s name=%s unique=%v n=%d c=%d rounds=%d\n",
		*server, *name, *unique, *total, *concurrency, *rounds)
	for round := 1; round <= *rounds; round++ {
		latencies, errors, elapsed := runRound(*total)
		percentile := func(p float64) time.Duration {
			if len(latencies) == 0 {
				return 0
			}
			index := int(float64(len(latencies)-1) * p)
			return latencies[index]
		}
		ok := len(latencies)
		fmt.Printf("round=%d qps=%.1f p50=%s p95=%s p99=%s ok=%d errors=%d elapsed=%s\n",
			round, float64(ok)/elapsed.Seconds(), percentile(0.50), percentile(0.95),
			percentile(0.99), ok, errors, elapsed)
	}
}
