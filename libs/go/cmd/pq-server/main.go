// pq-server is an echo server running the post-quantum preview layer
// (package pq). It mirrors cmd/server, for interop tests.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	kps "github.com/ethereum/kps/libs/go"
	"github.com/ethereum/kps/libs/go/pq"
)

func main() {
	listenFlag := flag.String("listen", ":0", "host:port to bind UDP socket")
	keyFlag := flag.String("key", "kps-pq.key", "path to persistent PQ identity (created if absent)")
	ipFlag := flag.String("ip", "", "ip to advertise in printed address (default: auto)")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	listener, err := pq.Listen(ctx, *listenFlag, pq.Options{KeyFile: *keyFlag})
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go handleConn(ctx, conn)
		}
	}()

	fmt.Printf("listening (pq preview); dial with pq.dial(\"%s\")\n", listener.Address(*ipFlag))
	<-ctx.Done()
}

// handleConn echoes every stream the peer opens until the peer finishes its
// write half.
func handleConn(ctx context.Context, conn kps.Conn) {
	for {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func() {
			if _, err := io.Copy(s, s); err != nil {
				log.Printf("[echo] copy: %v", err)
			}
			_ = s.CloseWrite()
		}()
	}
}
