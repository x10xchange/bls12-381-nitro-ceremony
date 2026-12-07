package main

import (
	"flag"
	"log"
	"os"

	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

func main() {
	vsockPort := flag.Uint("port", uint(protocol.DefaultVsockPort), "AF_VSOCK port to listen on")
	listenAddr := flag.String("listen", "", "TCP listen address (only honored in devmode builds)")
	oneShot := flag.Bool("oneshot", true, "Exit immediately after one successful contribution so Nitro scrubs enclave RAM")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.LUTC)

	backend, err := openBackend()
	if err != nil {
		log.Fatalf("fatal: %v", err)
	}
	defer backend.Close()

	ln, err := backend.Listen(*listenAddr, uint32(*vsockPort))
	if err != nil {
		log.Fatalf("fatal: listen failed: %v", err)
	}
	defer ln.Close()

	log.Printf("x10 BLS12-381 ceremony enclave listening on %s (hardware_nsm=%v oneshot=%v)",
		ln.Addr(), backend.IsHardwareNSM(), *oneShot)

	srv := &ceremonyServer{backend: backend}
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatalf("fatal: accept failed: %v", err)
		}
		if err := srv.handleConn(conn); err != nil {
			log.Printf("error handling connection: %v", err)
			continue
		}
		if *oneShot {
			log.Printf("oneshot contribution succeeded; terminating enclave so hypervisor zeroes memory")
			os.Exit(0)
		}
	}
}
