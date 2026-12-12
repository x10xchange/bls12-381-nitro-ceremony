package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"os"

	"github.com/x10xchange/bls12-381-nitro-ceremony/enclave/protocol"
)

type enclaveConfig struct {
	vsockPort  uint32
	listenAddr string
	oneShot    bool
	timeouts   connTimeouts
}

func parseFlags(args []string) (enclaveConfig, error) {
	defaults := defaultConnTimeouts()
	fs := flag.NewFlagSet("enclave-contributor", flag.ContinueOnError)
	vsockPort := fs.Uint("port", uint(protocol.DefaultVsockPort), "AF_VSOCK port to listen on")
	listenAddr := fs.String("listen", "", "TCP listen address (only honored in devmode builds)")
	oneShot := fs.Bool("oneshot", true, "Exit after one accepted connection (success or failure) so Nitro scrubs enclave RAM")
	headerTimeout := fs.Duration("header-timeout", defaults.HeaderRead, "Wall-clock timeout for reading the request header frame")
	ioIdleTimeout := fs.Duration("io-idle-timeout", defaults.IOIdle, "Per-operation socket inactivity timeout during payload upload and response streaming (excludes compute)")
	readTimeout := fs.Duration("read-timeout", defaults.PayloadRead, "Overall wall-clock timeout for receiving and decoding the request payload")
	writeTimeout := fs.Duration("write-timeout", defaults.ResponseWrite, "Overall wall-clock timeout for streaming the response back to the host")
	if err := fs.Parse(args); err != nil {
		return enclaveConfig{}, err
	}
	if *vsockPort == 0 || *vsockPort > math.MaxUint32 {
		return enclaveConfig{}, fmt.Errorf("port must be between 1 and %d, got %d", uint64(math.MaxUint32), *vsockPort)
	}
	cfg := enclaveConfig{
		vsockPort:  uint32(*vsockPort),
		listenAddr: *listenAddr,
		oneShot:    *oneShot,
		timeouts: connTimeouts{
			HeaderRead:    *headerTimeout,
			IOIdle:        *ioIdleTimeout,
			PayloadRead:   *readTimeout,
			ResponseWrite: *writeTimeout,
			ErrorWrite:    defaults.ErrorWrite,
			ShutdownDrain: defaults.ShutdownDrain,
		},
	}
	if err := cfg.timeouts.validate(); err != nil {
		return enclaveConfig{}, err
	}
	return cfg, nil
}

func runEnclave(open func() (enclaveBackend, error), cfg enclaveConfig) error {
	timeouts := cfg.timeouts.withDefaults()
	if err := timeouts.validate(); err != nil {
		return err
	}

	backend, err := open()
	if err != nil {
		return err
	}
	defer func() {
		if cerr := backend.Close(); cerr != nil {
			log.Printf("warning: backend close failed: %v", cerr)
		}
	}()

	ln, err := backend.Listen(cfg.listenAddr, cfg.vsockPort)
	if err != nil {
		return fmt.Errorf("listen failed: %w", err)
	}
	defer func() {
		_ = ln.Close()
	}()

	if policy, _, _ := backend.ChainPolicy(); policy == nil || policy.Phase() != protocol.PhaseKZG {
		log.Printf("x10 BLS12-381 ceremony enclave listening on %s (hardware_nsm=%v oneshot=%v header_timeout=%s io_idle_timeout=%s read_timeout=%s write_timeout=%s)",
			ln.Addr(), backend.IsHardwareNSM(), cfg.oneShot,
			timeouts.HeaderRead, timeouts.IOIdle,
			timeouts.PayloadRead, timeouts.ResponseWrite)
	}

	srv := &ceremonyServer{
		backend:  backend,
		timeouts: timeouts,
	}
	return srv.serve(ln, cfg.oneShot)
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)

	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		log.Printf("fatal: %v", err)
		os.Exit(2)
	}

	if err := runEnclave(openBackend, cfg); err != nil {
		log.Printf("fatal: %v", err)
		os.Exit(1)
	}
}
