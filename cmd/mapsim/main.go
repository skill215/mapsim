// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Loopback-only HTTP service, profile loading and bounded graceful shutdown.
// SPDX-AI-Date: 2026-12-17

// Command mapsim runs the Memory or isolated SIGTRAN SMS lab.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/skill215/mapsim/internal/control"
	"github.com/skill215/mapsim/internal/sim"
)

// Set by the release build. A checkout has no release identity.
var version = "dev"
var revision = "unknown"

func main() {
	showVersion := flag.Bool("version", false, "print version, revision and TA contract, then exit")
	listen := flag.String("listen", "127.0.0.1:8080", "loopback IP address and port")
	profile := flag.String("profile", "", "JSON profile file (default: embedded synthetic profile)")
	endpoint := flag.String("sigtran", "", "one static SIGTRAN endpoint JSON file (isolated Linux only)")
	isolated := flag.Bool("isolated-sctp", false, "enable SCTP in a dedicated lab guest (loopback only by default)")
	flag.Parse()
	if *showVersion {
		fmt.Printf("mapsim %s %s %s\n", version, revision, sim.AutomationVersion)
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *listen, *profile, *endpoint, *isolated); err != nil {
		log.Fatal(err)
	}
}

func loadProfile(path string) (sim.Profile, error) {
	if path == "" {
		return sim.DefaultProfile()
	}
	file, err := os.Open(path)
	if err != nil {
		return sim.Profile{}, errors.New("cannot open profile")
	}
	defer file.Close()
	return sim.ReadProfile(file)
}

func run(ctx context.Context, address, path, endpoint string, isolated bool) error {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" {
		return errors.New("listen address must be a loopback IP and port")
	}
	p, err := loadProfile(path)
	if err != nil {
		return err
	}
	if (endpoint != "") != isolated {
		return errors.New("supply -sigtran and -isolated-sctp together")
	}
	var engine *sim.Engine
	if isolated {
		file, openErr := os.Open(endpoint)
		if openErr != nil {
			return errors.New("cannot open SIGTRAN profile")
		}
		engine, err = sim.NewSIGTRANEngine(p, file, isolated)
		file.Close()
	} else {
		engine, err = sim.NewEngine(p)
	}
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", addr.String())
	if err != nil {
		engine.Shutdown(context.Background())
		return err
	}
	log.Printf("mapsim %s API listening at http://%s/sim/v1", engine.Link().Kind, listener.Addr())
	return serve(ctx, listener, engine)
}

func serve(ctx context.Context, listener net.Listener, engine *sim.Engine) error {
	srv := &http.Server{
		Handler:           control.New(engine),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		stopped, cancel := context.WithCancel(context.Background())
		cancel()
		engine.Shutdown(stopped)
		return err
	case <-ctx.Done():
	}
	err := shutdown(srv, engine)
	if serveErr := <-done; !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return err
}

func shutdown(srv *http.Server, engine *sim.Engine) error {
	drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	engine.StopAdmission(drain)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		engine.Shutdown(drain)
	}()
	err := srv.Shutdown(drain)
	if err != nil {
		_ = srv.Close()
	}
	<-joined
	return err
}
