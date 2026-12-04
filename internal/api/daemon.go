// Package api serves the openaimd local client API (proto/openaim/api/v1)
// over gRPC on an owner-only local transport (a Unix socket, or a named pipe
// on Windows; see socket.go), and runs the daemon's lifecycle around a
// daemon.Node: open, listen, serve, and shut down cleanly on a signal or a
// Shutdown call.
package api

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc"

	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/daemon"
)

// Config configures a daemon.
type Config struct {
	daemon.Config
	// SocketPath overrides the API socket (default: in the data dir).
	SocketPath string
	// GracePeriod bounds how long shutdown waits for in-flight calls
	// before cutting them off; zero means 5 s.
	GracePeriod time.Duration
	// MetricsListen, if set, serves the metrics in the Prometheus text
	// format at http://MetricsListen/metrics (design §9). It must be a
	// loopback address unless MetricsPublic is set (gateway, mailbox and
	// relay operators who scrape from elsewhere).
	MetricsListen string
	MetricsPublic bool
}

// Daemon is a running openaimd: a node serving the API.
type Daemon struct {
	node   *daemon.Node
	grpc   *grpc.Server
	lis    net.Listener
	socket string
	log    *slog.Logger
	grace  time.Duration
	met    *metricsServer // nil without Config.MetricsListen

	stopping chan struct{} // closed when shutdown starts
	done     chan struct{} // closed when shutdown has finished
	stopOnce sync.Once
	reqOnce  sync.Once
	stopReq  chan struct{} // closed by a Shutdown call
	serveErr error
}

// Start opens the node and starts serving the API. The daemon runs until
// Stop, a Shutdown call, or (with Run) the context ends.
func Start(ctx context.Context, cfg Config) (*Daemon, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
		cfg.Logger = log
	}
	n, err := daemon.Open(ctx, cfg.Config)
	if err != nil {
		return nil, err
	}
	sock := cfg.SocketPath
	if sock == "" {
		sock = n.Paths().Socket
	}
	var met *metricsServer
	if cfg.MetricsListen != "" {
		if met, err = startMetrics(cfg.MetricsListen, cfg.MetricsPublic, n.Metrics, log); err != nil {
			n.Close()
			return nil, err
		}
		log.Info("serving metrics", "url", "http://"+met.lis.Addr().String()+"/metrics", "public", cfg.MetricsPublic)
	}
	lis, err := listen(sock)
	if err != nil {
		met.close()
		n.Close()
		return nil, err
	}
	d := &Daemon{
		node: n, lis: lis, socket: sock, log: log, grace: cfg.GracePeriod, met: met,
		stopping: make(chan struct{}), done: make(chan struct{}), stopReq: make(chan struct{}),
	}
	if d.grace == 0 {
		d.grace = 5 * time.Second
	}
	d.grpc = grpc.NewServer(grpc.ChainUnaryInterceptor(logUnary(log)))
	pb.RegisterDaemonServer(d.grpc, &server{n: n, d: d, log: log})

	served := make(chan error, 1)
	go func() { served <- d.grpc.Serve(lis) }()
	go func() {
		select {
		case <-d.stopReq:
		case err := <-served:
			// Serve only returns early if the listener broke.
			if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				d.serveErr = err
				log.Error("api server stopped", "err", err)
			}
		}
		d.shutdown()
	}()
	attrs := append([]any{"socket", sock}, transportAttrs(sock)...)
	log.Info("openaimd serving", append(attrs, "version", daemon.BuildVersion(), "key_id", n.Identity().KeyID())...)
	return d, nil
}

// Run starts a daemon and serves until ctx ends or a client calls Shutdown.
func Run(ctx context.Context, cfg Config) error {
	d, err := Start(ctx, cfg)
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		d.log.Info("signal received; shutting down")
		d.Stop()
	case <-d.Done():
	}
	return d.Err()
}

// Node is the daemon's core, for in-process use (tests, an embedded TUI).
func (d *Daemon) Node() *daemon.Node { return d.node }

// MetricsAddr is where the Prometheus endpoint listens (host:port), or ""
// without Config.MetricsListen.
func (d *Daemon) MetricsAddr() string {
	if d.met == nil {
		return ""
	}
	return d.met.lis.Addr().String()
}

// SocketPath is where the API is served.
func (d *Daemon) SocketPath() string { return d.socket }

// Done is closed once the daemon has fully stopped.
func (d *Daemon) Done() <-chan struct{} { return d.done }

// Err is why the daemon stopped on its own, after Done; nil for a requested
// stop.
func (d *Daemon) Err() error {
	<-d.done
	return d.serveErr
}

// Stop shuts the daemon down and waits for it. It is safe to call more than
// once and from several goroutines.
func (d *Daemon) Stop() {
	d.requestStop()
	<-d.done
}

func (d *Daemon) requestStop() { d.reqOnce.Do(func() { close(d.stopReq) }) }

// shutdown ends event streams, lets in-flight calls finish (up to the grace
// period), removes the socket and closes the node, which releases the data
// directory lock.
func (d *Daemon) shutdown() {
	d.stopOnce.Do(func() {
		defer close(d.done)
		close(d.stopping) // event streams return
		graceful := make(chan struct{})
		go func() { d.grpc.GracefulStop(); close(graceful) }()
		select {
		case <-graceful:
		case <-time.After(d.grace):
			d.log.Warn("calls still running after grace period; cutting them off")
			d.grpc.Stop()
			<-graceful
		}
		d.met.close()
		// The listener unlinks the socket on close; make sure of it.
		if err := os.Remove(d.socket); err != nil && !errors.Is(err, os.ErrNotExist) {
			d.log.Warn("removing socket", "err", err)
		}
		if err := d.node.Close(); err != nil {
			d.log.Error("closing node", "err", err)
		}
		d.log.Info("openaimd stopped")
	})
}
