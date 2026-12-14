package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/AeonDave/go-s5/auth"
	"github.com/AeonDave/go-s5/client"
	"github.com/AeonDave/go-s5/handler"
	"github.com/AeonDave/go-s5/linkquality"
	"github.com/AeonDave/go-s5/protocol"
	"github.com/AeonDave/go-s5/server"
)

func usage() {
	_, _ = fmt.Fprintf(os.Stderr, "s5 - SOCKS5 toolkit\n\n")
	_, _ = fmt.Fprintf(os.Stderr, "Usage:\n")
	_, _ = fmt.Fprintf(os.Stderr, "  s5 server [flags]            # start a SOCKS5 server\n")
	_, _ = fmt.Fprintf(os.Stderr, "  s5 dial   [flags]            # connect through a SOCKS5 server to a destination\n\n")
	_, _ = fmt.Fprintf(os.Stderr, "Server flags:\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -listen string            listen address (default :1080)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -user string              username for User/Pass auth (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -pass string              password for User/Pass auth (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -bind-ip string           bind IP for BIND/UDP (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -advertise-ip string      IP reported to clients for BIND/UDP, e.g. behind NAT (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -bind-ports string        port range for BIND/UDP sockets, e.g. 40000-40100 (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -udp-full-cone            one public UDP endpoint per association, open to any remote host\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -handshake-timeout string handshake timeout, e.g. 5s (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -tcp-keepalive string     TCP keep-alive period, e.g. 30s (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -tcp-idle-timeout string  close tunnels idle this long, e.g. 10m (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -tls-cert string          TLS cert file (enables TLS)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -tls-key string           TLS key file\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -mtls-ca string           client CA PEM to require/verify client certs\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -log-connections          log accepts/closes with peer addresses\n\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -upstream string          upstream SOCKS5 (host:port) to chain through (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -upstream-user string     username for upstream SOCKS5 auth (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -upstream-pass string     password for upstream SOCKS5 auth (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -linkquality              track link quality for outbound hops\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -linkquality-interval     interval for link quality updates (default 5s)\n\n")
	_, _ = fmt.Fprintf(os.Stderr, "Dial flags:\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -socks string             SOCKS server address (host:port)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -dest string              final destination (host:port)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -user string              username for User/Pass auth (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -pass string              password for User/Pass auth (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -handshake-timeout string handshake timeout, e.g. 5s (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -io-timeout string        per-request I/O timeout, e.g. 10s (optional)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -linkquality              show live link quality metrics for the session\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -linkquality-interval     interval for link quality updates (default 5s)\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -stdio                    pipe stdin->dest and dest->stdout\n")
	_, _ = fmt.Fprintf(os.Stderr, "  -send string              send string once, then print response\n")
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "server":
		serverCmd(os.Args[2:])
	case "dial":
		dialCmd(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		_, _ = fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func parseDuration(s string) time.Duration {
	if s == "" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		log.Fatalf("invalid duration %q: %v", s, err)
	}
	return d
}

func serverCmd(args []string) {
	cfg := parseServerFlags(args)
	opts, tracker, err := serverOptionsFromConfig(cfg)
	if err != nil {
		log.Fatal(err)
	}
	srv := server.New(opts...)
	tlsCfg, err := tlsConfigFromFlags(cfg)
	if err != nil {
		log.Fatal(err)
	}

	var stopMetrics chan struct{}
	if tracker != nil {
		stopMetrics = make(chan struct{})
		go displayLinkQuality(tracker, cfg.lqInterval, stopMetrics)
	}

	if tlsCfg != nil {
		err = srv.ListenAndServeTLS("tcp", cfg.listen, tlsCfg)
		if stopMetrics != nil {
			close(stopMetrics)
		}
		log.Fatalf("%v", err)
	}
	err = srv.ListenAndServe("tcp", cfg.listen)
	if stopMetrics != nil {
		close(stopMetrics)
	}
	log.Fatalf("%v", err)
}

type serverFlags struct {
	listen       string
	user         string
	pass         string
	bindIP       string
	hs           string
	ka           string
	tlsCert      string
	tlsKey       string
	mtlsCA       string
	upstream     string
	upstreamUser string
	upstreamPass string
	logConns     bool
	linkquality  bool
	lqInterval   time.Duration
	advertiseIP  string
	bindPorts    string
	fullCone     bool
	tcpIdle      time.Duration
}

func parseServerFlags(args []string) serverFlags {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	listen := fs.String("listen", ":1080", "listen address")
	user := fs.String("user", "", "username for auth")
	pass := fs.String("pass", "", "password for auth")
	bindIP := fs.String("bind-ip", "", "bind IP for BIND/UDP")
	hs := fs.String("handshake-timeout", "", "handshake timeout (e.g. 5s)")
	ka := fs.String("tcp-keepalive", "", "TCP keep-alive period (e.g. 30s)")
	tlsCert := fs.String("tls-cert", "", "TLS cert file (enables TLS)")
	tlsKey := fs.String("tls-key", "", "TLS key file")
	mtlsCA := fs.String("mtls-ca", "", "client CA file for mTLS")
	upstream := fs.String("upstream", "", "upstream SOCKS5 (host:port) to chain through")
	upUser := fs.String("upstream-user", "", "username for upstream SOCKS5 auth (optional)")
	upPass := fs.String("upstream-pass", "", "password for upstream SOCKS5 auth (optional)")
	logConns := fs.Bool("log-connections", false, "log accepts/closes with peer addresses")
	lq := fs.Bool("linkquality", false, "track link quality for outbound hops")
	lqInterval := fs.Duration("linkquality-interval", 5*time.Second, "interval for link quality updates")
	advertiseIP := fs.String("advertise-ip", "", "IP reported to clients for BIND/UDP")
	bindPorts := fs.String("bind-ports", "", "port range for BIND/UDP sockets (first-last)")
	fullCone := fs.Bool("udp-full-cone", false, "one public UDP endpoint per association")
	tcpIdle := fs.Duration("tcp-idle-timeout", 0, "close tunnels idle this long")
	_ = fs.Parse(args)
	return serverFlags{
		advertiseIP:  *advertiseIP,
		bindPorts:    *bindPorts,
		fullCone:     *fullCone,
		tcpIdle:      *tcpIdle,
		listen:       *listen,
		user:         *user,
		pass:         *pass,
		bindIP:       *bindIP,
		hs:           *hs,
		ka:           *ka,
		tlsCert:      *tlsCert,
		tlsKey:       *tlsKey,
		mtlsCA:       *mtlsCA,
		upstream:     *upstream,
		upstreamUser: *upUser,
		upstreamPass: *upPass,
		logConns:     *logConns,
		linkquality:  *lq,
		lqInterval:   *lqInterval,
	}
}

func serverOptionsFromConfig(cfg serverFlags) ([]server.Option, *linkquality.Tracker, error) {
	var opts []server.Option
	opts = append(opts, server.WithLogger(server.NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags))))
	opts = append(opts, server.WithConnectionLogging(cfg.logConns))
	if cfg.user != "" || cfg.pass != "" {
		opts = append(opts, server.WithCredential(auth.StaticCredentials{cfg.user: cfg.pass}))
	}
	if cfg.bindIP != "" {
		ip := net.ParseIP(cfg.bindIP)
		if ip == nil {
			return nil, nil, fmt.Errorf("invalid bind IP: %s", cfg.bindIP)
		}
		opts = append(opts, server.WithBindIP(ip))
	}
	if cfg.advertiseIP != "" {
		ip := net.ParseIP(cfg.advertiseIP)
		if ip == nil {
			return nil, nil, fmt.Errorf("invalid advertise IP: %s", cfg.advertiseIP)
		}
		opts = append(opts, server.WithAdvertiseIP(ip))
	}
	if cfg.bindPorts != "" {
		var first, last uint16
		if n, err := fmt.Sscanf(cfg.bindPorts, "%d-%d", &first, &last); n != 2 || err != nil || first == 0 || last < first {
			return nil, nil, fmt.Errorf("invalid bind port range: %s", cfg.bindPorts)
		}
		opts = append(opts, server.WithBindPorts(first, last))
	}
	opts = append(opts, server.WithUDPFullCone(cfg.fullCone), server.WithTCPIdleTimeout(cfg.tcpIdle))
	if d := parseDuration(cfg.hs); d > 0 {
		opts = append(opts, server.WithHandshakeTimeout(d))
	}
	if d := parseDuration(cfg.ka); d > 0 {
		opts = append(opts, server.WithTCPKeepAlive(d))
	}

	if cfg.upstream != "" {
		hop := client.Hop{Address: cfg.upstream}
		if cfg.upstreamUser != "" || cfg.upstreamPass != "" {
			hop.Creds = &client.Credentials{Username: cfg.upstreamUser, Password: cfg.upstreamPass}
		}
		upstream := &client.Dialer{Chain: []client.Hop{hop}}
		dial := func(ctx context.Context, network, addr string, req *handler.Request) (net.Conn, error) {
			if strings.HasPrefix(network, "udp") {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}
			return upstream.DialContext(ctx, network, addr)
		}
		opts = append(opts, server.WithDialAndRequest(dial))
	}

	var tracker *linkquality.Tracker
	if cfg.linkquality {
		meta := linkquality.Metadata{Kind: linkquality.EndpointTCP, Notes: "server outbound"}
		if cfg.upstream != "" {
			meta.Kind = linkquality.EndpointSOCKS5
			meta.RemoteAddr = cfg.upstream
			meta.Notes = "server upstream"
		}
		tracker = linkquality.NewTracker(meta)
		opts = append(opts, server.WithLinkQuality(tracker))
	}
	return opts, tracker, nil
}

func tlsConfigFromFlags(cfg serverFlags) (*tls.Config, error) {
	if cfg.tlsCert == "" && cfg.tlsKey == "" && cfg.mtlsCA == "" {
		return nil, nil
	}
	if cfg.tlsCert == "" || cfg.tlsKey == "" {
		return nil, errors.New("-tls-cert and -tls-key are required together")
	}
	cert, err := tls.LoadX509KeyPair(cfg.tlsCert, cfg.tlsKey)
	if err != nil {
		return nil, fmt.Errorf("load TLS cert/key: %w", err)
	}
	cfgTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
	if cfg.mtlsCA != "" {
		caPEM, err := os.ReadFile(cfg.mtlsCA)
		if err != nil {
			return nil, fmt.Errorf("read mTLS CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("parse mTLS CA failed")
		}
		cfgTLS.ClientAuth = tls.RequireAndVerifyClientCert
		cfgTLS.ClientCAs = pool
	}
	return cfgTLS, nil
}

func dialCmd(args []string) {
	fs := flag.NewFlagSet("dial", flag.ExitOnError)
	socks := fs.String("socks", "", "SOCKS server address (host:port)")
	dest := fs.String("dest", "", "final destination (host:port)")
	user := fs.String("user", "", "username for auth")
	pass := fs.String("pass", "", "password for auth")
	hs := fs.String("handshake-timeout", "", "handshake timeout (e.g. 5s)")
	ioTO := fs.String("io-timeout", "", "I/O timeout (e.g. 10s)")
	showLQ := fs.Bool("linkquality", false, "show live link quality metrics for this session")
	lqInterval := fs.Duration("linkquality-interval", 5*time.Second, "interval for link quality updates")
	stdio := fs.Bool("stdio", false, "pipe stdin/stdout")
	send := fs.String("send", "", "send string then print response")
	_ = fs.Parse(args)

	if *socks == "" || *dest == "" {
		_, _ = fmt.Fprintln(os.Stderr, "-socks and -dest are required")
		os.Exit(2)
	}
	opts := dialOptions{
		socks: *socks, dest: *dest, user: *user, pass: *pass,
		hs: *hs, ioTO: *ioTO, showLQ: *showLQ, lqInterval: *lqInterval,
		stdio: *stdio, send: *send,
	}
	if err := runDial(opts); err != nil {
		log.Fatal("dial failed")
	}
}

type dialOptions struct {
	socks, dest, user, pass string
	hs, ioTO                string
	showLQ                  bool
	lqInterval              time.Duration
	stdio                   bool
	send                    string
}

func runDial(opts dialOptions) error {
	// TCP to SOCKS server
	dialStart := time.Now()
	conn, err := net.DialTimeout("tcp", opts.socks, 10*time.Second)
	if err != nil {
		return fmt.Errorf("dial socks: %w", err)
	}

	var tracker *linkquality.Tracker
	if opts.showLQ {
		tracker = linkquality.NewTracker(linkquality.Metadata{RemoteAddr: opts.socks, Kind: linkquality.EndpointSOCKS5})
		tracker.RecordProbe(time.Since(dialStart), nil)
		conn = linkquality.WrapConn(conn, tracker)
	}
	defer func(conn net.Conn) {
		_ = conn.Close()
	}(conn)

	var copts []client.Option
	if d := parseDuration(opts.hs); d > 0 {
		copts = append(copts, client.WithHandshakeTimeout(d))
	}
	if d := parseDuration(opts.ioTO); d > 0 {
		copts = append(copts, client.WithIOTimeout(d))
	}
	cli := client.New(copts...)

	var creds *client.Credentials
	if opts.user != "" || opts.pass != "" {
		creds = &client.Credentials{Username: opts.user, Password: opts.pass}
	}
	ctx, cancel := ctxWithTimeout(opts.hs)
	hsStart := time.Now()
	_, err = cli.Handshake(ctx, conn, creds)
	cancel()
	if tracker != nil {
		tracker.RecordProbe(time.Since(hsStart), err)
	}
	if err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	dst, err := protocol.ParseAddrSpec(opts.dest)
	if err != nil {
		return fmt.Errorf("parse dest: %w", err)
	}
	ctx2, cancel2 := ctxWithTimeout(opts.ioTO)
	defer cancel2()
	connStart := time.Now()
	_, err = cli.Connect(ctx2, conn, dst)
	if tracker != nil {
		tracker.RecordProbe(time.Since(connStart), err)
	}
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}

	var stopMetrics chan struct{}
	if tracker != nil {
		stopMetrics = make(chan struct{})
		defer close(stopMetrics)
		go displayLinkQuality(tracker, opts.lqInterval, stopMetrics)
	}

	if opts.stdio {
		return pipeStdio(conn, os.Stdin, os.Stdout)
	}
	if opts.send != "" {
		return sendResponse(conn, os.Stdout, opts.send, parseDuration(opts.ioTO))
	}
	fmt.Println("connected (no stdio/send specified)")
	return nil
}

func sendResponse(conn net.Conn, output io.Writer, message string, timeout time.Duration) error {
	if timeout > 0 {
		if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
			return fmt.Errorf("set send deadline: %w", err)
		}
	}
	n, err := io.WriteString(conn, message)
	if err == nil && n != len(message) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}
	if timeout > 0 {
		if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return fmt.Errorf("set response deadline: %w", err)
		}
	}
	if _, err := io.Copy(output, conn); err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	return nil
}

func pipeStdio(conn net.Conn, input io.Reader, output io.Writer) error {
	writeDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, input)
		if err == nil {
			err = halfCloseWrite(conn)
		}
		writeDone <- err
	}()
	readDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(output, conn)
		readDone <- err
	}()
	select {
	case err := <-writeDone:
		if err != nil {
			return fmt.Errorf("write to connection: %w", err)
		}
		err = <-readDone
		if err != nil {
			return fmt.Errorf("read from connection: %w", err)
		}
	case err := <-readDone:
		if err != nil {
			return fmt.Errorf("read from connection: %w", err)
		}
		select {
		case err := <-writeDone:
			if err != nil {
				return fmt.Errorf("write to connection: %w", err)
			}
		default:
		}
	}
	return nil
}

func ctxWithTimeout(s string) (context.Context, context.CancelFunc) {
	if s == "" {
		return context.Background(), func() {}
	}
	d := parseDuration(s)
	if d <= 0 {
		return context.Background(), func() {}
	}
	return context.WithTimeout(context.Background(), d)
}

func halfCloseWrite(c net.Conn) error {
	type cw interface{ CloseWrite() error }
	if x, ok := c.(cw); ok {
		return x.CloseWrite()
	}
	return nil
}

func displayLinkQuality(tr *linkquality.Tracker, interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	printSnapshot(tr)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			printSnapshot(tr)
		case <-stop:
			return
		}
	}
}

func printSnapshot(tr *linkquality.Tracker) {
	info := tr.ConnectionInfo()
	jit := info.Jitter
	if jit == 0 {
		jit = info.RTT.StdDev
	}
	throughput := "-"
	if info.Throughput.Samples > 0 {
		throughput = fmt.Sprintf("%.1f KB/s (peak %.1f)", info.Throughput.AverageBps/1024, info.Throughput.MaxBps/1024)
	}
	uptime := fmt.Sprintf("%.1f%%", info.UptimeRatio*100)
	latency := "-"
	if info.RTT.Avg > 0 {
		latency = fmt.Sprintf("min/avg/max %s/%s/%s", info.RTT.Min, info.RTT.Avg, info.RTT.Max)
	}
	_, _ = fmt.Fprintf(os.Stderr, "[linkquality] score=%d | success=%d/%d | uptime=%s\n", info.Composite, info.Success, info.Probes, uptime)
	_, _ = fmt.Fprintf(os.Stderr, "[linkquality] latency: %s | jitter: %s | throughput: %s\n", latency, jit, throughput)
}
