package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"awg-panel/internal/config"
	"awg-panel/internal/httpapi"
	"awg-panel/internal/model"
	"awg-panel/internal/network"
	"awg-panel/internal/service"
	"awg-panel/internal/store"
)

const socket = "/run/awg-panel/admin.sock"

func main() {
	if err := run(); err != nil {
		slog.Error("Panel stopped", "error", err)
		os.Exit(1)
	}
}
func localRequest(path string, print bool) error {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer transport.CloseIdleConnections()
	c := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	resp, err := c.Get("http://localhost" + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("local check failed: HTTP %d", resp.StatusCode)
	}
	if print {
		_, err = io.Copy(os.Stdout, resp.Body)
	}
	return err
}
func run() error {
	health := flag.Bool("healthcheck", false, "Check the local daemon and firewall")
	bootstrap := flag.Bool("bootstrap", false, "Print the first enabled home configuration and link")
	addresses := flag.Bool("set-addresses", false, "Offline recovery: stop the panel, then read vpnHost/panelOrigin JSON from stdin and save to AWG_DATA_DIR")
	resetTOTP := flag.String("reset-totp", "", "Offline recovery: stop the panel, then disable TOTP for this login; password and VPN are unchanged")
	checkState := flag.Bool("check-state", false, "Read-only database compatibility check before installation")
	resetPassword := flag.Bool("reset-admin-password", false, "Offline superadministrator password recovery from stdin, preserving TOTP")
	initialize := flag.Bool("initialize", false, "Initialize the database and exit without starting the panel")
	flag.Parse()
	if *resetPassword {
		dir := os.Getenv("AWG_DATA_DIR")
		if dir == "" {
			dir = "/data"
		}
		if err := store.CheckCompatibilityWithKey(dir, os.Getenv("AWG_TOTP_KEY_FILE")); err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 259))
		if err != nil {
			return err
		}
		defer clear(raw)
		password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if strings.ContainsAny(password, "\r\n") {
			return errors.New("expected one password line")
		}
		st, err := store.OpenExisting(dir)
		if err != nil {
			return err
		}
		defer st.Close()
		return st.RecoverAdminPassword(password)
	}
	if *checkState {
		dir := os.Getenv("AWG_DATA_DIR")
		if dir == "" {
			dir = "/data"
		}
		return store.CheckCompatibilityWithKey(dir, os.Getenv("AWG_TOTP_KEY_FILE"))
	}
	if *resetTOTP != "" {
		dir := os.Getenv("AWG_DATA_DIR")
		if dir == "" {
			dir = "/data"
		}
		st, err := store.OpenExisting(dir)
		if err != nil {
			return err
		}
		defer st.Close()
		if err = st.ResetMFA(*resetTOTP); err != nil {
			return err
		}
		fmt.Println("TOTP disabled. Restart the panel, sign in and enroll a new authenticator.")
		return nil
	}
	if *addresses {
		dir := os.Getenv("AWG_DATA_DIR")
		if dir == "" {
			dir = "/data"
		}
		return setAddresses(os.Stdin, dir)
	}
	if *health {
		return localRequest("/health", false)
	}
	if *bootstrap {
		return localRequest("/bootstrap", true)
	}
	c, err := config.Load()
	if err != nil {
		return err
	}
	os.Unsetenv("AWG_PASSWORD")
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	requireExisting := !*initialize
	open := store.OpenExisting
	if *initialize {
		open = store.Open
	}
	st, err := open(c.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	initialized, err := st.Initialized()
	if err != nil {
		return err
	}
	if requireExisting && !initialized {
		return errors.New("existing initialized database required")
	}
	var state model.State
	var n *network.Network
	if initialized {
		state, err = st.Load()
		if err != nil {
			return err
		}
		c.Host = state.Addresses.VPNHost
		c.PublicOrigin = state.Addresses.PanelOrigin
	}
	n, err = network.Detect(ctx, c)
	if err != nil {
		return err
	}
	if !initialized {
		password, e := c.BootstrapPassword()
		if e != nil {
			return e
		}
		if err = st.Initialize(password, n.IPv6, model.Addresses{Revision: 1, VPNHost: c.Host, PanelOrigin: c.PublicOrigin}); err != nil {
			return err
		}
		state, err = st.Load()
		if err != nil {
			return err
		}
	}
	if err = st.ConfigureMFAKey(c.TOTPKeyFile); err != nil {
		return err
	}
	if *initialize {
		return nil
	}
	c.Password = ""
	slog.Info("Network detected", "wan4", n.WAN4, "ipv6", n.IPv6)
	if c.IPv6Mode != "disabled" && !n.IPv6 {
		slog.Info("No routed IPv6 address found; using IPv4-only mode")
	}
	child := exec.Command("amneziawg-go", "-f", network.Interface)
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr
	child.Env = append(os.Environ(), "LOG_LEVEL=error")
	if err = child.Start(); err != nil {
		return err
	}
	childDone := make(chan error, 1)
	go func() { childDone <- child.Wait(); close(childDone) }()
	defer func() {
		_ = child.Process.Signal(syscall.SIGTERM)
		select {
		case <-childDone:
		case <-time.After(3 * time.Second):
			_ = child.Process.Kill()
		}
	}()
	defer func() {
		stop, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = n.Down(stop)
	}()
	s, err := service.New(st, n, c)
	if err != nil {
		return err
	}
	s.InitializeApplicationStatus()
	if err = n.WaitInterface(ctx); err != nil {
		s.ApplicationFailed()
		return err
	}
	if err = n.Configure(ctx, state); err != nil {
		s.ApplicationFailed()
		return err
	}
	s.ApplicationApplied()
	if err = s.LoadObservations(); err != nil {
		return err
	}
	api, err := httpapi.New(s)
	if err != nil {
		return err
	}
	defer api.Close()
	c.Password, n.Config.Password = "", ""
	go s.Watch(ctx)
	go s.Observe(ctx)
	defer cancel()
	errorsCh := make(chan error, 8)
	var servers []*http.Server
	defer func() {
		for _, server := range servers {
			_ = server.Close()
		}
	}()
	listen := func(networkName, address string, handler http.Handler) error {
		listener, e := net.Listen(networkName, address)
		if e != nil {
			return e
		}
		server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
		servers = append(servers, server)
		go func() {
			if e := server.Serve(listener); e != nil && !errors.Is(e, http.ErrServerClosed) {
				errorsCh <- e
			}
		}()
		return nil
	}
	internal := net.JoinHostPort("10.8.0.1", strconv.Itoa(c.PanelPort))
	wildcard := net.JoinHostPort("0.0.0.0", strconv.Itoa(c.PanelPort))
	if c.ExternalBind != wildcard {
		if err = listen("tcp4", internal, api); err != nil {
			return err
		}
	}
	if c.ExternalBind != "" {
		if err = listen("tcp4", c.ExternalBind, api); err != nil {
			return err
		}
	}
	if n.IPv6 {
		if err = listen("tcp6", net.JoinHostPort("fd42:8::1", strconv.Itoa(c.PanelPort)), api); err != nil {
			return err
		}
	}
	_ = os.Remove(socket)
	local := http.NewServeMux()
	local.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if e := s.Healthy(r.Context()); e != nil {
			http.Error(w, "Service is not healthy", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	local.HandleFunc("GET /bootstrap", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		device, err := s.BootstrapProfile()
		if err != nil {
			var failure *service.Failure
			if errors.As(err, &failure) && failure.Kind == service.NotFound {
				http.Error(w, "No exportable home device is available", http.StatusNotFound)
			} else {
				http.Error(w, "Cannot prepare bootstrap profile", http.StatusInternalServerError)
			}
			return
		}
		_, _ = fmt.Fprintf(w, "First home device: %s\n\n%s\n%s\n", device.Name, device.Config, device.Link)
	})
	if err = listen("unix", socket, local); err != nil {
		return err
	}
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	slog.Info("Panel ready", "internal", internal, "external", c.ExternalBind)
	select {
	case <-ctx.Done():
	case err = <-errorsCh:
		return err
	case err = <-s.Failures():
		return err
	case err = <-childDone:
		if err == nil {
			err = fmt.Errorf("AWG process exited")
		}
		return err
	}
	stop, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopCancel()
	for _, server := range servers {
		_ = server.Shutdown(stop)
	}
	return nil
}
