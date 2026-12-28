package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

const (
	dohPath      = "/dns-query"
	dohMediaType = "application/dns-message"
)

// An empty address disables the dedicated HTTP listener. Require an explicit
// IP and numeric port so a typo cannot silently bind a wildcard address.
func parseDoHListen(raw string) (string, error) {
	address := strings.TrimSpace(raw)
	if address == "" {
		return "", nil
	}
	host, port, err := net.SplitHostPort(address)
	n, portErr := strconv.Atoi(port)
	ip := net.ParseIP(host)
	if err != nil || ip == nil || portErr != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("doh_listen must be an explicit IP and port (e.g. 127.0.0.1:8053), or empty to disable")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(n)), nil
}

// Share the DNS listener lifecycle (including pending bind retries and
// metrics), but keep the HTTP mux completely separate from the admin server.
type listenerServer interface {
	ActivateAndServe() error
	Shutdown() error
}

type dohListener struct {
	server   *http.Server
	listener net.Listener
}

func (a *App) newDoHServer(address string, freeBind bool) (*dohListener, error) {
	lc := listenerListenConfig(freeBind)
	ln, err := lc.Listen(a.context(), "tcp", address)
	if err != nil {
		return nil, err
	}
	return &dohListener{
		listener: ln,
		server: &http.Server{
			Addr:              address,
			Handler:           http.HandlerFunc(a.handleDoH),
			ReadHeaderTimeout: httpReadHeaderTimeout,
			ReadTimeout:       httpReadTimeout,
			WriteTimeout:      httpWriteTimeout,
			IdleTimeout:       httpIdleTimeout,
			// A maximum-sized DNS message expands to ~88 KiB in a GET URI.
			MaxHeaderBytes: 128 << 10,
			BaseContext: func(net.Listener) context.Context {
				return a.context()
			},
		},
	}, nil
}

func (s *dohListener) ActivateAndServe() error {
	err := s.server.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *dohListener) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	// Close the socket even if shutdown raced with the Serve goroutine.
	defer s.listener.Close()
	if err := s.server.Shutdown(ctx); err != nil {
		_ = s.server.Close()
		return err
	}
	return nil
}

func (a *App) handleDoH(w http.ResponseWriter, r *http.Request) {
	// Never let an intermediary satisfy a query without running DNS routing
	// policy. The daemon's own DNS cache is shared with UDP/TCP.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != dohPath {
		http.NotFound(w, r)
		return
	}

	var wire []byte
	switch r.Method {
	case http.MethodGet:
		maxEncoded := base64.RawURLEncoding.EncodedLen(dns.MaxMsgSize)
		if len(r.URL.RawQuery) > maxEncoded+len("dns=") {
			http.Error(w, "DNS query too large", http.StatusRequestURITooLong)
			return
		}
		values, err := url.ParseQuery(r.URL.RawQuery)
		encoded := values["dns"]
		if err != nil || len(encoded) != 1 || encoded[0] == "" ||
			strings.ContainsAny(encoded[0], "\r\n=") {
			http.Error(w, "expected one unpadded base64url dns parameter", http.StatusBadRequest)
			return
		}
		wire, err = base64.RawURLEncoding.Strict().DecodeString(encoded[0])
		if err != nil {
			http.Error(w, "invalid base64url DNS query", http.StatusBadRequest)
			return
		}
	case http.MethodPost:
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != dohMediaType {
			http.Error(w, "expected "+dohMediaType, http.StatusUnsupportedMediaType)
			return
		}
		if r.ContentLength > dns.MaxMsgSize {
			http.Error(w, "DNS query too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, dns.MaxMsgSize)
		wire, err = io.ReadAll(r.Body)
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "DNS query too large", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "invalid DNS request body", http.StatusBadRequest)
			}
			return
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	req := new(dns.Msg)
	if len(wire) > dns.MaxMsgSize || req.Unpack(wire) != nil || req.Response {
		http.Error(w, "invalid DNS query", http.StatusBadRequest)
		return
	}
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	writer := &dohResponseWriter{w: w, local: local, remote: dohPeerAddr(r.RemoteAddr)}
	// The server is a recursive DNS proxy, not a zone update or transfer
	// endpoint. Do not pass non-query opcodes to an upstream.
	header := dns.Header{
		Id: req.Id, Bits: binary.BigEndian.Uint16(wire[2:4]),
		Qdcount: binary.BigEndian.Uint16(wire[4:6]),
		Ancount: binary.BigEndian.Uint16(wire[6:8]),
		Nscount: binary.BigEndian.Uint16(wire[8:10]),
		Arcount: binary.BigEndian.Uint16(wire[10:12]),
	}
	if req.Opcode != dns.OpcodeQuery ||
		(len(req.Question) == 1 && (req.Question[0].Qtype == dns.TypeAXFR || req.Question[0].Qtype == dns.TypeIXFR)) {
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeNotImplemented)
		_ = writer.WriteMsg(resp)
	} else if dns.DefaultMsgAcceptFunc(header) != dns.MsgAccept {
		respondFORMERR(writer, req)
	} else {
		if cfg := a.getConfig(); cfg != nil {
			writer.flush = cfg.ReplyBeforeRoute
		}
		a.handleDNS(writer, req)
	}
	if !writer.written {
		http.Error(w, "could not encode DNS response", http.StatusInternalServerError)
	}
}

// Adapt the common DNS handler to a single binary HTTP response. This is a
// stream transport, so writeOwnedDNSResponse must not apply UDP truncation.
type dohResponseWriter struct {
	w       http.ResponseWriter
	local   net.Addr
	remote  net.Addr
	written bool
	flush   bool
}

var _ dns.ResponseWriter = (*dohResponseWriter)(nil)

// Use the immediate peer, not an untrusted forwarded HTTP header.
type dohPeerAddr string

func (a dohPeerAddr) Network() string { return "tcp" }
func (a dohPeerAddr) String() string  { return string(a) }

func (w *dohResponseWriter) LocalAddr() net.Addr  { return w.local }
func (w *dohResponseWriter) RemoteAddr() net.Addr { return w.remote }
func (*dohResponseWriter) Close() error           { return nil }
func (*dohResponseWriter) TsigStatus() error      { return nil }
func (*dohResponseWriter) TsigTimersOnly(bool)    {}
func (*dohResponseWriter) Hijack()                {}

func (w *dohResponseWriter) WriteMsg(msg *dns.Msg) error {
	wire, err := msg.Pack()
	if err != nil {
		return err
	}
	_, err = w.Write(wire)
	return err
}

func (w *dohResponseWriter) Write(wire []byte) (int, error) {
	if w.written {
		return 0, errors.New("DNS response already written")
	}
	if len(wire) > dns.MaxMsgSize {
		return 0, errors.New("DNS response too large")
	}
	w.w.Header().Set("Content-Type", dohMediaType)
	w.w.Header().Set("Content-Length", strconv.Itoa(len(wire)))
	w.written = true
	n, err := w.w.Write(wire)
	if err == nil && w.flush {
		// In reply-before-route mode send the response before the shared
		// handler enters asynchronous route scheduling.
		if f, ok := w.w.(http.Flusher); ok {
			f.Flush()
		}
	}
	return n, err
}
