package handshake

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"fmt"
	"math/rand/v2"

	utls "github.com/refraction-networking/utls"

	"github.com/quic-go/quic-go/quicvarint"
)

// ClientHelloSpec is the shape of a client's TLS ClientHello that the uTLS-backed
// client handshake reproduces. It is an alias for the uTLS type so callers build
// it with the uTLS extension and GREASE primitives, while the public quic package
// can re-export it without exposing the import path.
type ClientHelloSpec = utls.ClientHelloSpec

// utlsClientConn adapts a uTLS *UQUICConn to the qConn interface that cryptoSetup
// drives. cryptoSetup stays entirely on crypto/tls types; this adapter is the only
// place uTLS and crypto/tls meet, translating events, levels and the connection
// state across the two (identical, fork-related) type sets.
type utlsClientConn struct {
	u *utls.UQUICConn
}

var _ qConn = (*utlsClientConn)(nil)

// newUTLSClientConn builds a uTLS QUIC client whose ClientHello follows spec (the
// TLS half, from the mimicry template) but whose quic_transport_parameters carry
// quic-go's own transport parameters verbatim, so the connection stays functional.
// ourTP is cs.ourParams.Marshal(PerspectiveClient). The ALPN and transport
// parameter extensions are replaced where the spec placed them, so the spec's
// extension order is kept; they are appended only if the spec lacks them.
func newUTLSClientConn(conf *stdtls.Config, ourTP []byte, getSpec func() (*ClientHelloSpec, error)) (*utlsClientConn, error) {
	// crypto/tls hooks typed on its own ConnectionState or client certificates
	// cannot be carried across to uTLS; refuse rather than drop them silently.
	if conf.VerifyConnection != nil || conf.GetClientCertificate != nil || len(conf.Certificates) > 0 {
		return nil, errors.New("VerifyConnection and client certificates are not supported with a ClientHello spec")
	}
	spec, err := getSpec()
	if err != nil {
		return nil, fmt.Errorf("building ClientHello spec: %w", err)
	}
	if spec == nil {
		return nil, errors.New("nil ClientHello spec")
	}

	// QUIC mandates TLS 1.3 as the record-layer floor; a parrot cloned from a TCP
	// profile would otherwise offer 1.0 and fail the stdlib QUIC server.
	spec.TLSVersMin = utls.VersionTLS13
	spec.TLSVersMax = utls.VersionTLS13

	tpExt, err := transportParamsExtension(ourTP)
	if err != nil {
		return nil, err
	}
	// The ALPN that is actually negotiated must match what quic-go asked for
	// (h3 for a WebTransport/HTTP3 carrier); never the browser's h2/http1.1.
	alpn := conf.NextProtos
	haveALPN, haveTP := false, false
	kept := spec.Extensions[:0]
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ALPNExtension:
			e.AlpnProtocols = alpn
			haveALPN = true
		case *utls.SupportedVersionsExtension:
			e.Versions = []uint16{utls.GREASE_PLACEHOLDER, utls.VersionTLS13}
		case *utls.QUICTransportParametersExtension:
			// quic-go's real parameters, not the template's values.
			ext = tpExt
			haveTP = true
		case *utls.SupportedPointsExtension,
			*utls.RenegotiationInfoExtension,
			*utls.ExtendedMasterSecretExtension,
			*utls.SessionTicketExtension:
			// TLS 1.2-only extensions. QUIC mandates TLS 1.3, so they are dropped
			// from any spec here, whatever profile it was cloned from, rather than
			// each spec builder having to remember to.
			continue
		}
		kept = append(kept, ext)
	}
	spec.Extensions = kept
	if !haveALPN && len(alpn) > 0 {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{AlpnProtocols: alpn})
	}
	if !haveTP {
		spec.Extensions = append(spec.Extensions, tpExt)
	}

	ucfg := &utls.Config{
		ServerName:         conf.ServerName,
		NextProtos:         conf.NextProtos,
		InsecureSkipVerify: conf.InsecureSkipVerify,
		RootCAs:            conf.RootCAs,
		// Same signature in both packages, so a pinning hook carries over as is.
		VerifyPeerCertificate: conf.VerifyPeerCertificate,
		Time:                  conf.Time,
		Rand:                  conf.Rand,
		KeyLogWriter:          conf.KeyLogWriter,
		MinVersion:            utls.VersionTLS13,
		MaxVersion:            utls.VersionTLS13,
	}
	u := utls.UQUICClient(&utls.QUICConfig{TLSConfig: ucfg}, utls.HelloCustom)
	if err := u.ApplyPreset(spec); err != nil {
		return nil, fmt.Errorf("applying ClientHello spec: %w", err)
	}
	return &utlsClientConn{u: u}, nil
}

// transportParamsExtension re-wraps quic-go's already-marshalled transport
// parameters as a uTLS extension that re-emits the exact same bytes: it splits the
// blob into its (id, value) parameters and carries each as an opaque parameter, so
// no value is re-encoded and nothing drifts from what quic-go would have sent.
func transportParamsExtension(tp []byte) (*utls.QUICTransportParametersExtension, error) {
	var params utls.TransportParameters
	for len(tp) > 0 {
		id, n, err := quicvarint.Parse(tp)
		if err != nil {
			return nil, fmt.Errorf("transport parameters: reading id: %w", err)
		}
		tp = tp[n:]
		l, n, err := quicvarint.Parse(tp)
		if err != nil {
			return nil, fmt.Errorf("transport parameters: reading length: %w", err)
		}
		tp = tp[n:]
		if uint64(len(tp)) < l {
			return nil, errors.New("transport parameters: truncated value")
		}
		// ourTP is freshly marshalled and owned by this handshake, so the value can
		// alias it.
		params = append(params, &utls.FakeQUICTransportParameter{Id: id, Val: tp[:l:l]})
		tp = tp[l:]
	}
	// Chrome orders its transport parameters differently on every connection.
	// QUIC treats the order as insignificant, so shuffling matches that behaviour
	// without changing the parameters our server receives.
	rand.Shuffle(len(params), func(i, j int) { params[i], params[j] = params[j], params[i] })
	return &utls.QUICTransportParametersExtension{TransportParameters: params}, nil
}

func (c *utlsClientConn) Start(ctx context.Context) error { return c.u.Start(ctx) }
func (c *utlsClientConn) Close() error                    { return c.u.Close() }
func (c *utlsClientConn) SetTransportParameters(p []byte) { c.u.SetTransportParameters(p) }

// StoreSession is never reached: the uTLS client emits no session events (no
// session cache, EnableSessionEvents off).
func (c *utlsClientConn) StoreSession(*stdtls.SessionState) error { return nil }

func (c *utlsClientConn) HandleData(level stdtls.QUICEncryptionLevel, data []byte) error {
	return c.u.HandleData(utls.QUICEncryptionLevel(level), data)
}

func (c *utlsClientConn) SendSessionTicket(o stdtls.QUICSessionTicketOptions) error {
	return c.u.SendSessionTicket(utls.QUICSessionTicketOptions{EarlyData: o.EarlyData, Extra: o.Extra})
}

func (c *utlsClientConn) ConnectionState() stdtls.ConnectionState {
	us := c.u.ConnectionState()
	return stdtls.ConnectionState{
		Version:            us.Version,
		HandshakeComplete:  us.HandshakeComplete,
		DidResume:          us.DidResume,
		CipherSuite:        us.CipherSuite,
		NegotiatedProtocol: us.NegotiatedProtocol,
		ServerName:         us.ServerName,
		PeerCertificates:   us.PeerCertificates,
		VerifiedChains:     us.VerifiedChains,
	}
}

func (c *utlsClientConn) NextEvent() stdtls.QUICEvent {
	ev := c.u.NextEvent()
	out := stdtls.QUICEvent{
		Data:  ev.Data,
		Level: stdtls.QUICEncryptionLevel(ev.Level),
		Suite: ev.Suite,
	}
	switch ev.Kind {
	case utls.QUICNoEvent:
		out.Kind = stdtls.QUICNoEvent
	case utls.QUICSetReadSecret:
		out.Kind = stdtls.QUICSetReadSecret
	case utls.QUICSetWriteSecret:
		out.Kind = stdtls.QUICSetWriteSecret
	case utls.QUICWriteData:
		out.Kind = stdtls.QUICWriteData
	case utls.QUICTransportParameters:
		out.Kind = stdtls.QUICTransportParameters
	case utls.QUICTransportParametersRequired:
		out.Kind = stdtls.QUICTransportParametersRequired
	case utls.QUICRejectedEarlyData:
		out.Kind = stdtls.QUICRejectedEarlyData
	case utls.QUICHandshakeDone:
		out.Kind = stdtls.QUICHandshakeDone
	default:
		// QUICStoreSession / QUICResumeSession: no session resumption on the mimic
		// path. Skip the event; reporting QUICNoEvent instead would end the
		// caller's drain loop with later events still queued.
		return c.NextEvent()
	}
	return out
}

// errConn is a client conn whose ClientHello spec could not be applied: the
// handshake fails with err instead of falling back to the Go standard library
// hello, which is exactly the fingerprint a spec is there to avoid.
type errConn struct{ err error }

var _ qConn = errConn{}

func (e errConn) Start(context.Context) error                             { return e.err }
func (e errConn) NextEvent() stdtls.QUICEvent                             { return stdtls.QUICEvent{Kind: stdtls.QUICNoEvent} }
func (e errConn) HandleData(stdtls.QUICEncryptionLevel, []byte) error     { return e.err }
func (e errConn) SendSessionTicket(stdtls.QUICSessionTicketOptions) error { return e.err }
func (e errConn) StoreSession(*stdtls.SessionState) error                 { return e.err }
func (e errConn) ConnectionState() stdtls.ConnectionState                 { return stdtls.ConnectionState{} }
func (e errConn) SetTransportParameters([]byte)                           {}
func (e errConn) Close() error                                            { return nil }

// newSpecClientConn is the client conn for a ClientHello spec: the uTLS conn,
// or an errConn that fails the handshake if the spec cannot be applied.
func newSpecClientConn(conf *stdtls.Config, ourTP []byte, getSpec func() (*ClientHelloSpec, error)) qConn {
	uc, err := newUTLSClientConn(conf, ourTP, getSpec)
	if err != nil {
		return errConn{fmt.Errorf("uTLS ClientHello: %w", err)}
	}
	return uc
}
