package controllers

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// transportFailureText is what the UpToDate condition says when the request to a source fails.
const transportFailureText = "Failed to get CIDRs from http source: the request failed (the details are in the controller log)"

// rawServer accepts connections on 127.0.0.1 and writes reply to each, over TLS when tlsConfig is
// set. It stands for any service a CIDRs object can point at, HTTP or not.
//
// It reads the request before it replies. Go's client fails with readLoopPeekFailLocked, without
// the reply, when bytes arrive before it has written its request; and closing a connection with
// the request still unread can reset it before the client reads the reply. Either made the tests
// below fail about once in a thousand runs.
func rawServer(t *testing.T, tlsConfig *tls.Config, reply string) string {
	t.Helper()
	var ln net.Listener
	var err error
	if tlsConfig != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsConfig)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if tlsConn, ok := conn.(*tls.Conn); ok {
				_ = tlsConn.Handshake()
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = http.ReadRequest(bufio.NewReader(conn))
			_, _ = conn.Write([]byte(reply))
			_ = conn.Close()
		}
	}()
	return ln.Addr().String()
}

// TestTransportErrorDoesNotShowWhatThePeerSent verifies that a failed request doesn't put Go's
// error into the condition: it quotes what the peer sent (the first line of a service that isn't
// HTTP, a malformed header, the names of a certificate). The condition is readable by whoever can
// read the object, so a CIDRs object could otherwise read any service the controller can reach.
// The log has the details, with the source named.
func TestTransportErrorDoesNotShowWhatThePeerSent(t *testing.T) {
	const marker = "peer-secret-123"
	trusted := newSourceServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certs := &tls.Config{Certificates: trusted.TLS.Certificates}

	cases := map[string]struct {
		uri  func() string
		opts CIDRSourceOptions
		// inLog is a part of Go's error that only the log may show.
		inLog string
	}{
		"a service that isn't HTTP, over plain http": {
			uri:   func() string { return "http://" + rawServer(t, nil, "SSH-2.0-OpenSSH_9.6 "+marker+"\r\n") + "/" },
			opts:  CIDRSourceOptions{AllowInsecureHTTP: true},
			inLog: marker,
		},
		"a malformed header after the TLS handshake": {
			uri: func() string {
				return "https://" + rawServer(t, certs, "HTTP/1.1 200 OK\r\nbroken "+marker+"\r\n\r\n") + "/"
			},
			inLog: marker,
		},
		"a certificate for other names": {
			uri: func() string {
				_, port, err := net.SplitHostPort(rawServer(t, certs, ""))
				require.NoError(t, err)
				return "https://localhost:" + port + "/" // the certificate is for example.com and 127.0.0.1
			},
			inLog: "example.com",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			cidrs := reconcileFromServer(t, tc.uri(), ipamv1alpha1.Processing{}, tc.opts)

			requireFailedKeepingLastGood(t, cidrs, transportFailureText)
			msg := cidrs.Status.Conditions[0].Message
			assert.NotContains(t, msg, tc.inLog)

			assert.Contains(t, logs.String(), "the request to the CIDR source failed")
			assert.Contains(t, logs.String(), tc.inLog, "the log has Go's error")
			assert.Contains(t, logs.String(), `"cidrs":"my-net"`, "and names the source")
		})
	}
}

// TestTransportErrorNamesOurOwnRefusals verifies the texts that stay: which access control refused
// the request, so the author knows to ask the admin. Not the address a host resolved to, nor where
// a redirect pointed: those come from DNS and the response.
func TestTransportErrorNamesOurOwnRefusals(t *testing.T) {
	t.Run("the destination guard", func(t *testing.T) {
		server := newSourceServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		_, port, err := net.SplitHostPort(server.Listener.Addr().String())
		require.NoError(t, err)

		cidrs := reconcileWithGuards(t, "https://localhost:"+port+"/", ipamv1alpha1.Processing{}, CIDRSourceOptions{})

		requireFailedKeepingLastGood(t, cidrs, "the request was refused: destination address not allowed (the details are in the controller log)")
		assert.NotContains(t, cidrs.Status.Conditions[0].Message, "127.0.0.1", "not the address localhost resolved to")
	})

	t.Run("a redirect to another origin", func(t *testing.T) {
		server, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example.com/secret-path", http.StatusFound)
		})

		cidrs := reconcileFromServer(t, server.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{Allowlist: []string{server.URL}})

		requireFailedKeepingLastGood(t, cidrs, "the request was refused: source not in allowlist (the details are in the controller log)")
		assert.NotContains(t, cidrs.Status.Conditions[0].Message, "elsewhere.example.com")
		assert.NotContains(t, cidrs.Status.Conditions[0].Message, "secret-path")
	})
}
