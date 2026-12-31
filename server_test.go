package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"

	"github.com/things-go/go-socks5/statute"
)

func TestSOCKS5_Connect(t *testing.T) {
	t.Run("connect", func(t *testing.T) {
		// Create a local listener
		l, err := net.Listen("tcp", "127.0.0.1:0") // nolint: noctx
		require.NoError(t, err)

		go func() {
			conn, err := l.Accept()
			require.NoError(t, err)
			defer conn.Close() // nolint: errcheck

			buf := make([]byte, 4)
			_, err = io.ReadAtLeast(conn, buf, 4)
			require.NoError(t, err)
			assert.Equal(t, []byte("ping"), buf)

			conn.Write([]byte("pong")) //nolint: errcheck
		}()
		lAddr := l.Addr().(*net.TCPAddr)

		// Create a socks server with UserPass auth.
		cator := UserPassAuthenticator{StaticCredentials{"foo": "bar"}}
		srv := NewServer(
			WithAuthMethods([]Authenticator{cator}),
			WithLogger(NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags))),
			WithDialAndRequest(func(ctx context.Context, network, addr string, request *Request) (net.Conn, error) {
				require.Equal(t, network, "tcp")
				require.Equal(t, addr, lAddr.String())
				return net.Dial(network, addr) // nolint: noctx
			}),
		)

		// Start listening
		go func() {
			err := srv.ListenAndServe("tcp", "127.0.0.1:12365")
			require.NoError(t, err)
		}()
		time.Sleep(10 * time.Millisecond)

		// Get a local conn
		conn, err := net.Dial("tcp", "127.0.0.1:12365") // nolint: noctx
		require.NoError(t, err)

		// Connect, auth and connec to local
		req := bytes.NewBuffer(
			[]byte{
				statute.VersionSocks5, 2, statute.MethodNoAuth, statute.MethodUserPassAuth, // methods
				statute.UserPassAuthVersion, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r', // userpass auth
			})
		reqHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.CommandConnect,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       net.ParseIP("127.0.0.1"),
				Port:     lAddr.Port,
				AddrType: statute.ATYPIPv4,
			},
		}
		req.Write(reqHead.Bytes())
		// Send a ping
		req.WriteString("ping")

		// Send all the bytes
		conn.Write(req.Bytes()) //nolint: errcheck

		// Verify response
		expected := []byte{
			statute.VersionSocks5, statute.MethodUserPassAuth, // response use UserPass auth
			statute.UserPassAuthVersion, statute.AuthSuccess, // response auth success
		}
		rspHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.RepSuccess,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       net.ParseIP("127.0.0.1"),
				Port:     0,
				AddrType: statute.ATYPIPv4,
			},
		}
		expected = append(expected, rspHead.Bytes()...)
		expected = append(expected, []byte("pong")...)

		out := make([]byte, len(expected))
		conn.SetDeadline(time.Now().Add(time.Second)) //nolint: errcheck
		_, err = io.ReadFull(conn, out)
		conn.SetDeadline(time.Time{}) //nolint: errcheck
		require.NoError(t, err)
		// Ignore the port
		out[12] = 0
		out[13] = 0
		assert.Equal(t, expected, out)
	})

	t.Run("connect/customerHandler", func(t *testing.T) {
		// Create a local listener
		l, err := net.Listen("tcp", "127.0.0.1:0") // nolint: noctx
		require.NoError(t, err)

		go func() {
			conn, err := l.Accept()
			require.NoError(t, err)
			defer conn.Close() // nolint: errcheck

			buf := make([]byte, 4)
			_, err = io.ReadAtLeast(conn, buf, 4)
			require.NoError(t, err)
			assert.Equal(t, []byte("ping"), buf)

			conn.Write([]byte("pong")) //nolint: errcheck
		}()
		lAddr := l.Addr().(*net.TCPAddr)

		// Create a socks server with UserPass auth.
		cator := UserPassAuthenticator{StaticCredentials{"foo": "bar"}}
		srv := NewServer(
			WithAuthMethods([]Authenticator{cator}),
			WithLogger(NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags))),
			WithDialAndRequest(func(ctx context.Context, network, addr string, request *Request) (net.Conn, error) {
				require.Equal(t, network, "tcp")
				require.Equal(t, addr, lAddr.String())
				return net.Dial(network, addr) // nolint: noctx
			}),
			WithConnectHandle(func(ctx context.Context, writer io.Writer, request *Request) error {
				rsp := statute.Reply{
					Version:  statute.VersionSocks5,
					Response: 0x00,
					BndAddr: statute.AddrSpec{
						FQDN:     "",
						IP:       net.ParseIP("127.0.0.1"),
						Port:     0,
						AddrType: statute.ATYPIPv4,
					},
				}
				_, err := writer.Write(rsp.Bytes())
				writer.Write([]byte("gotcha!")) // nolint: errcheck
				if w, ok := writer.(closeWriter); ok {
					w.CloseWrite() // nolint: errcheck
				}
				return err
			}),
		)

		// Start listening
		go func() {
			err := srv.ListenAndServe("tcp", "127.0.0.1:12369")
			require.NoError(t, err)
		}()
		time.Sleep(10 * time.Millisecond)

		// Get a local conn
		conn, err := net.Dial("tcp", "127.0.0.1:12369") // nolint: noctx
		require.NoError(t, err)

		// Connect, auth and connec to local
		req := bytes.NewBuffer(
			[]byte{
				statute.VersionSocks5, 2, statute.MethodNoAuth, statute.MethodUserPassAuth, // methods
				statute.UserPassAuthVersion, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r', // userpass auth
			})
		reqHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.CommandConnect,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       net.ParseIP("127.0.0.1"),
				Port:     lAddr.Port,
				AddrType: statute.ATYPIPv4,
			},
		}
		req.Write(reqHead.Bytes())
		// Send a ping
		req.WriteString("ping")

		// Send all the bytes
		conn.Write(req.Bytes()) //nolint: errcheck

		// Verify response
		expected := []byte{
			statute.VersionSocks5, statute.MethodUserPassAuth, // response use UserPass auth
			statute.UserPassAuthVersion, statute.AuthSuccess, // response auth success
		}
		rspHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.RepSuccess,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       net.ParseIP("127.0.0.1"),
				Port:     0,
				AddrType: statute.ATYPIPv4,
			},
		}
		expected = append(expected, rspHead.Bytes()...)
		expected = append(expected, []byte("gotcha!")...)

		out := make([]byte, len(expected))
		conn.SetDeadline(time.Now().Add(time.Second)) //nolint: errcheck
		_, err = io.ReadFull(conn, out)
		conn.SetDeadline(time.Time{}) //nolint: errcheck
		require.NoError(t, err)
		// Ignore the port
		out[12] = 0
		out[13] = 0
		assert.Equal(t, expected, out)
	})

	t.Run("connect/withMiddleware", func(t *testing.T) {
		var middlewareCalled bool

		// Create a local listener
		l, err := net.Listen("tcp", "127.0.0.1:0") // nolint: noctx
		require.NoError(t, err)

		go func() {
			conn, err := l.Accept()
			require.NoError(t, err)
			defer conn.Close() // nolint: errcheck

			buf := make([]byte, 4)
			_, err = io.ReadAtLeast(conn, buf, 4)
			require.NoError(t, err)
			assert.Equal(t, []byte("ping"), buf)

			conn.Write([]byte("pong")) //nolint: errcheck
		}()
		lAddr := l.Addr().(*net.TCPAddr)

		// Create a socks server with UserPass auth.
		cator := UserPassAuthenticator{StaticCredentials{"foo": "bar"}}
		srv := NewServer(
			WithAuthMethods([]Authenticator{cator}),
			WithLogger(NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags))),
			WithDialAndRequest(func(ctx context.Context, network, addr string, request *Request) (net.Conn, error) {
				require.Equal(t, network, "tcp")
				require.Equal(t, addr, lAddr.String())
				return net.Dial(network, addr) // nolint: noctx
			}),
			WithConnectMiddleware(func(ctx context.Context, writer io.Writer, request *Request) error {
				middlewareCalled = true
				require.Equal(t, request.LocalAddr.String(), `127.0.0.1:12366`)
				return nil
			}),
		)

		// Start listening
		go func() {
			err := srv.ListenAndServe("tcp", "127.0.0.1:12366")
			require.NoError(t, err)
		}()
		time.Sleep(10 * time.Millisecond)

		// Get a local conn
		conn, err := net.Dial("tcp", "127.0.0.1:12366") // nolint: noctx
		require.NoError(t, err)

		// Connect, auth and connec to local
		req := bytes.NewBuffer(
			[]byte{
				statute.VersionSocks5, 2, statute.MethodNoAuth, statute.MethodUserPassAuth, // methods
				statute.UserPassAuthVersion, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r', // userpass auth
			})
		reqHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.CommandConnect,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       net.ParseIP("127.0.0.1"),
				Port:     lAddr.Port,
				AddrType: statute.ATYPIPv4,
			},
		}
		req.Write(reqHead.Bytes())
		// Send a ping
		req.WriteString("ping")

		// Send all the bytes
		conn.Write(req.Bytes()) //nolint: errcheck

		// Verify response
		expected := []byte{
			statute.VersionSocks5, statute.MethodUserPassAuth, // response use UserPass auth
			statute.UserPassAuthVersion, statute.AuthSuccess, // response auth success
		}
		rspHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.RepSuccess,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       net.ParseIP("127.0.0.1"),
				Port:     0,
				AddrType: statute.ATYPIPv4,
			},
		}
		expected = append(expected, rspHead.Bytes()...)
		expected = append(expected, []byte("pong")...)

		out := make([]byte, len(expected))
		conn.SetDeadline(time.Now().Add(time.Second)) //nolint: errcheck
		_, err = io.ReadFull(conn, out)
		conn.SetDeadline(time.Time{}) //nolint: errcheck
		require.NoError(t, err)
		// Ignore the port
		out[12] = 0
		out[13] = 0
		assert.Equal(t, expected, out)
		assert.True(t, middlewareCalled, "middleware not called")
	})

	t.Run("connect/withMiddlewareError", func(t *testing.T) {
		var middlewareCalled bool

		// Create a local listener
		l, err := net.Listen("tcp", "127.0.0.1:0") // nolint: noctx
		require.NoError(t, err)

		go func() {
			conn, err := l.Accept()
			require.NoError(t, err)
			defer conn.Close() // nolint: errcheck

			buf := make([]byte, 4)
			_, err = io.ReadAtLeast(conn, buf, 4)
			require.NoError(t, err)
			assert.Equal(t, []byte("ping"), buf)

			conn.Write([]byte("pong")) //nolint: errcheck
		}()
		lAddr := l.Addr().(*net.TCPAddr)

		// Create a socks server with UserPass auth.
		cator := UserPassAuthenticator{StaticCredentials{"foo": "bar"}}
		srv := NewServer(
			WithAuthMethods([]Authenticator{cator}),
			WithLogger(NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags))),
			WithDialAndRequest(func(ctx context.Context, network, addr string, request *Request) (net.Conn, error) {
				require.Equal(t, network, "tcp")
				require.Equal(t, addr, lAddr.String())
				return net.Dial(network, addr) // nolint: noctx
			}),
			WithConnectMiddleware(func(ctx context.Context, writer io.Writer, request *Request) error {
				middlewareCalled = true
				require.Equal(t, request.LocalAddr.String(), `127.0.0.1:12367`)
				return errors.New("Address is blocked!")
			}),
		)

		// Start listening
		go func() {
			err := srv.ListenAndServe("tcp", "127.0.0.1:12367")
			require.NoError(t, err)
		}()
		time.Sleep(10 * time.Millisecond)

		// Get a local conn
		conn, err := net.Dial("tcp", "127.0.0.1:12367") // nolint: noctx
		require.NoError(t, err)

		// Connect, auth and connec to local
		req := bytes.NewBuffer(
			[]byte{
				statute.VersionSocks5, 2, statute.MethodNoAuth, statute.MethodUserPassAuth, // methods
				statute.UserPassAuthVersion, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r', // userpass auth
			})
		reqHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.CommandConnect,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       net.ParseIP("127.0.0.1"),
				Port:     lAddr.Port,
				AddrType: statute.ATYPIPv4,
			},
		}
		req.Write(reqHead.Bytes())
		// Send a ping
		req.WriteString("ping")

		// Send all the bytes
		conn.Write(req.Bytes()) //nolint: errcheck

		// Verify response
		expected := []byte{
			statute.VersionSocks5, statute.MethodUserPassAuth, // response use UserPass auth
			statute.UserPassAuthVersion, statute.AuthSuccess, // response auth success
		}
		rspHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.RepSuccess,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       net.ParseIP("127.0.0.1"),
				Port:     0,
				AddrType: statute.ATYPIPv4,
			},
		}
		expected = append(expected, rspHead.Bytes()...)
		expected = append(expected, []byte("pong")...)

		out := make([]byte, len(expected))
		conn.SetDeadline(time.Now().Add(time.Second)) //nolint: errcheck
		_, err = io.ReadFull(conn, out)
		conn.SetDeadline(time.Time{}) //nolint: errcheck
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		assert.Equal(t, []byte{0x5, 0x2, 0x1, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}, out)
		assert.True(t, middlewareCalled, "middleware not called")
	})
}

func TestSOCKS5_Associate(t *testing.T) {
	t.Run("associate", func(t *testing.T) {
		locIP := net.ParseIP("127.0.0.1")
		// Create a local listener
		serverAddr := &net.UDPAddr{IP: locIP, Port: 12399}
		server, err := net.ListenUDP("udp", serverAddr)
		require.NoError(t, err)
		defer server.Close() // nolint: errcheck

		go func() {
			buf := make([]byte, 2048)
			for {
				n, remote, err := server.ReadFrom(buf)
				if err != nil {
					return
				}
				require.Equal(t, []byte("ping"), buf[:n])

				server.WriteTo([]byte("pong"), remote) //nolint: errcheck
			}
		}()

		clientAddr := &net.UDPAddr{IP: locIP, Port: 12499}
		client, err := net.ListenUDP("udp", clientAddr)
		require.NoError(t, err)
		defer client.Close() // nolint: errcheck

		// Create a socks server
		cator := UserPassAuthenticator{StaticCredentials{"foo": "bar"}}
		proxySrv := NewServer(
			WithAuthMethods([]Authenticator{cator}),
			WithLogger(NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags))),
		)
		// Start listening
		go func() {
			err := proxySrv.ListenAndServe("tcp", "127.0.0.1:12355")
			require.NoError(t, err)
		}()
		time.Sleep(10 * time.Millisecond)

		// Get a local conn
		conn, err := net.Dial("tcp", "127.0.0.1:12355") // nolint: noctx
		require.NoError(t, err)

		// Connect, auth and connec to local
		req := bytes.NewBuffer(
			[]byte{
				statute.VersionSocks5, 2, statute.MethodNoAuth, statute.MethodUserPassAuth,
				statute.UserPassAuthVersion, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r',
			})
		reqHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.CommandAssociate,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       clientAddr.IP,
				Port:     clientAddr.Port,
				AddrType: statute.ATYPIPv4,
			},
		}
		req.Write(reqHead.Bytes())
		// Send all the bytes
		conn.Write(req.Bytes()) //nolint: errcheck

		// Verify response
		expected := []byte{
			statute.VersionSocks5, statute.MethodUserPassAuth, // use user password auth
			statute.UserPassAuthVersion, statute.AuthSuccess, // response auth success
		}

		out := make([]byte, len(expected))
		conn.SetDeadline(time.Now().Add(time.Second)) //nolint: errcheck
		_, err = io.ReadFull(conn, out)
		conn.SetDeadline(time.Time{}) //nolint: errcheck
		require.NoError(t, err)
		require.Equal(t, expected, out)

		rspHead, err := statute.ParseReply(conn)
		require.NoError(t, err)
		require.Equal(t, statute.VersionSocks5, rspHead.Version)
		require.Equal(t, statute.RepSuccess, rspHead.Response)

		ipByte := []byte(serverAddr.IP.To4())
		portByte := make([]byte, 2)
		binary.BigEndian.PutUint16(portByte, uint16(serverAddr.Port))

		msgBytes := []byte{0, 0, 0, statute.ATYPIPv4}
		msgBytes = append(msgBytes, ipByte...)
		msgBytes = append(msgBytes, portByte...)
		msgBytes = append(msgBytes, []byte("ping")...)
		client.WriteTo(msgBytes, &net.UDPAddr{IP: locIP, Port: rspHead.BndAddr.Port}) //nolint: errcheck
		// t.Logf("proxy bind listen port: %d", rspHead.BndAddr.Port)
		response := make([]byte, 1024)
		n, _, err := client.ReadFrom(response)
		require.NoError(t, err)
		assert.Equal(t, []byte("pong"), response[n-4:n])
		time.Sleep(time.Second * 1)
	})

	t.Run("associate/withMiddleware", func(t *testing.T) {
		var middlewareCalled bool

		locIP := net.ParseIP("127.0.0.1")
		// Create a local listener
		serverAddr := &net.UDPAddr{IP: locIP, Port: 12399}
		server, err := net.ListenUDP("udp", serverAddr)
		require.NoError(t, err)
		defer server.Close() // nolint: errcheck

		go func() {
			buf := make([]byte, 2048)
			for {
				n, remote, err := server.ReadFrom(buf)
				if err != nil {
					return
				}
				require.Equal(t, []byte("ping"), buf[:n])

				server.WriteTo([]byte("pong"), remote) //nolint: errcheck
			}
		}()

		clientAddr := &net.UDPAddr{IP: locIP, Port: 12499}
		client, err := net.ListenUDP("udp", clientAddr)
		require.NoError(t, err)
		defer client.Close() // nolint: errcheck

		// Create a socks server
		cator := UserPassAuthenticator{StaticCredentials{"foo": "bar"}}
		proxySrv := NewServer(
			WithAuthMethods([]Authenticator{cator}),
			WithLogger(NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags))),
			WithAssociateMiddleware(func(ctx context.Context, writer io.Writer, request *Request) error {
				require.Equal(t, request.DestAddr.Port, 12499)
				middlewareCalled = true
				return nil
			}),
		)
		// Start listening
		go func() {
			err := proxySrv.ListenAndServe("tcp", "127.0.0.1:12356")
			require.NoError(t, err)
		}()
		time.Sleep(10 * time.Millisecond)

		// Get a local conn
		conn, err := net.Dial("tcp", "127.0.0.1:12356") // nolint: noctx
		require.NoError(t, err)

		// Connect, auth and connec to local
		req := bytes.NewBuffer(
			[]byte{
				statute.VersionSocks5, 2, statute.MethodNoAuth, statute.MethodUserPassAuth,
				statute.UserPassAuthVersion, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r',
			})
		reqHead := statute.Request{
			Version:  statute.VersionSocks5,
			Command:  statute.CommandAssociate,
			Reserved: 0,
			DstAddr: statute.AddrSpec{
				FQDN:     "",
				IP:       clientAddr.IP,
				Port:     clientAddr.Port,
				AddrType: statute.ATYPIPv4,
			},
		}
		req.Write(reqHead.Bytes())
		// Send all the bytes
		conn.Write(req.Bytes()) //nolint: errcheck

		// Verify response
		expected := []byte{
			statute.VersionSocks5, statute.MethodUserPassAuth, // use user password auth
			statute.UserPassAuthVersion, statute.AuthSuccess, // response auth success
		}

		out := make([]byte, len(expected))
		conn.SetDeadline(time.Now().Add(time.Second)) //nolint: errcheck
		_, err = io.ReadFull(conn, out)
		conn.SetDeadline(time.Time{}) //nolint: errcheck
		require.NoError(t, err)
		require.Equal(t, expected, out)

		rspHead, err := statute.ParseReply(conn)
		require.NoError(t, err)
		require.Equal(t, statute.VersionSocks5, rspHead.Version)
		require.Equal(t, statute.RepSuccess, rspHead.Response)

		ipByte := []byte(serverAddr.IP.To4())
		portByte := make([]byte, 2)
		binary.BigEndian.PutUint16(portByte, uint16(serverAddr.Port))

		msgBytes := []byte{0, 0, 0, statute.ATYPIPv4}
		msgBytes = append(msgBytes, ipByte...)
		msgBytes = append(msgBytes, portByte...)
		msgBytes = append(msgBytes, []byte("ping")...)
		client.WriteTo(msgBytes, &net.UDPAddr{IP: locIP, Port: rspHead.BndAddr.Port}) //nolint: errcheck
		// t.Logf("proxy bind listen port: %d", rspHead.BndAddr.Port)
		response := make([]byte, 1024)
		n, _, err := client.ReadFrom(response)
		require.NoError(t, err)
		assert.Equal(t, []byte("pong"), response[n-4:n])
		assert.True(t, middlewareCalled, "middleware not called")
		time.Sleep(time.Second * 1)
	})
}

func Test_SocksWithProxy(t *testing.T) {
	// Create a local listener
	l, err := net.Listen("tcp", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)

	go func() {
		conn, err := l.Accept()
		require.NoError(t, err)
		defer conn.Close() // nolint: errcheck

		buf := make([]byte, 4)
		_, err = io.ReadAtLeast(conn, buf, 4)
		require.NoError(t, err)
		require.Equal(t, []byte("ping"), buf)

		conn.Write([]byte("pong")) //nolint: errcheck
	}()
	lAddr := l.Addr().(*net.TCPAddr)

	// Create a socks server with UserPass auth.
	cator := UserPassAuthenticator{StaticCredentials{"foo": "bar"}}
	serv := NewServer(
		WithAuthMethods([]Authenticator{cator}),
		WithLogger(NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags))),
	)
	// Start socks server
	go func() {
		err := serv.ListenAndServe("tcp", "127.0.0.1:12395")
		require.NoError(t, err)
	}()
	time.Sleep(10 * time.Millisecond)

	// client
	dial, err := proxy.SOCKS5("tcp", "127.0.0.1:12395", &proxy.Auth{User: "foo", Password: "bar"}, proxy.Direct)
	require.NoError(t, err)

	// Connect, auth and connect to local
	conn, err := dial.Dial("tcp", lAddr.String())
	require.NoError(t, err)

	// Send a ping
	conn.Write([]byte("ping")) //nolint: errcheck

	out := make([]byte, 4)
	conn.SetDeadline(time.Now().Add(time.Second)) //nolint: errcheck
	_, err = io.ReadFull(conn, out)
	conn.SetDeadline(time.Time{}) //nolint: errcheck
	require.NoError(t, err)
	require.Equal(t, []byte("pong"), out)
}

/*****************************    auth        *******************************/

func TestNoAuth_Server(t *testing.T) {
	req := bytes.NewBuffer(nil)
	rsp := new(bytes.Buffer)
	s := NewServer(WithAuthMethods([]Authenticator{&NoAuthAuthenticator{}}))

	ctx, err := s.authenticate(rsp, req, "", []byte{statute.MethodNoAuth})
	require.NoError(t, err)
	assert.Equal(t, statute.MethodNoAuth, ctx.Method)
	assert.Equal(t, []byte{statute.VersionSocks5, statute.MethodNoAuth}, rsp.Bytes())
}

func TestPasswordAuth_Valid_Server(t *testing.T) {
	req := bytes.NewBuffer([]byte{1, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r'})
	rsp := new(bytes.Buffer)
	cator := UserPassAuthenticator{
		StaticCredentials{"foo": "bar"},
	}
	s := NewServer(WithAuthMethods([]Authenticator{cator}))

	ctx, err := s.authenticate(rsp, req, "", []byte{statute.MethodUserPassAuth})
	require.NoError(t, err)
	assert.Equal(t, statute.MethodUserPassAuth, ctx.Method)

	val, ok := ctx.Payload["username"]
	require.True(t, ok)
	require.Equal(t, "foo", val)

	val, ok = ctx.Payload["password"]
	require.True(t, ok)
	require.Equal(t, "bar", val)

	assert.Equal(t, []byte{statute.VersionSocks5, statute.MethodUserPassAuth, 1, statute.AuthSuccess}, rsp.Bytes())
}

func TestPasswordAuth_Invalid_Server(t *testing.T) {
	req := bytes.NewBuffer([]byte{1, 3, 'f', 'o', 'o', 3, 'b', 'a', 'z'})
	rsp := new(bytes.Buffer)
	cator := UserPassAuthenticator{
		StaticCredentials{"foo": "bar"},
	}
	s := NewServer(WithAuthMethods([]Authenticator{cator}))

	ctx, err := s.authenticate(rsp, req, "", []byte{statute.MethodNoAuth, statute.MethodUserPassAuth})
	require.True(t, errors.Is(err, statute.ErrUserAuthFailed))
	require.Nil(t, ctx)

	assert.Equal(t, []byte{statute.VersionSocks5, statute.MethodUserPassAuth, 1, statute.AuthFailure}, rsp.Bytes())
}

func TestNoSupportedAuth_Server(t *testing.T) {
	req := bytes.NewBuffer(nil)
	rsp := new(bytes.Buffer)
	cator := UserPassAuthenticator{
		StaticCredentials{"foo": "bar"},
	}

	s := NewServer(WithAuthMethods([]Authenticator{cator}))

	ctx, err := s.authenticate(rsp, req, "", []byte{statute.MethodNoAuth})
	require.True(t, errors.Is(err, statute.ErrNoSupportedAuth))
	require.Nil(t, ctx)

	assert.Equal(t, []byte{statute.VersionSocks5, statute.MethodNoAcceptable}, rsp.Bytes())
}

// startServer serves srv on an ephemeral loopback port and returns its address.
func startServer(t *testing.T, srv *Server) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() }) // nolint: errcheck
	go srv.Serve(l)                 // nolint: errcheck
	return l.Addr().String()
}

// startUDPEcho answers every datagram with "pong" and returns its address.
func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() }) // nolint: errcheck
	go func() {
		buf := make([]byte, 2048)
		for {
			_, remote, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			conn.WriteTo([]byte("pong"), remote) // nolint: errcheck
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

// associate opens a no-auth UDP ASSOCIATE and returns the control connection
// and the relay address.
func associate(t *testing.T, proxyAddr string) (net.Conn, *net.UDPAddr) {
	t.Helper()
	ctrl, err := net.Dial("tcp", proxyAddr) // nolint: noctx
	require.NoError(t, err)
	t.Cleanup(func() { ctrl.Close() }) // nolint: errcheck

	req := statute.Request{
		Version: statute.VersionSocks5,
		Command: statute.CommandAssociate,
		DstAddr: statute.AddrSpec{IP: net.IPv4zero, AddrType: statute.ATYPIPv4},
	}
	_, err = ctrl.Write(append([]byte{statute.VersionSocks5, 1, statute.MethodNoAuth}, req.Bytes()...))
	require.NoError(t, err)

	method := make([]byte, 2)
	_, err = io.ReadFull(ctrl, method)
	require.NoError(t, err)
	rep, err := statute.ParseReply(ctrl)
	require.NoError(t, err)
	require.Equal(t, statute.RepSuccess, rep.Response)
	return ctrl, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: rep.BndAddr.Port}
}

// exchange sends payload to dst through the relay and returns the reply data.
func exchange(t *testing.T, client *net.UDPConn, relay *net.UDPAddr, dst string) ([]byte, error) {
	t.Helper()
	pk, err := statute.NewDatagram(dst, []byte("ping"))
	require.NoError(t, err)
	_, err = client.WriteTo(pk.Bytes(), relay)
	require.NoError(t, err)

	client.SetReadDeadline(time.Now().Add(2 * time.Second)) // nolint: errcheck
	buf := make([]byte, 2048)
	n, err := client.Read(buf)
	if err != nil {
		return nil, err
	}
	reply, err := statute.ParseDatagram(buf[:n])
	require.NoError(t, err)
	return reply.Data, nil
}

// failingConn is an outbound connection whose writes always fail.
type failingConn struct {
	closed chan struct{}
	once   sync.Once
}

func (c *failingConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, net.ErrClosed
}
func (c *failingConn) Write([]byte) (int, error)        { return 0, errors.New("unreachable") }
func (c *failingConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *failingConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *failingConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (c *failingConn) SetDeadline(time.Time) error      { return nil }
func (c *failingConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingConn) SetWriteDeadline(time.Time) error { return nil }

func TestSOCKS5_Associate_FailedDestinationKeepsAssociation(t *testing.T) {
	echo := startUDPEcho(t)
	const unreachable = "127.0.0.1:9"
	srv := NewServer(WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == unreachable {
			return &failingConn{closed: make(chan struct{})}, nil
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}))
	_, relay := associate(t, startServer(t, srv))

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer client.Close() // nolint: errcheck

	pk, err := statute.NewDatagram(unreachable, []byte("ping"))
	require.NoError(t, err)
	_, err = client.WriteTo(pk.Bytes(), relay)
	require.NoError(t, err)

	reply, err := exchange(t, client, relay, echo.String())
	require.NoError(t, err, "the association ended after one destination failed")
	require.Equal(t, []byte("pong"), reply)
}

func TestSOCKS5_Associate_IdleTimeout(t *testing.T) {
	echo := startUDPEcho(t)
	var dials int32
	srv := NewServer(
		WithUDPIdleTimeout(100*time.Millisecond),
		WithDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			atomic.AddInt32(&dials, 1)
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}),
	)
	_, relay := associate(t, startServer(t, srv))

	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer client.Close() // nolint: errcheck

	reply, err := exchange(t, client, relay, echo.String())
	require.NoError(t, err)
	require.Equal(t, []byte("pong"), reply)
	require.EqualValues(t, 1, atomic.LoadInt32(&dials))

	// The idle session is closed, and the next datagram opens a new one.
	time.Sleep(400 * time.Millisecond)
	reply, err = exchange(t, client, relay, echo.String())
	require.NoError(t, err)
	require.Equal(t, []byte("pong"), reply)
	require.EqualValues(t, 2, atomic.LoadInt32(&dials))
}

func TestSOCKS5_Connect_HalfCloseTimeout(t *testing.T) {
	// The target reads until the client half-closes, then never closes its side.
	target, err := net.Listen("tcp", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	defer target.Close() // nolint: errcheck
	held := make(chan net.Conn, 1)
	go func() {
		conn, err := target.Accept()
		if err != nil {
			return
		}
		io.Copy(io.Discard, conn) // nolint: errcheck
		held <- conn
	}()
	defer func() {
		select {
		case conn := <-held:
			conn.Close() // nolint: errcheck
		default:
		}
	}()

	srv := NewServer(WithConnectHalfCloseTimeout(200 * time.Millisecond))
	conn, err := net.Dial("tcp", startServer(t, srv)) // nolint: noctx
	require.NoError(t, err)
	defer conn.Close() // nolint: errcheck

	targetAddr := target.Addr().(*net.TCPAddr)
	req := statute.Request{
		Version: statute.VersionSocks5,
		Command: statute.CommandConnect,
		DstAddr: statute.AddrSpec{IP: targetAddr.IP, Port: targetAddr.Port, AddrType: statute.ATYPIPv4},
	}
	_, err = conn.Write(append([]byte{statute.VersionSocks5, 1, statute.MethodNoAuth}, req.Bytes()...))
	require.NoError(t, err)
	method := make([]byte, 2)
	_, err = io.ReadFull(conn, method)
	require.NoError(t, err)
	rep, err := statute.ParseReply(conn)
	require.NoError(t, err)
	require.Equal(t, statute.RepSuccess, rep.Response)

	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())

	// The proxy gives up on the silent target and closes the client connection.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second)) // nolint: errcheck
	_, err = io.Copy(io.Discard, conn)
	var netErr net.Error
	require.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the session was still open after 3 s")
}
