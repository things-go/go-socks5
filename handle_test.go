package socks5

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/things-go/go-socks5/bufferpool"
	"github.com/things-go/go-socks5/statute"
)

type MockConn struct {
	buf bytes.Buffer
}

func (m *MockConn) Write(b []byte) (int, error) {
	return m.buf.Write(b)
}

func (m *MockConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: []byte{127, 0, 0, 1}, Port: 65432}
}

func TestRequest_Connect(t *testing.T) {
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

	// Make proxy server
	proxySrv := &Server{
		rules:      NewPermitAll(),
		resolver:   DNSResolver{},
		logger:     NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags)),
		bufferPool: bufferpool.NewPool(32 * 1024),
	}

	// Create the connect request
	buf := bytes.NewBuffer([]byte{
		statute.VersionSocks5, statute.CommandConnect, 0,
		statute.ATYPIPv4, 127, 0, 0, 1, byte(lAddr.Port >> 8), byte(lAddr.Port),
	})
	// Send a ping
	buf.WriteString("ping")

	// Handle the request
	rsp := new(MockConn)
	req, err := ParseRequest(buf)
	require.NoError(t, err)

	err = proxySrv.handleRequest(rsp, req)
	require.NoError(t, err)

	// Verify response
	out := rsp.buf.Bytes()
	expected := []byte{
		statute.VersionSocks5, statute.RepSuccess, 0,
		statute.ATYPIPv4, 127, 0, 0, 1, 0, 0,
		'p', 'o', 'n', 'g',
	}

	// Ignore the port for both
	out[8] = 0
	out[9] = 0
	require.Equal(t, expected, out)
}

func TestRequest_Connect_RuleFail(t *testing.T) {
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

	// Make server
	s := &Server{
		rules:      NewPermitNone(),
		resolver:   DNSResolver{},
		logger:     NewLogger(log.New(os.Stdout, "socks5: ", log.LstdFlags)),
		bufferPool: bufferpool.NewPool(32 * 1024),
	}

	// Create the connect request
	buf := bytes.NewBuffer([]byte{
		statute.VersionSocks5, statute.CommandConnect, 0,
		statute.ATYPIPv4, 127, 0, 0, 1, byte(lAddr.Port >> 8), byte(lAddr.Port),
	})

	// Send a ping
	buf.WriteString("ping")

	// Handle the request
	rsp := new(MockConn)
	req, err := ParseRequest(buf)
	require.NoError(t, err)

	err = s.handleRequest(rsp, req)
	require.Contains(t, err.Error(), "blocked by rules")

	// Verify response
	out := rsp.buf.Bytes()
	expected := []byte{
		statute.VersionSocks5, statute.RepRuleFailure, 0,
		statute.ATYPIPv4, 0, 0, 0, 0, 0, 0,
	}
	require.Equal(t, expected, out)
}

func TestRequest_Associate_IPv6ReplyHeader(t *testing.T) {
	// Two local UDP sockets stand in for the IPv6 hosts, so no IPv6 network is needed.
	first := netip.MustParseAddrPort("[2001:db8::1]:53")
	second := netip.MustParseAddrPort("[2001:db8::2]:53")
	hosts := make(map[string]net.PacketConn)
	for _, addr := range []netip.AddrPort{first, second} {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0") // nolint: noctx
		require.NoError(t, err)
		defer pc.Close() // nolint: errcheck
		hosts[addr.String()] = pc
	}

	proxySrv := NewServer(
		WithLogger(NewLogger(log.New(io.Discard, "", 0))),
		WithDial(func(_ context.Context, network, addr string) (net.Conn, error) {
			return net.Dial(network, hosts[addr].LocalAddr().String()) // nolint: noctx
		}),
	)
	l, err := net.Listen("tcp", "127.0.0.1:0") // nolint: noctx
	require.NoError(t, err)
	defer l.Close() // nolint: errcheck

	go proxySrv.Serve(l) // nolint: errcheck

	conn, err := net.Dial("tcp", l.Addr().String()) // nolint: noctx
	require.NoError(t, err)
	defer conn.Close() // nolint: errcheck
	_, err = conn.Write([]byte{
		statute.VersionSocks5, 1, statute.MethodNoAuth,
		statute.VersionSocks5, statute.CommandAssociate, 0, statute.ATYPIPv4, 0, 0, 0, 0, 0, 0,
	})
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	method := make([]byte, 2)
	_, err = io.ReadFull(conn, method)
	require.NoError(t, err)
	rep, err := statute.ParseReply(conn)
	require.NoError(t, err)
	require.Equal(t, statute.RepSuccess, rep.Response)

	client, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: rep.BndAddr.Port})
	require.NoError(t, err)
	defer client.Close() // nolint: errcheck

	buf := make([]byte, 1024)
	receive := func(pc net.PacketConn) ([]byte, net.Addr) {
		require.NoError(t, pc.SetReadDeadline(time.Now().Add(5*time.Second)))
		n, from, err := pc.ReadFrom(buf)
		require.NoError(t, err)
		return buf[:n], from
	}
	send := func(to netip.AddrPort) {
		da, err := statute.NewDatagram(to.String(), []byte("query"))
		require.NoError(t, err)
		_, err = client.Write(da.Bytes())
		require.NoError(t, err)
	}

	send(first)
	_, relay := receive(hosts[first.String()])
	// The proxy reads the second datagram into the same buffer as the first.
	send(second)
	receive(hosts[second.String()])

	_, err = hosts[first.String()].WriteTo([]byte("answer"), relay)
	require.NoError(t, err)
	reply, _ := receive(client)
	da, err := statute.ParseDatagram(reply)
	require.NoError(t, err)
	require.Equal(t, net.IP(first.Addr().AsSlice()), da.DstAddr.IP)
	require.Equal(t, []byte("answer"), da.Data)
}
