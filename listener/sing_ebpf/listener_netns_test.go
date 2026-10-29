//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type netnsTestSocket struct {
	fd         uintptr
	syscallErr error
	controlErr error
}

func (s *netnsTestSocket) Accept() (net.Conn, error)              { return nil, net.ErrClosed }
func (s *netnsTestSocket) Close() error                           { return nil }
func (s *netnsTestSocket) Addr() net.Addr                         { return &net.TCPAddr{} }
func (s *netnsTestSocket) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (s *netnsTestSocket) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (s *netnsTestSocket) WriteTo([]byte, net.Addr) (int, error)  { return 0, net.ErrClosed }
func (s *netnsTestSocket) SetDeadline(time.Time) error            { return nil }
func (s *netnsTestSocket) SetReadDeadline(time.Time) error        { return nil }
func (s *netnsTestSocket) SetWriteDeadline(time.Time) error       { return nil }
func (s *netnsTestSocket) SyscallConn() (syscall.RawConn, error)  { return s, s.syscallErr }
func (s *netnsTestSocket) Control(f func(uintptr)) error {
	if s.controlErr != nil {
		return s.controlErr
	}
	f(s.fd)
	return nil
}
func (s *netnsTestSocket) Read(func(uintptr) bool) error  { return nil }
func (s *netnsTestSocket) Write(func(uintptr) bool) error { return nil }

func TestListenerNetworkNamespaceCookie(t *testing.T) {
	previous := listenerSocketNetnsCookie
	t.Cleanup(func() { listenerSocketNetnsCookie = previous })
	listenerSocketNetnsCookie = func(fd int) (uint64, error) {
		if fd == 4 {
			return 0, unix.ENOPROTOOPT
		}
		return uint64(fd), nil
	}
	for _, test := range []struct {
		name      string
		listeners *internalListenerSet
		want      uint64
		wantError string
		wantCause error
	}{
		{name: "no listeners", listeners: &internalListenerSet{}, wantError: "no internal eBPF listener"},
		{name: "TCP", listeners: &internalListenerSet{tcp4: &internalListener{listener: &netnsTestSocket{fd: 9}}}, want: 9},
		{name: "TCP and UDP agree", listeners: &internalListenerSet{tcp4: &internalListener{listener: &netnsTestSocket{fd: 9}}, udp6: &internalListener{packet: &netnsTestSocket{fd: 9}}}, want: 9},
		{name: "mixed namespaces", listeners: &internalListenerSet{tcp4: &internalListener{listener: &netnsTestSocket{fd: 9}}, udp6: &internalListener{packet: &netnsTestSocket{fd: 10}}}, wantError: "different network namespaces"},
		{name: "unsupported socket option", listeners: &internalListenerSet{udp4: &internalListener{packet: &netnsTestSocket{fd: 4}}}, wantError: "SO_NETNS_COOKIE", wantCause: unix.ENOPROTOOPT},
		{name: "zero cookie", listeners: &internalListenerSet{tcp4: &internalListener{listener: &netnsTestSocket{}}}, wantError: "zero network namespace cookie"},
		{name: "socket error", listeners: &internalListenerSet{tcp4: &internalListener{listener: &netnsTestSocket{syscallErr: unix.EBADF}}}, wantError: "listener socket", wantCause: unix.EBADF},
		{name: "control error", listeners: &internalListenerSet{tcp4: &internalListener{listener: &netnsTestSocket{controlErr: unix.EBADF}}}, wantError: "listener socket", wantCause: unix.EBADF},
		{name: "no syscall access", listeners: &internalListenerSet{tcp4: &internalListener{}}, wantError: "does not expose its socket"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cookie, err := test.listeners.networkNamespaceCookie()
			if test.wantError == "" {
				if err != nil || cookie != test.want {
					t.Fatalf("cookie=%d err=%v, want %d", cookie, err, test.want)
				}
				return
			}
			if err == nil || cookie != 0 || !strings.Contains(err.Error(), test.wantError) || test.wantCause != nil && !errors.Is(err, test.wantCause) {
				t.Fatalf("cookie=%d err=%v, want %s", cookie, err, test.wantError)
			}
		})
	}
}

func TestListenerNetworkNamespaceCookieActualSockets(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	set := internalListenerSet{tcp4: &internalListener{listener: tcp}, udp4: &internalListener{packet: udp}}
	cookie, err := set.networkNamespaceCookie()
	if errors.Is(err, unix.ENOPROTOOPT) {
		t.Skip("SO_NETNS_COOKIE is unavailable")
	}
	if err != nil || cookie == 0 {
		t.Fatalf("cookie=%d err=%v", cookie, err)
	}
	raw, err := tcp.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var want uint64
	var optionErr error
	if err = raw.Control(func(fd uintptr) {
		want, optionErr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	}); err != nil {
		t.Fatal(err)
	}
	if optionErr != nil || cookie != want {
		t.Fatalf("cookie=%d, socket cookie=%d err=%v", cookie, want, optionErr)
	}
}
