//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"syscall"

	E "github.com/metacubex/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

var listenerSocketNetnsCookie = func(fd int) (uint64, error) {
	return unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
}

// networkNamespaceCookie reads the actual listener sockets. Unlike opening a
// new socket after listener creation, this cannot accidentally select a
// different namespace if the goroutine moves to another OS thread. All
// listeners must agree because one cgroup backend uses one cookie.
func (s *internalListenerSet) networkNamespaceCookie() (uint64, error) {
	s.access.Lock()
	defer s.access.Unlock()
	var cookie uint64
	for _, listener := range []*internalListener{s.tcp4, s.tcp6, s.udp4, s.udp6} {
		if listener == nil {
			continue
		}
		var socket syscall.Conn
		var ok bool
		if listener.listener != nil {
			socket, ok = listener.listener.(syscall.Conn)
		} else if listener.packet != nil {
			socket, ok = listener.packet.(syscall.Conn)
		}
		if !ok {
			return 0, E.New("internal eBPF listener does not expose its socket")
		}
		raw, err := socket.SyscallConn()
		if err != nil {
			return 0, E.Cause(err, "access internal eBPF listener socket")
		}
		var current uint64
		var socketErr error
		if err = raw.Control(func(fd uintptr) {
			current, socketErr = listenerSocketNetnsCookie(int(fd))
		}); err != nil {
			return 0, E.Cause(err, "access internal eBPF listener socket")
		}
		if socketErr != nil {
			return 0, E.Cause(socketErr, "read SO_NETNS_COOKIE from internal eBPF listener")
		}
		if current == 0 {
			return 0, E.New("internal eBPF listener returned a zero network namespace cookie")
		}
		if cookie != 0 && current != cookie {
			return 0, E.New("internal eBPF listeners belong to different network namespaces")
		}
		cookie = current
	}
	if cookie == 0 {
		return 0, E.New("no internal eBPF listener for network namespace filtering")
	}
	return cookie, nil
}
