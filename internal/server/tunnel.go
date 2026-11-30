package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
)

type tunnelSet struct {
	mu          sync.Mutex
	isClosed    bool
	connections map[*trackedTunnel]struct{}
	done        chan struct{}
}

func (s *tunnelSet) track(conn net.Conn) (*trackedTunnel, error) {
	s.mu.Lock()
	if s.isClosed {
		s.mu.Unlock()
		return nil, errors.Join(net.ErrClosed, closeTunnelConn(conn))
	}
	if s.connections == nil {
		s.connections = make(map[*trackedTunnel]struct{})
	}
	tunnel := &trackedTunnel{Conn: conn}
	s.connections[tunnel] = struct{}{}
	s.mu.Unlock()
	return tunnel, nil
}

func (s *tunnelSet) release(conn *trackedTunnel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.connections, conn)
	if s.isClosed && len(s.connections) == 0 && s.done != nil {
		close(s.done)
		s.done = nil
	}
}

func (s *tunnelSet) shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.isClosed = true
	if len(s.connections) == 0 {
		s.mu.Unlock()
		return nil
	}
	connections := make([]*trackedTunnel, 0, len(s.connections))
	for conn := range s.connections {
		connections = append(connections, conn)
	}
	done := make(chan struct{})
	s.done = done
	s.mu.Unlock()

	var result error
	for _, conn := range connections {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			result = errors.Join(result, fmt.Errorf("close upgraded connection: %w", err))
		}
	}
	select {
	case <-done:
		return result
	case <-ctx.Done():
		return errors.Join(result, fmt.Errorf("drain upgraded connections: %w", ctx.Err()))
	}
}

type trackedTunnel struct {
	net.Conn
	closed sync.Once
	err    error
}

func (c *trackedTunnel) Close() error {
	c.closed.Do(func() { c.err = closeTunnelConn(c.Conn) })
	return c.err
}

func closeTunnelConn(conn net.Conn) error {
	if secure, ok := conn.(*tls.Conn); ok {
		// Do not block shutdown on a TLS close-notify write to a stalled peer.
		conn = secure.NetConn()
	}
	if err := conn.Close(); err != nil {
		return fmt.Errorf("close tunnel socket: %w", err)
	}
	return nil
}
