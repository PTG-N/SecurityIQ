//go:build windows && !(amd64 || arm64)

package etw

import (
	"errors"
	"time"
)

// Provider is one ETW provider to enable in a session.
type Provider struct {
	Name     string
	GUID     GUID
	Level    uint8
	Keywords uint64
	EventIDs []uint16
	Required bool
	// Gate, when set, is called on the consumer thread for every event of
	// this provider BEFORE it is decoded; returning false drops the event
	// cheaply (counted in Session.Gated). Used to cap the decode cost of
	// high-volume events (file writes, registry opens). Must be fast and
	// safe to call from the ETW thread.
	Gate func(eventID uint16) bool
}

// Record is one decoded event.
type Record struct {
	Provider GUID
	EventID  uint16
	Version  uint8
	Opcode   uint8
	PID      uint32
	TID      uint32
	Time     time.Time
	Props    map[string]interface{}
}

// Session is unavailable on 32-bit Windows; callers fall back to polling.
type Session struct{}

// NewSession always fails on 32-bit Windows (64-bit syscall arguments).
func NewSession(name string, providers []Provider, handler func(*Record)) (*Session, error) {
	return nil, errors.New("ETW consumer is only built for 64-bit Windows")
}

func (s *Session) ProviderErrors() map[string]error { return nil }
func (s *Session) Lost() uint64                     { return 0 }
func (s *Session) Gated() uint64                    { return 0 }
func (s *Session) KernelLost() uint32               { return 0 }
func (s *Session) MarkLost()                        {}
func (s *Session) Process() error                   { return errors.New("unsupported") }
func (s *Session) Close() error                     { return nil }
