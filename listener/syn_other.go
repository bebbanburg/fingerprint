//go:build !linux

package listener

import (
	"net"
	"syscall"
	"time"
)

func ListenControl(_, _ string, _ syscall.RawConn) error { return nil }

func savedSYN(net.Conn) []byte { return nil }

const SYNCaptureSupported = false

func tcpRTT(net.Conn) time.Duration { return 0 }
