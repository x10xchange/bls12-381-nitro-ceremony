//go:build !linux

package main

import (
	"fmt"
	"net"
)

func dialEnclave(tcpAddr string, cid, port uint32) (net.Conn, error) {
	if tcpAddr != "" {
		return net.Dial("tcp", tcpAddr)
	}
	return nil, fmt.Errorf("AF_VSOCK (cid=%d port=%d) is only supported on Linux Nitro hosts; use --tcp for devmode tests", cid, port)
}
