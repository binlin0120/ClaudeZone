//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"syscall"
)

const (
	// WinSock2 SO_EXCLUSIVEADDRUSE = ((int)(~SO_REUSEADDR)) = ~0x0004 = -5
	soExclusiveAddrUse = -5
	// WinSock2 ws2ipdef.h IP_UNICAST_IF = 31 (expects interface index in network byte order!)
	ipUnicastIf = 31
)

func controlExclusiveLoopback(network, address string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, soExclusiveAddrUse, 1)
	})
	if err != nil {
		return err
	}
	if sockErr != nil {
		return fmt.Errorf("setsockopt(SO_EXCLUSIVEADDRUSE) failed: %w", sockErr)
	}
	return nil
}

func makePhysicalInterfaceControl(ifIndex uint32) func(network, address string, c syscall.RawConn) error {
	if ifIndex == 0 {
		return nil
	}
	// Windows IP_UNICAST_IF expects the DWORD in network byte order (htonl(ifIndex)).
	var be [4]byte
	binary.BigEndian.PutUint32(be[:], ifIndex)
	netOrderVal := int(binary.LittleEndian.Uint32(be[:]))

	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIf, netOrderVal)
		})
		if err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("setsockopt(IP_UNICAST_IF=%d) failed: %w", ifIndex, sockErr)
		}
		return nil
	}
}
