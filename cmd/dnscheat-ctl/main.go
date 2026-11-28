package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

// ZTE ZXHN F7005TV3 br_dev_ioctl(SIOCDEVPRIVATE=0x89f0) -> old_dev_ioctl -> zte_br_ioctl
// Subcommand 0x4c (76): writes (uint16)args[1] to kernel global g_DnsCheatEnable (0xffffffc010f0a5e2).
type ifreq struct {
	Name [16]byte
	Data uintptr
	Pad  [16]byte
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: dnscheat-ctl <0|1>")
		os.Exit(2)
	}
	v, err := strconv.Atoi(os.Args[1])
	if err != nil || (v != 0 && v != 1) {
		fmt.Fprintln(os.Stderr, "value must be 0 or 1")
		os.Exit(2)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "socket err: %v\n", err)
		os.Exit(1)
	}
	defer syscall.Close(fd)

	var args [4]uint32
	args[0] = 0x4c
	args[1] = uint32(v)
	// Ensure little-endian explicit sanity check
	_ = binary.LittleEndian

	var ifr ifreq
	copy(ifr.Name[:], "br0")
	ifr.Data = uintptr(unsafe.Pointer(&args[0]))

	const SIOCDEVPRIVATE = 0x89f0
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), SIOCDEVPRIVATE, uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		fmt.Fprintf(os.Stderr, "ioctl(0x89f0, 0x4c, %d) failed: errno=%d (%v)\n", v, errno, errno)
		os.Exit(1)
	}
	fmt.Printf("OK g_DnsCheatEnable=%d\n", v)
}
