// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build arm64

package systrap

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/hostsyscall"
)

const ntArmHWWatch = 0x403

type arm64HWDebugReg struct {
	addr uint64
	ctrl uint32
	pad  uint32
}

type arm64HWDebugState struct {
	dbgInfo uint32
	pad     uint32
	regs    [1]arm64HWDebugReg
}

// ptraceSetWriteWatchpoint4 sets a 4-byte hardware write watchpoint at addr on
// the ptrace-stopped thread tid. Returns watchpointBeforeStore=true on arm64
// because the watchpoint traps before the store retires.
func ptraceSetWriteWatchpoint4(tid int32, addr uintptr) (watchpointBeforeStore bool, err error) {
	off := uint32(addr & 7)
	hw := arm64HWDebugState{
		regs: [1]arm64HWDebugReg{{
			addr: uint64(addr &^ 7),
			// BAS (bits 12:5) = 4 bytes at off, LSC (bits 4:3) = 2 (store),
			// PAC (bits 2:1) = 2 (EL0), E (bit 0) = 1.
			ctrl: ((uint32(0xf) << off) << 5) | (2 << 3) | (2 << 1) | 1,
		}},
	}
	iov := unix.Iovec{
		Base: (*byte)(unsafe.Pointer(&hw)),
		Len:  uint64(unsafe.Sizeof(hw)),
	}
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_SETREGSET, uintptr(tid), ntArmHWWatch, uintptr(unsafe.Pointer(&iov)), 0, 0); errno != 0 {
		return true, fmt.Errorf("PTRACE_SETREGSET(NT_ARM_HW_WATCH) failed: %v", errno)
	}
	return true, nil
}

func ptraceClearWriteWatchpoint(tid int32) error {
	var hw arm64HWDebugState
	iov := unix.Iovec{
		Base: (*byte)(unsafe.Pointer(&hw)),
		Len:  uint64(unsafe.Sizeof(hw)),
	}
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_SETREGSET, uintptr(tid), ntArmHWWatch, uintptr(unsafe.Pointer(&iov)), 0, 0); errno != 0 {
		return fmt.Errorf("clear PTRACE_SETREGSET(NT_ARM_HW_WATCH) failed: %v", errno)
	}
	return nil
}
