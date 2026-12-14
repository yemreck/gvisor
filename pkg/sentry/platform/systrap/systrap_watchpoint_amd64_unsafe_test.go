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

//go:build amd64

package systrap

import (
	"fmt"

	"golang.org/x/sys/unix"

	"gvisor.dev/gvisor/pkg/hostsyscall"
)

const (
	// Offsets of u_debugreg[0,6,7] inside Linux x86_64 struct user.
	amd64DebugReg0Offset = 848 + 0*8
	amd64DebugReg6Offset = 848 + 6*8
	amd64DebugReg7Offset = 848 + 7*8
	// DR7: L0=1 (bit 0), RW0=01 write-only (bits 17:16), LEN0=11 4-byte (bits 19:18).
	amd64DR7Write4 = (3 << 18) | (1 << 16) | 1
)

// ptraceSetWriteWatchpoint4 sets a 4-byte hardware write watchpoint at addr on
// the ptrace-stopped thread tid. Returns watchpointBeforeStore=false on amd64
// because data watchpoints trap immediately after the store retires.
func ptraceSetWriteWatchpoint4(tid int32, addr uintptr) (watchpointBeforeStore bool, err error) {
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_POKEUSR, uintptr(tid), amd64DebugReg0Offset, addr, 0, 0); errno != 0 {
		return false, fmt.Errorf("PTRACE_POKEUSR(DR0) failed: %v", errno)
	}
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_POKEUSR, uintptr(tid), amd64DebugReg6Offset, 0, 0, 0); errno != 0 {
		return false, fmt.Errorf("PTRACE_POKEUSR(DR6) failed: %v", errno)
	}
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_POKEUSR, uintptr(tid), amd64DebugReg7Offset, amd64DR7Write4, 0, 0); errno != 0 {
		return false, fmt.Errorf("PTRACE_POKEUSR(DR7) failed: %v", errno)
	}
	return false, nil
}

func ptraceClearWriteWatchpoint(tid int32) error {
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_POKEUSR, uintptr(tid), amd64DebugReg7Offset, 0, 0, 0); errno != 0 {
		return fmt.Errorf("clear PTRACE_POKEUSR(DR7) failed: %v", errno)
	}
	if errno := hostsyscall.RawSyscallErrno6(unix.SYS_PTRACE, unix.PTRACE_POKEUSR, uintptr(tid), amd64DebugReg6Offset, 0, 0, 0); errno != 0 {
		return fmt.Errorf("clear PTRACE_POKEUSR(DR6) failed: %v", errno)
	}
	return nil
}
