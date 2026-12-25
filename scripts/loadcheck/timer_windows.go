// SPDX-License-Identifier: Apache-2.0

package main

import (
	"syscall"
	"time"
	"unsafe"
)

// The Windows Go clock can round short calls to zero. Use the performance
// counter for individual samples, including the cost of reading the counter.
func init() {
	kernel := syscall.NewLazyDLL("kernel32.dll")
	read := func(proc *syscall.LazyProc) int64 {
		var value int64
		if ok, _, err := proc.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
			panic(err)
		}
		return value
	}
	freq := read(kernel.NewProc("QueryPerformanceFrequency"))
	counter := kernel.NewProc("QueryPerformanceCounter")
	start := read(counter)
	tick = func() time.Duration {
		return time.Duration(float64(read(counter)-start) * 1e9 / float64(freq))
	}
}
