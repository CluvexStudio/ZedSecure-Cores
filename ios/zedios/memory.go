package zedios

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

func LimitMemory(limitBytes int64, gcPercent int) {
	if gcPercent > 0 {
		debug.SetGCPercent(gcPercent)
	}
	if limitBytes > 0 {
		debug.SetMemoryLimit(limitBytes)
	}
}

func FreeMemory() {
	debug.FreeOSMemory()
}

func MemoryReport() string {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return fmt.Sprintf("heap=%dKB sys=%dKB idle=%dKB released=%dKB gc=%d goroutines=%d",
		m.HeapAlloc/1024, m.Sys/1024, m.HeapIdle/1024, m.HeapReleased/1024, m.NumGC, runtime.NumGoroutine())
}
