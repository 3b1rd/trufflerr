package app

import (
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"trufflerr/internal/storage"
)

const packetStatisticsOption = 6

var (
	kernelPackets       atomic.Uint64
	kernelDrops         atomic.Uint64
	kernelQueueFreezes  atomic.Uint64
	framesReceived      atomic.Uint64
	captureWriteErrors  atomic.Uint64
	captureWriteFailed  atomic.Bool
	ringMalformedFrames atomic.Uint64
	captureRollovers    atomic.Uint64
	captureMaxFileBytes atomic.Int64
	captureMinFreeBytes atomic.Uint64
	captureFreeBytes    atomic.Uint64
	captureStorageLow   atomic.Bool
)

type packetSocketStats struct {
	Packets uint32
	Drops   uint32
	Freezes uint32
}

type captureDiagnostics struct {
	KernelPackets      uint64
	KernelDrops        uint64
	KernelQueueFreezes uint64
	FramesReceived     uint64
	PacketsSaved       uint64
	WriteErrors        uint64
	WriteFailed        bool
	MalformedFrames    uint64
	Rollovers          uint64
	CurrentFileBytes   int64
	FreeDiskBytes      uint64
	MaxFileBytes       int64
	MinFreeBytes       uint64
	StorageLow         bool
}

func configureCaptureStorage(maxFileBytes int64, minFreeBytes uint64) {
	if maxFileBytes < 0 {
		maxFileBytes = 0
	}
	captureMaxFileBytes.Store(maxFileBytes)
	captureMinFreeBytes.Store(minFreeBytes)
	captureStorageLow.Store(false)
}

func resetCaptureDiagnostics() {
	kernelPackets.Store(0)
	kernelDrops.Store(0)
	kernelQueueFreezes.Store(0)
	framesReceived.Store(0)
	captureWriteErrors.Store(0)
	captureWriteFailed.Store(false)
	ringMalformedFrames.Store(0)
	captureRollovers.Store(0)
	captureFreeBytes.Store(0)
	captureStorageLow.Store(false)
}

func noteFrameReceived() {
	framesReceived.Add(1)
}

func noteCaptureWriteError() {
	captureWriteErrors.Add(1)
	captureWriteFailed.Store(true)
	captureRunning.Store(false)
}

func noteMalformedRingFrame() {
	ringMalformedFrames.Add(1)
}

func accumulatePacketSocketStats(stats packetSocketStats) {
	kernelPackets.Add(uint64(stats.Packets))
	kernelDrops.Add(uint64(stats.Drops))
	kernelQueueFreezes.Add(uint64(stats.Freezes))
}

func readPacketSocketStats(fd int, ringV3 bool) (packetSocketStats, error) {
	var stats packetSocketStats
	buf := make([]byte, 12)
	length := uint32(len(buf))
	_, _, errno := unix.Syscall6(
		unix.SYS_GETSOCKOPT,
		uintptr(fd), uintptr(solPacket), uintptr(packetStatisticsOption),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&length)), 0,
	)
	if errno != 0 {
		return stats, errno
	}
	if length < 8 {
		return stats, fmt.Errorf("PACKET_STATISTICS returned %d bytes", length)
	}
	stats.Packets = binary.LittleEndian.Uint32(buf[0:4])
	stats.Drops = binary.LittleEndian.Uint32(buf[4:8])
	if ringV3 && length >= 12 {
		stats.Freezes = binary.LittleEndian.Uint32(buf[8:12])
	}
	return stats, nil
}

func refreshPacketSocketStats(fd int, ringV3 bool) error {
	stats, err := readPacketSocketStats(fd, ringV3)
	if err != nil {
		return err
	}
	accumulatePacketSocketStats(stats)
	return nil
}

func availableDiskBytes(path string) (uint64, error) {
	if path == "" {
		path = "."
	}
	info, err := os.Stat(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return 0, err
		}
		path = filepath.Dir(path)
	} else if !info.IsDir() {
		path = filepath.Dir(path)
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return 0, fmt.Errorf("statfs %s: %w", path, err)
	}
	return uint64(stat.Bavail) * uint64(stat.Bsize), nil
}

func refreshCaptureStorage(path string) (uint64, error) {
	free, err := availableDiskBytes(path)
	if err != nil {
		return 0, err
	}
	captureFreeBytes.Store(free)
	minimum := captureMinFreeBytes.Load()
	captureStorageLow.Store(minimum > 0 && free < minimum)
	return free, nil
}

func captureStorageAllowsWrite(path string) error {
	minimum := captureMinFreeBytes.Load()
	if minimum == 0 {
		captureStorageLow.Store(false)
		return nil
	}
	free, err := refreshCaptureStorage(path)
	if err != nil {
		return err
	}
	if free < minimum {
		return fmt.Errorf("free storage %s is below the configured minimum %s", formatStorageBytes(int64(free)), formatStorageBytes(int64(minimum)))
	}
	return nil
}

func captureDiagnosticsSnapshot() captureDiagnostics {
	var fileBytes int64
	frameMu.RLock()
	if pcapWriter != nil {
		fileBytes = pcapWriter.Size()
	}
	frameMu.RUnlock()
	return captureDiagnostics{
		KernelPackets:      kernelPackets.Load(),
		KernelDrops:        kernelDrops.Load(),
		KernelQueueFreezes: kernelQueueFreezes.Load(),
		FramesReceived:     framesReceived.Load(),
		PacketsSaved:       atomic.LoadUint64(&packetsWritten),
		WriteErrors:        captureWriteErrors.Load(),
		WriteFailed:        captureWriteFailed.Load(),
		MalformedFrames:    ringMalformedFrames.Load(),
		Rollovers:          captureRollovers.Load(),
		CurrentFileBytes:   fileBytes,
		FreeDiskBytes:      captureFreeBytes.Load(),
		MaxFileBytes:       captureMaxFileBytes.Load(),
		MinFreeBytes:       captureMinFreeBytes.Load(),
		StorageLow:         captureStorageLow.Load(),
	}
}

func packetSocketStatsTicker(fd int, ringV3 bool, stop <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if err := refreshPacketSocketStats(fd, ringV3); err != nil {
					log.Printf("packet socket statistics: %v", err)
				}
			}
		}
	}()
}

func captureStorageTicker(ctl *Controller, stop <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				path := currentCapturePath()
				if path == "" {
					path = storage.PcapDir
				}
				_, err := refreshCaptureStorage(path)
				if err != nil {
					log.Printf("capture storage check: %v", err)
					continue
				}
				if captureStorageLow.Load() {
					wasRunning := ctl.Running()
					ctl.SetRunning(false)
					if wasRunning {
						log.Printf("capture paused: free storage is below %s", formatStorageBytes(int64(captureMinFreeBytes.Load())))
					}
				} else if captureWriteFailed.Load() {
					wasRunning := ctl.Running()
					ctl.SetRunning(false)
					if wasRunning {
						log.Printf("capture paused after a PCAPNG write error")
					}
				}
			}
		}
	}()
}
