package app

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// capture_report.go analyzes a finalized PCAPNG file end to end. The previous
// file browser decoded only the last packet; this produces the same report the
// live session shows (protocol mix, talkers, DNS names, access points, ...)
// from any capture on disk.
//
// Analysis streams the file once with constant memory, runs on a background
// goroutine so the LCD stays responsive, can be cancelled, and tolerates the
// truncated tail a power cut leaves behind: everything readable before the
// damage is reported together with a warning.

// CaptureReport is the result of analyzing one capture file.
type CaptureReport struct {
	File        string        `json:"file"`
	SizeBytes   int64         `json:"size_bytes"`
	Links       []string      `json:"link_types"`
	Traffic     TrafficReport `json:"traffic"`
	AccessPoint []APRecord    `json:"access_points,omitempty"`
	Security    []NamedStat   `json:"ap_security,omitempty"`
	ChannelLoad []ChannelStat `json:"ap_channel_load,omitempty"`
	Skipped     uint64        `json:"skipped_packets"`
	Warning     string        `json:"warning,omitempty"`
	Partial     bool          `json:"partial"`
	Generated   time.Time     `json:"generated"`
	Version     string        `json:"trufflerr_version"`
}

func linkTypeName(lt uint16) string {
	switch lt {
	case linkTypeEthernet:
		return "Ethernet"
	case linkTypeIEEE80211Radiotap:
		return "802.11 radiotap"
	}
	return "linktype " + strconv.Itoa(int(lt))
}

// frameDecoder turns raw captured link-layer bytes into PacketInfo and feeds
// the Wi-Fi inventory. Both the live receiver and offline analysis can use it.
type frameDecoder struct {
	inv *apInventory
}

// decodeWiFi decodes a radiotap-prefixed 802.11 frame. ok is false when the
// radiotap header is unusable. hintChannel is used only if the header carries
// no channel information.
func (fd frameDecoder) decodeWiFi(frame []byte, hintChannel int, at time.Time) (PacketInfo, bool) {
	if len(frame) < 8 || frame[0] != 0 {
		return PacketInfo{}, false
	}
	rtLen := int(binary.LittleEndian.Uint16(frame[2:4]))
	if rtLen < 8 || rtLen > len(frame) {
		return PacketInfo{}, false
	}
	rt := frame[:rtLen]
	rssi, hasRSSI := extractRSSI(rt)
	freq, _ := extractRadiotapFrequency(rt)
	channel := channelFromFrequency(freq)
	if channel == 0 {
		channel = hintChannel
	}
	info := decodePacketInfo(frame, rtLen, rssi, hasRSSI, channel)
	if !at.IsZero() {
		info.At = at
	}
	if fd.inv != nil {
		d := frame[rtLen:]
		if len(d) >= 24 {
			fc := binary.LittleEndian.Uint16(d[0:2])
			switch (fc >> 2) & 0x3 {
			case frameTypeMgmt:
				fd.inv.ObserveBeacon(d, rssi, freq, hintChannel, info.At)
				fd.inv.ObserveAssociation(d)
			case frameTypeData:
				fd.inv.ObserveStation(d)
			}
		}
	}
	return info, true
}

// analyzeCapture streams path through the analysis engine. progress, when not
// nil, is called periodically with bytes consumed and the file size.
func analyzeCapture(ctx context.Context, path string, progress func(done, total int64)) (CaptureReport, error) {
	report := CaptureReport{
		File: filepath.Base(path), Generated: time.Now(), Version: releaseVersion,
	}
	f, err := os.Open(path)
	if err != nil {
		return report, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return report, err
	}
	report.SizeBytes = st.Size()

	reader := newPcapngReader(f)
	analyzer := newTrafficAnalyzer()
	inv := newAPInventory()
	dec := frameDecoder{inv: inv}
	links := make(map[uint16]bool)
	var linkOrder []uint16

	const checkEvery = 256
	var n uint64
	for {
		if n%checkEvery == 0 {
			if ctx.Err() != nil {
				report.Partial = true
				report.Warning = "analysis cancelled"
				break
			}
			if progress != nil {
				progress(reader.Offset(), report.SizeBytes)
			}
		}
		pkt, err := reader.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				if n == 0 && reader.Offset() == 0 {
					return report, err
				}
				report.Partial = true
				report.Warning = "stopped at damaged data: " + err.Error()
			}
			break
		}
		n++
		if !links[pkt.LinkType] {
			links[pkt.LinkType] = true
			linkOrder = append(linkOrder, pkt.LinkType)
		}
		switch pkt.LinkType {
		case linkTypeIEEE80211Radiotap:
			info, ok := dec.decodeWiFi(pkt.Data, 0, pkt.Time)
			if !ok {
				report.Skipped++
				continue
			}
			analyzer.Add(info)
		case linkTypeEthernet:
			info := decodeEthernetPacketInfo(pkt.Data)
			if !pkt.Time.IsZero() {
				info.At = pkt.Time
			}
			analyzer.Add(info)
		default:
			report.Skipped++
		}
	}
	if progress != nil {
		progress(reader.Offset(), report.SizeBytes)
	}
	for _, lt := range linkOrder {
		report.Links = append(report.Links, linkTypeName(lt))
	}
	report.Traffic = analyzer.Report()
	report.AccessPoint = inv.Snapshot(APSortSignal)
	report.Security = securityCounts(report.AccessPoint)
	report.ChannelLoad = channelOccupancy(report.AccessPoint)
	return report, nil
}

// ------------------------------------------------------------------ jobs

// analysisJob is one background file analysis.
type analysisJob struct {
	key    string
	path   string
	cancel context.CancelFunc

	doneBytes  atomic.Int64
	totalBytes atomic.Int64
	finished   atomic.Bool

	mu     sync.Mutex
	report CaptureReport
	err    error
}

// jobState is a point-in-time view of a job for display.
type jobState struct {
	Finished bool
	Percent  int
	Err      error
	Report   CaptureReport
}

func (j *analysisJob) state() jobState {
	if !j.finished.Load() {
		pct := 0
		if total := j.totalBytes.Load(); total > 0 {
			pct = int(j.doneBytes.Load() * 100 / total)
		}
		if pct > 99 {
			pct = 99
		}
		return jobState{Percent: pct}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return jobState{Finished: true, Percent: 100, Err: j.err, Report: j.report}
}

// analysisManager runs at most one analysis at a time (a Pi Zero has one slow
// core and little RAM) and caches finished results keyed by path, size and
// modification time so re-opening a file does not rescan it.
type analysisManager struct {
	mu    sync.Mutex
	jobs  map[string]*analysisJob
	order []string
	limit int
	run   func(ctx context.Context, path string, progress func(done, total int64)) (CaptureReport, error)
}

func newAnalysisManager(limit int) *analysisManager {
	if limit < 1 {
		limit = 1
	}
	return &analysisManager{jobs: make(map[string]*analysisJob), limit: limit, run: analyzeCapture}
}

var captureAnalysis = newAnalysisManager(4)

func analysisKey(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s|%d|%d", path, st.Size(), st.ModTime().UnixNano()), nil
}

// get returns the cached or running job for path, starting one if needed.
func (m *analysisManager) get(path string) (*analysisJob, error) {
	key, err := analysisKey(path)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[key]; ok {
		return j, nil
	}
	// Cancel any other analysis still running: one at a time.
	for _, other := range m.jobs {
		if !other.finished.Load() {
			other.cancel()
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &analysisJob{key: key, path: path, cancel: cancel}
	m.jobs[key] = j
	m.order = append(m.order, key)
	m.evictLocked()
	go func() {
		defer cancel()
		report, err := m.run(ctx, path, func(done, total int64) {
			j.doneBytes.Store(done)
			j.totalBytes.Store(total)
		})
		j.mu.Lock()
		j.report, j.err = report, err
		j.mu.Unlock()
		j.finished.Store(true)
		if ctx.Err() != nil {
			// A cancelled run is not a result worth caching.
			m.discard(j)
		}
	}()
	return j, nil
}

func (m *analysisManager) discard(j *analysisJob) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.jobs[j.key] != j {
		return
	}
	delete(m.jobs, j.key)
	for i, key := range m.order {
		if key == j.key {
			m.order = append(m.order[:i], m.order[i+1:]...)
			break
		}
	}
}

func (m *analysisManager) evictLocked() {
	for len(m.order) > m.limit {
		oldest := m.order[0]
		m.order = m.order[1:]
		if j, ok := m.jobs[oldest]; ok {
			j.cancel()
			delete(m.jobs, oldest)
		}
	}
}

// forget drops every cached job for path (after the file is deleted).
func (m *analysisManager) forget(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.order[:0]
	for _, key := range m.order {
		if j := m.jobs[key]; j != nil && j.path == path {
			j.cancel()
			delete(m.jobs, key)
			continue
		}
		kept = append(kept, key)
	}
	m.order = kept
}
