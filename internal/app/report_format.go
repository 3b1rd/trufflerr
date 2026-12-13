package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"trufflerr/internal/storage"
)

// report_format.go renders a TrafficReport / CaptureReport as titled sections
// of label/value rows. The LCD menu and the text export both consume the same
// sections, so what the operator sees on the device and what lands in the
// exported file can never drift apart.

type reportRow struct {
	Label string
	Value string
}

type reportSection struct {
	Title string
	Rows  []reportRow
}

func formatBitrate(bps float64) string {
	switch {
	case bps <= 0:
		return "0 b/s"
	case bps < 1e3:
		return fmt.Sprintf("%.0f b/s", bps)
	case bps < 1e6:
		return fmt.Sprintf("%.1f kb/s", bps/1e3)
	default:
		return fmt.Sprintf("%.2f Mb/s", bps/1e6)
	}
}

func formatDuration(sec float64) string {
	if sec <= 0 {
		return "0s"
	}
	d := time.Duration(sec * float64(time.Second)).Round(time.Second)
	if d < time.Second {
		return "<1s"
	}
	h := int(d / time.Hour)
	m := int(d % time.Hour / time.Minute)
	s := int(d % time.Minute / time.Second)
	switch {
	case h > 0:
		return fmt.Sprintf("%dh%02dm", h, m)
	case m > 0:
		return fmt.Sprintf("%dm%02ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func formatShare(part, total uint64) string {
	if total == 0 {
		return "0%"
	}
	pct := float64(part) * 100 / float64(total)
	if pct > 0 && pct < 1 {
		return "<1%"
	}
	return fmt.Sprintf("%.0f%%", pct)
}

func formatTimeOrNA(t time.Time) string {
	if t.IsZero() {
		return "n/a"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// trafficSections renders the packet-level part of a report.
func trafficSections(r TrafficReport) []reportSection {
	summary := reportSection{Title: "Summary", Rows: []reportRow{
		{"Packets", formatCount(r.Packets)},
		{"Bytes", formatStorageBytes(int64(r.Bytes))},
		{"Duration", formatDuration(r.DurationSec)},
		{"Avg rate", fmt.Sprintf("%.1f pkt/s", r.AvgPPS)},
		{"Avg thrpt", formatBitrate(r.AvgBitsPerSec)},
		{"Peak rate", fmt.Sprintf("%d pkt/s", r.PeakPPS)},
		{"First", formatTimeOrNA(r.First)},
		{"Last", formatTimeOrNA(r.Last)},
		{"Src MACs", uniqueLabel(r.UniqueMACs, r.Truncated)},
		{"Src IPs", uniqueLabel(r.UniqueIPs, r.Truncated)},
	}}
	if len(r.VLANs) > 0 {
		ids := make([]string, 0, len(r.VLANs))
		for _, id := range r.VLANs {
			ids = append(ids, strconv.Itoa(int(id)))
		}
		summary.Rows = append(summary.Rows, reportRow{"VLANs", strings.Join(ids, ",")})
	}

	sections := []reportSection{summary}
	if s := namedSection("Protocols", r.Protocols, r.Packets, 0); len(s.Rows) > 0 {
		sections = append(sections, s)
	}
	if s := namedSection("Frame types", r.Frames, r.Packets, 0); len(s.Rows) > 1 {
		sections = append(sections, s)
	}
	sizes := reportSection{Title: "Frame sizes"}
	for _, b := range r.Sizes {
		if b.Packets > 0 {
			sizes.Rows = append(sizes.Rows, reportRow{b.Range, formatCount(b.Packets) + " " + formatShare(b.Packets, r.Packets)})
		}
	}
	if len(sizes.Rows) > 0 {
		sections = append(sections, sizes)
	}
	if len(r.Talkers) > 0 {
		s := reportSection{Title: "Top talkers"}
		for _, t := range r.Talkers {
			s.Rows = append(s.Rows, reportRow{t.Endpoint, fmt.Sprintf("%s tx %s rx", formatStorageBytes(int64(t.TxBytes)), formatStorageBytes(int64(t.RxBytes)))})
		}
		sections = append(sections, s)
	}
	if len(r.Conversations) > 0 {
		s := reportSection{Title: "Top conversations"}
		for _, c := range r.Conversations {
			s.Rows = append(s.Rows, reportRow{c.A + " <> " + c.B, fmt.Sprintf("%s %s %s", c.Proto, formatCount(c.Packets), formatStorageBytes(int64(c.Bytes)))})
		}
		sections = append(sections, s)
	}
	if len(r.Domains) > 0 {
		s := reportSection{Title: "Top DNS queries"}
		for _, d := range r.Domains {
			s.Rows = append(s.Rows, reportRow{d.Name, formatCount(d.Packets)})
		}
		s.Rows = append(s.Rows, reportRow{"Queries/Replies", fmt.Sprintf("%s/%s", formatCount(r.DNSQueries), formatCount(r.DNSResponses))})
		sections = append(sections, s)
	}
	if r.TCP.SYN+r.TCP.SYNACK+r.TCP.RST+r.TCP.FIN > 0 {
		sections = append(sections, reportSection{Title: "TCP flags", Rows: []reportRow{
			{"SYN", formatCount(r.TCP.SYN)}, {"SYN-ACK", formatCount(r.TCP.SYNACK)},
			{"FIN", formatCount(r.TCP.FIN)}, {"RST", formatCount(r.TCP.RST)},
		}})
	}
	if r.RSSI != nil || len(r.Channels) > 0 {
		s := reportSection{Title: "Radio"}
		if r.RSSI != nil {
			s.Rows = append(s.Rows,
				reportRow{"RSSI avg", fmt.Sprintf("%.0f dBm", r.RSSI.Avg)},
				reportRow{"RSSI min/max", fmt.Sprintf("%d/%d dBm", r.RSSI.Min, r.RSSI.Max)})
		}
		for i, c := range r.Channels {
			if i == 8 {
				break
			}
			s.Rows = append(s.Rows, reportRow{"Channel " + strconv.Itoa(c.Channel), formatCount(c.Packets) + " " + formatShare(c.Packets, r.Packets)})
		}
		sections = append(sections, s)
	}
	return sections
}

func uniqueLabel(n int, truncated bool) string {
	if truncated {
		return strconv.Itoa(n) + "+"
	}
	return strconv.Itoa(n)
}

func namedSection(title string, rows []NamedStat, total uint64, limit int) reportSection {
	s := reportSection{Title: title}
	for i, row := range rows {
		if limit > 0 && i == limit {
			break
		}
		s.Rows = append(s.Rows, reportRow{row.Name, formatCount(row.Packets) + " " + formatShare(row.Packets, total)})
	}
	return s
}

// accessPointSections renders the Wi-Fi survey part of a report.
func accessPointSections(aps []APRecord, security []NamedStat, load []ChannelStat) []reportSection {
	if len(aps) == 0 {
		return nil
	}
	sections := []reportSection{{Title: "Wi-Fi survey", Rows: []reportRow{{"Access points", strconv.Itoa(len(aps))}}}}
	if len(security) > 0 {
		s := reportSection{Title: "AP security"}
		for _, sec := range security {
			s.Rows = append(s.Rows, reportRow{sec.Name, strconv.FormatUint(sec.Packets, 10)})
		}
		sections = append(sections, s)
	}
	if len(load) > 0 {
		s := reportSection{Title: "APs per channel"}
		for _, ch := range load {
			s.Rows = append(s.Rows, reportRow{"Channel " + strconv.Itoa(ch.Channel), strconv.FormatUint(ch.Packets, 10)})
		}
		sections = append(sections, s)
	}
	list := reportSection{Title: "Access points"}
	for _, ap := range aps {
		list.Rows = append(list.Rows, reportRow{ap.SSID, fmt.Sprintf("ch%d %s %ddBm %dc", ap.Channel, ap.Security, ap.RSSI, ap.Clients)})
	}
	return append(sections, list)
}

// captureSections is every section of a file report.
func captureSections(r CaptureReport) []reportSection {
	head := reportSection{Title: "File", Rows: []reportRow{
		{"Name", r.File},
		{"Size", formatStorageBytes(r.SizeBytes)},
		{"Link", strings.Join(r.Links, ", ")},
	}}
	if r.Skipped > 0 {
		head.Rows = append(head.Rows, reportRow{"Skipped", formatCount(r.Skipped)})
	}
	if r.Warning != "" {
		head.Rows = append(head.Rows, reportRow{"Warning", r.Warning})
	}
	sections := append([]reportSection{head}, trafficSections(r.Traffic)...)
	return append(sections, accessPointSections(r.AccessPoint, r.Security, r.ChannelLoad)...)
}

// formatReportText renders sections as a plain-text document.
func formatReportText(title string, sections []reportSection) string {
	var b strings.Builder
	b.WriteString(title + "\n" + strings.Repeat("=", len(title)) + "\n")
	for _, s := range sections {
		b.WriteString("\n" + s.Title + "\n" + strings.Repeat("-", len(s.Title)) + "\n")
		width := 0
		for _, row := range s.Rows {
			if n := len([]rune(row.Label)); n > width && n <= 40 {
				width = n
			}
		}
		for _, row := range s.Rows {
			pad := width - len([]rune(row.Label))
			if pad < 0 {
				pad = 0
			}
			b.WriteString(row.Label + strings.Repeat(" ", pad) + "  " + row.Value + "\n")
		}
	}
	return b.String()
}

// exportCaptureReport writes <capture>.report.txt and .report.json next to
// the other exports and returns the text file's path. Files are written
// atomically so a power cut never leaves half a report behind.
func exportCaptureReport(r CaptureReport) (string, error) {
	dir := filepath.Join(storage.PcapDir, "exports")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create export directory: %w", err)
	}
	stem := strings.TrimSuffix(r.File, filepath.Ext(r.File))
	if stem == "" || stem == "." || strings.ContainsAny(stem, `/\`) {
		return "", fmt.Errorf("invalid report name %q", r.File)
	}
	jsonBytes, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	textPath := filepath.Join(dir, stem+".report.txt")
	text := formatReportText("Trufflerr capture report: "+r.File, captureSections(r))
	if err := writeFileAtomic(textPath, []byte(text)); err != nil {
		return "", err
	}
	if err := writeFileAtomic(filepath.Join(dir, stem+".report.json"), append(jsonBytes, '\n')); err != nil {
		return "", err
	}
	return textPath, nil
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
