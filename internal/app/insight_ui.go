package app

import (
	"fmt"
	"log"
	"strconv"

	"trufflerr/internal/storage"
)

// insight_ui.go holds the LCD menus for the analysis features: the live
// Session report, the Wi-Fi access point survey and per-file capture reports.
// Rows come from report_format.go, the same source the text export uses.

func rowItems(rows []reportRow) []*menuItem {
	items := make([]*menuItem, 0, len(rows))
	for _, row := range rows {
		v := row.Value
		items = append(items, valueItem(iconBars, row.Label, func() string { return v }))
	}
	return items
}

// sectionFolders turns report sections into one folder per section. Each
// folder shows its row count, so the operator sees what is inside.
func sectionFolders(sections []reportSection) []*menuItem {
	items := make([]*menuItem, 0, len(sections))
	for _, s := range sections {
		section := s
		f := folder(section.Title, iconFolder, rowItems(section.Rows)...)
		f.value = func() string { return strconv.Itoa(len(section.Rows)) }
		items = append(items, f)
	}
	return items
}

// sessionFolder is the live statistics report. It is rebuilt every time it is
// opened, so re-entering shows fresh numbers.
func (u *ui) sessionFolder() *menuItem {
	item := folder("Session stats", iconGrid)
	item.value = func() string {
		r, _ := liveSession.report()
		return formatCount(r.Packets)
	}
	item.childrenFn = func() []*menuItem {
		r, started := liveSession.report()
		items := []*menuItem{
			valueItem(iconClock, "Since", func() string { return formatTimeOrNA(started) }),
			u.liveMonitorItem(),
			u.confirmItem(iconTrash, "Reset session", func() {
				liveSession.reset()
				liveAPs.Reset()
				u.setNotice("SESSION RESET")
			}),
		}
		items[2].hint = "OKx2:clear stats+APs"
		if r.Packets == 0 {
			return append(items, noNetworkData("No traffic yet")...)
		}
		return append(items, sectionFolders(trafficSections(r))...)
	}
	return item
}

func (u *ui) liveMonitorItem() *menuItem {
	ctl := u.ctl
	return &menuItem{
		icon: staticIcon(iconRadio), label: "Live monitor", adjustable: true,
		value: func() string {
			if ctl.LiveMonitor() {
				return "ON"
			}
			return "OFF"
		},
		do: func(a action) {
			if a == actLeft || a == actRight || a == actPress {
				ctl.SetLiveMonitor(!ctl.LiveMonitor())
			}
		},
		hint: "L/R:analyse while idle",
	}
}

// wifiFolder lists access points seen by the receiver.
func (u *ui) wifiFolder() *menuItem {
	item := folder("Wi-Fi APs", iconWifi)
	item.value = func() string { return countLabel(liveAPs.Len()) }
	item.childrenFn = func() []*menuItem {
		aps := liveAPs.Snapshot(u.apSort)
		sortItem := &menuItem{
			icon: staticIcon(iconFilter), label: "Sort", adjustable: true,
			value: func() string { return u.apSort.String() },
			do: func(a action) {
				switch a {
				case actLeft:
					u.apSort = (u.apSort + 2) % 3
				case actRight, actPress:
					u.apSort = (u.apSort + 1) % 3
				}
			},
			hint: "L/R:sort (re-open)",
		}
		if len(aps) == 0 {
			return append([]*menuItem{sortItem}, noNetworkData("No access points")...)
		}
		items := []*menuItem{sortItem}
		// Survey, security and per-channel summaries first; the full list of
		// access points follows as individual entries.
		sections := accessPointSections(aps, securityCounts(aps), channelOccupancy(aps))
		items = append(items, sectionFolders(sections[:len(sections)-1])...)
		for _, ap := range capRecords(aps) {
			items = append(items, apItem(ap))
		}
		return items
	}
	return item
}

func apItem(ap APRecord) *menuItem {
	label := ap.SSID
	if ap.Hidden {
		label = "<hidden> " + ap.BSSID[9:]
	}
	return entry(label, iconWifi,
		valueItem(iconWifi, "SSID", func() string { return ap.SSID }),
		valueItem(iconWifi, "BSSID", func() string { return ap.BSSID }),
		valueItem(iconFolder, "Vendor", func() string { return fallback(ap.Vendor, "n/a") }),
		valueItem(iconRadio, "Channel", func() string {
			return fmt.Sprintf("%d %s", ap.Channel, ap.Band)
		}),
		valueItem(iconFilter, "Security", func() string { return ap.Security }),
		valueItem(iconFilter, "PMF", func() string { return fallback(ap.PMF, "none") }),
		valueItem(iconBars, "Signal", func() string { return fmt.Sprintf("%d dBm", ap.RSSI) }),
		valueItem(iconBars, "Best signal", func() string { return fmt.Sprintf("%d dBm", ap.BestRSSI) }),
		valueItem(iconBars, "Beacons", func() string { return formatCount(ap.Beacons) }),
		valueItem(iconWifi, "Stations", func() string { return strconv.Itoa(ap.Clients) }),
		valueItem(iconClock, "First seen", func() string { return formatSeen(ap.FirstSeen) }),
		valueItem(iconClock, "Last seen", func() string { return formatSeen(ap.LastSeen) }),
	)
}

// captureFileItem builds the folder for one finalized capture: analysis
// status, the full report as section folders, and report export.
func (u *ui) captureFileItem(file captureFileEntry) *menuItem {
	status := func() (jobState, bool) {
		job, err := captureAnalysis.get(file.Path)
		if err != nil {
			return jobState{Err: err, Finished: true}, false
		}
		return job.state(), true
	}
	statusItem := &menuItem{icon: staticIcon(iconBars), label: "Analysis", value: func() string {
		st, ok := status()
		switch {
		case !ok || st.Err != nil:
			return "ERR"
		case !st.Finished:
			return strconv.Itoa(st.Percent) + "%"
		case st.Report.Partial:
			return "PARTIAL"
		}
		return "READY"
	}, hint: "re-open when READY"}

	reportFolder := folder("Report", iconGrid)
	reportFolder.value = nil
	reportFolder.childrenFn = func() []*menuItem {
		st, ok := status()
		if !ok || st.Err != nil {
			return noNetworkData("Cannot read file")
		}
		if !st.Finished {
			return noNetworkData(fmt.Sprintf("Analyzing %d%%...", st.Percent))
		}
		return sectionFolders(captureSections(st.Report))
	}

	exportReport := u.confirmItem(iconCheck, "Export report", func() {
		st, ok := status()
		if !ok || !st.Finished || st.Err != nil {
			u.setNotice("REPORT NOT READY")
			return
		}
		path, err := exportCaptureReport(st.Report)
		if err != nil {
			u.setNotice("EXPORT ERROR")
			log.Printf("export report: %v", err)
			return
		}
		u.invalidateStorageStats()
		u.setNotice("REPORT SAVED")
		log.Printf("capture report written to %s (and .json) in %s", path, storage.PcapDir)
	})
	exportReport.hint = "OKx2:txt+json to exports"

	f := folder(compactLCDValue(file.Name, 23), iconFolder,
		statusItem,
		valueItem(iconFolder, "Size", func() string { return formatStorageBytes(file.Size) }),
		valueItem(iconClock, "Modified", func() string { return file.ModTime.Format("01-02 15:04") }),
		reportFolder,
		exportReport,
	)
	f.value = nil
	return f
}
