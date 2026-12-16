package app

import (
	"fmt"
	"log"
	"strconv"
	"time"

	"trufflerr/internal/storage"
)

// insight_ui.go holds the LCD menus for the analysis features: the live
// Session report, the Wi-Fi access point survey and per-file capture reports.
// Rows come from report_format.go, the same source the text export uses.

func rowItems(rows []reportRow) []*menuItem {
	items := make([]*menuItem, 0, len(rows))
	for _, row := range rows {
		v := row.Value
		items = append(items, valueItem(iconDot, row.Label, func() string { return v }))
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
	item := folder("Session stats", iconBars)
	item.value = func() string {
		r, _ := liveSession.report()
		return formatCount(r.Packets)
	}
	item.childrenFn = func() []*menuItem {
		r, _ := liveSession.report()
		items := []*menuItem{
			u.confirmItem(iconReset, "Reset session", func() {
				liveSession.reset()
				liveAPs.Reset()
				liveWiFiSecurity.reset()
				u.setNotice("SESSION RESET")
			}),
		}
		items[0].hint = "OKx2:reset all"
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
		icon: staticIcon(iconEye), label: "Live monitor", adjustable: true,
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
		hint: "L/R:live when idle",
	}
}

// wifiFolder lists access points seen by the receiver.
func (u *ui) wifiFolder() *menuItem {
	item := folder("Wi-Fi APs", iconWifi)
	item.value = func() string {
		if u.ctl.InterfaceKind() == interfaceKindEthernet {
			return "n/a"
		}
		return countLabel(liveAPs.Len())
	}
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
				u.reloadPage()
			},
			hint: "L/R:sort",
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

// bssidTail is the last three octets of a BSSID ("dd:ee:ff"), enough to tell
// hidden networks apart on a 24-character row.
func bssidTail(bssid string) string {
	if len(bssid) > 9 {
		return bssid[9:]
	}
	return bssid
}

func apItem(ap APRecord) *menuItem {
	label := ap.SSID
	if ap.Hidden {
		label = "<hidden> " + bssidTail(ap.BSSID)
	}
	return entry(label, iconWifi,
		valueItem(iconWifi, "SSID", func() string { return ap.SSID }),
		valueItem(iconHash, "BSSID", func() string { return ap.BSSID }),
		valueItem(iconBuilding, "Vendor", func() string { return fallback(ap.Vendor, "n/a") }),
		valueItem(iconSpectrum, "Channel", func() string {
			return fmt.Sprintf("%d %s", ap.Channel, ap.Band)
		}),
		valueItem(iconShield, "Security", func() string { return ap.Security }),
		valueItem(iconShield, "PMF", func() string { return fallback(ap.PMF, "none") }),
		valueItem(iconSignal, "Signal", func() string { return fmt.Sprintf("%d dBm", ap.RSSI) }),
		valueItem(iconSignal, "Best signal", func() string { return fmt.Sprintf("%d dBm", ap.BestRSSI) }),
		valueItem(iconAntenna, "Beacons", func() string { return formatCount(ap.Beacons) }),
		valueItem(iconPerson, "Stations", func() string { return strconv.Itoa(ap.Clients) }),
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
	statusItem := &menuItem{icon: staticIcon(iconAnalyzer), label: "Analysis", value: func() string {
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
	}, hint: "reopen if READY"}

	reportFolder := folder("Report", iconList)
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

	exportReport := u.confirmItem(iconExport, "Export report", func() {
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
	exportReport.hint = "OKx2:txt+json"

	f := folder(compactLCDValue(file.Name, 23), iconDoc,
		statusItem,
		valueItem(iconRuler, "Size", func() string { return formatStorageBytes(file.Size) }),
		valueItem(iconClock, "Modified", func() string { return file.ModTime.Format("01-02 15:04") }),
		reportFolder,
		exportReport,
	)
	f.value = nil
	return f
}

// wifiSecurityFolder keeps the LCD view compact: a quiet interface summary,
// one grouped frame-activity list, and one grouped AP-profile list.
func (u *ui) wifiSecurityFolder() *menuItem {
	item := folder("Security", iconShield)
	item.value = func() string {
		switch u.ctl.InterfaceKind() {
		case interfaceKindEthernet:
			return "Ethernet"
		case interfaceKindWiFi:
			return "Wi-Fi"
		default:
			return "—"
		}
	}
	item.childrenFn = func() []*menuItem {
		conflicts := liveSSIDProfileMismatches()
		interfaceItem := valueItem(iconEye, "Interface", func() string {
			switch u.ctl.InterfaceKind() {
			case interfaceKindEthernet:
				return "Ethernet"
			case interfaceKindWiFi:
				return "Wi-Fi"
			default:
				return "—"
			}
		})

		frames := folder("Frame activity", iconPulse,
			valueItem(iconShield, "Deauth / 60s", func() string {
				return strconv.Itoa(liveWiFiSecurity.snapshot(time.Now()).DeauthLastMinute)
			}),
			valueItem(iconShield, "Disassoc / 60s", func() string {
				return strconv.Itoa(liveWiFiSecurity.snapshot(time.Now()).DisassocLastMinute)
			}),
			valueItem(iconShield, "Auth fails / 60s", func() string {
				return strconv.Itoa(liveWiFiSecurity.snapshot(time.Now()).AuthFailLastMinute)
			}),
			valueItem(iconPacket, "Probe bursts", func() string {
				return formatCount(liveWiFiSecurity.snapshot(time.Now()).ProbeReqBursts)
			}),
			valueItem(iconPacket, "Deauth total", func() string {
				return formatCount(liveWiFiSecurity.snapshot(time.Now()).DeauthTotal)
			}),
			valueItem(iconPulse, "Burst status", func() string {
				if liveWiFiSecurity.snapshot(time.Now()).DeauthBurstDetected {
					return "REVIEW"
				}
				return "QUIET"
			}),
		)

		profiles := folder("AP profiles", iconShield)
		profiles.value = func() string { return strconv.Itoa(len(conflicts)) }
		profiles.childrenFn = func() []*menuItem {
			if len(conflicts) == 0 {
				return noNetworkData("NONE")
			}
			out := make([]*menuItem, 0, len(conflicts))
			for _, conflict := range conflicts {
				c := conflict
				f := folder(compactLCDValue(c.SSID, 22), iconWarn)
				f.value = func() string { return strconv.Itoa(len(c.APs)) + " APs" }
				f.childrenFn = func() []*menuItem {
					rows := make([]*menuItem, 0, len(c.APs)*4)
					for _, ap := range c.APs {
						a := ap
						rows = append(rows, folder(bssidTail(a.BSSID), iconWifi,
							valueItem(iconHash, "BSSID", func() string { return a.BSSID }),
							valueItem(iconShield, "Security", func() string { return a.Security }),
							valueItem(iconShield, "PMF", func() string { return fallback(a.PMF, "not advertised") }),
							valueItem(iconSpectrum, "Channel", func() string { return strconv.Itoa(a.Channel) }),
						))
					}
					return rows
				}
				out = append(out, f)
			}
			return out
		}
		return []*menuItem{interfaceItem, frames, profiles}
	}
	return item
}
