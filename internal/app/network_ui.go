package app

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"trufflerr/internal/storage"
)

// networkItems lists the Network page. The interface filter scopes every
// list below it; the IP protocols share one folder so DHCP, DNS, ARP and
// IPv6 discovery are found in a single place.
func (u *ui) networkItems() []*menuItem {
	return []*menuItem{
		u.networkInterfaceFilterItem(),
		folder("Overview", iconWifi, u.networkOverviewItems(u.ctl)...),
		u.wifiFolder(),
		u.deviceExplorerFolder(),
		folder("IP Protocols", iconEthernet, u.dhcpFolder(), u.dnsFolder(), u.arpFolder(), u.ipv6Folder()),
		u.connectionsFolder(),
	}
}

// networkListLimit caps every Network list. Counts shown on folder rows
// use the same cap ("100+"), so a count never promises more rows than the
// list can show.
const networkListLimit = 100

func countLabel(n int) string {
	if n > networkListLimit {
		return strconv.Itoa(networkListLimit) + "+"
	}
	return strconv.Itoa(n)
}

func capRecords[T any](records []T) []T {
	if len(records) > networkListLimit {
		return records[:networkListLimit]
	}
	return records
}

func (u *ui) networkStats() [6]int {
	if !u.networkStatsAt.IsZero() && time.Since(u.networkStatsAt) < 3*time.Second {
		return u.networkCounts
	}
	f := u.networkInterfaceFilter
	u.networkCounts = [6]int{
		len(filterDevicesByInterface(networkDeviceRecords(500), f)),
		len(filterDHCPByInterface(networkDHCPRecords(500), f)),
		len(filterDNSByInterface(networkDNSRecords(500), f)),
		len(filterARPByInterface(networkARPRecords(500), f)),
		len(filterConversationsByInterface(networkConversationRecords(500), f)),
		len(filterIPv6ByInterface(networkIPv6Records(500), f)),
	}
	u.networkStatsAt = time.Now()
	return u.networkCounts
}

func (u *ui) ipv6Folder() *menuItem {
	item := folder("IPv6", iconEthernet)
	item.value = func() string { return countLabel(u.networkStats()[5]) }
	item.childrenFn = func() []*menuItem {
		records := capRecords(filterIPv6ByInterface(networkIPv6Records(500), u.networkInterfaceFilter))
		if len(records) == 0 {
			return noNetworkData("No IPv6 observations")
		}
		items := make([]*menuItem, 0, len(records))
		for _, record := range records {
			v := record
			label := v.Kind + " " + v.Address
			items = append(items, entry(label, iconEthernet,
				valueItem(iconEthernet, "Address", func() string { return v.Address }),
				valueItem(iconWifi, "MAC", func() string { return fallback(v.MAC, "n/a") }),
				valueItem(iconBars, "Type", func() string { return v.Kind }),
				valueItem(iconFolder, "Detail", func() string { return fallback(v.Detail, "n/a") }),
				valueItem(iconEthernet, "Interface", func() string { return fallback(v.Interface, "n/a") }),
				valueItem(iconBars, "Sightings", func() string { return formatCount(uint64(maxInt64(v.Count, 0))) }),
				valueItem(iconClock, "Last seen", func() string { return formatSeen(v.LastSeen) }),
			))
		}
		return items
	}
	return item
}

func (u *ui) networkInterfaceFilterItem() *menuItem {
	return &menuItem{
		icon: staticIcon(iconEthernet), label: "Interface filter", adjustable: true,
		value: func() string { return u.networkInterfaceFilter },
		do: func(a action) {
			if a != actLeft && a != actRight {
				return
			}
			options := u.networkInterfaceOptions()
			if len(options) < 2 {
				return
			}
			index := 0
			for i, option := range options {
				if option == u.networkInterfaceFilter {
					index = i
					break
				}
			}
			delta := 1
			if a == actLeft {
				delta = -1
			}
			index = (index + delta + len(options)) % len(options)
			u.networkInterfaceFilter = options[index]
			u.networkStatsAt = time.Time{}
			u.setNotice("FILTER " + options[index])
		},
		hint: "L/R:interface",
	}
}

func (u *ui) networkInterfaceOptions() []string {
	seen := map[string]bool{"ALL": true}
	if current := u.ctl.Interface(); current != "" {
		seen[current] = true
	}
	for _, record := range networkDeviceRecords(500) {
		if record.Interface != "" {
			seen[record.Interface] = true
		}
	}
	for _, record := range networkDHCPRecords(500) {
		if record.Interface != "" {
			seen[record.Interface] = true
		}
	}
	for _, record := range networkDNSRecords(500) {
		if record.Interface != "" {
			seen[record.Interface] = true
		}
	}
	for _, record := range networkARPRecords(500) {
		if record.Interface != "" {
			seen[record.Interface] = true
		}
	}
	for _, record := range networkConversationRecords(500) {
		if record.Interface != "" {
			seen[record.Interface] = true
		}
	}
	for _, record := range networkIPv6Records(500) {
		if record.Interface != "" {
			seen[record.Interface] = true
		}
	}
	options := make([]string, 0, len(seen))
	for value := range seen {
		options = append(options, value)
	}
	sort.Strings(options)
	return options
}

func filterDevicesByInterface(records []storage.DeviceRecord, iface string) []storage.DeviceRecord {
	return filterNetworkRecords(records, iface, func(v storage.DeviceRecord) string { return v.Interface })
}

func filterDHCPByInterface(records []storage.DHCPLeaseRecord, iface string) []storage.DHCPLeaseRecord {
	return filterNetworkRecords(records, iface, func(v storage.DHCPLeaseRecord) string { return v.Interface })
}

func filterDNSByInterface(records []storage.DNSRecord, iface string) []storage.DNSRecord {
	return filterNetworkRecords(records, iface, func(v storage.DNSRecord) string { return v.Interface })
}

func filterARPByInterface(records []storage.ARPRecord, iface string) []storage.ARPRecord {
	return filterNetworkRecords(records, iface, func(v storage.ARPRecord) string { return v.Interface })
}

func filterConversationsByInterface(records []storage.ConversationRecord, iface string) []storage.ConversationRecord {
	return filterNetworkRecords(records, iface, func(v storage.ConversationRecord) string { return v.Interface })
}

func filterNetworkRecords[T any](records []T, iface string, getInterface func(T) string) []T {
	if iface == "" || iface == "ALL" {
		return records
	}
	filtered := make([]T, 0, len(records))
	for _, record := range records {
		if getInterface(record) == iface {
			filtered = append(filtered, record)
		}
	}
	return filtered
}

func deviceListLabel(record storage.DeviceRecord) string {
	return record.MAC
}

func (u *ui) deviceExplorerFolder() *menuItem {
	item := folder("Devices", iconBars)
	item.value = func() string { return countLabel(u.networkStats()[0]) }
	item.childrenFn = func() []*menuItem {
		records := capRecords(filterDevicesByInterface(networkDeviceRecords(500), u.networkInterfaceFilter))
		if len(records) == 0 {
			return noNetworkData("No devices yet")
		}
		items := make([]*menuItem, 0, len(records))
		for _, record := range records {
			v := record
			isNew := !v.NewSince.IsZero() && time.Since(v.NewSince) >= 0 && time.Since(v.NewSince) <= time.Minute
			details := []*menuItem{
				valueItem(iconWifi, "MAC", func() string { return v.MAC }),
				valueItem(iconBars, "IP", func() string { return fallback(v.LastIP, "n/a") }),
				valueItem(iconGrid, "Vendor", func() string { return fallback(v.Vendor, "unknown") }),
				valueItem(iconFolder, "Hostname", func() string { return fallback(v.Hostname, "n/a") }),
				valueItem(iconEthernet, "Interface", func() string { return fallback(v.Interface, "n/a") }),
				valueItem(iconBars, "Sightings", func() string { return formatCount(uint64(maxInt64(v.Sightings, 0))) }),
				valueItem(iconClock, "First seen", func() string { return formatSeen(v.FirstSeen) }),
				valueItem(iconClock, "Last seen", func() string { return formatSeen(v.LastSeen) }),
			}
			if isNew {
				details = append(details, valueItem(iconClock, "Status", func() string { return "NEW" }))
			}
			items = append(items, entry(deviceListLabel(v), iconWifi, details...))
		}
		return items
	}
	return item
}

func (u *ui) dhcpFolder() *menuItem {
	item := folder("DHCP", iconGrid)
	item.value = func() string { return countLabel(u.networkStats()[1]) }
	item.childrenFn = func() []*menuItem {
		records := capRecords(filterDHCPByInterface(networkDHCPRecords(500), u.networkInterfaceFilter))
		if len(records) == 0 {
			return noNetworkData("No DHCP yet")
		}
		items := make([]*menuItem, 0, len(records))
		for _, record := range records {
			v := record
			label := v.Hostname
			if label == "" {
				label = v.ClientMAC
			}
			entry := entry(label, iconGrid,
				valueItem(iconWifi, "Client MAC", func() string { return v.ClientMAC }),
				valueItem(iconBars, "Client IP", func() string { return fallback(v.ClientIP, "pending") }),
				valueItem(iconBars, "Requested IP", func() string { return fallback(v.RequestedIP, "n/a") }),
				valueItem(iconEthernet, "Server", func() string { return fallback(v.ServerIP, "n/a") }),
				valueItem(iconFolder, "Hostname", func() string { return fallback(v.Hostname, "n/a") }),
				valueItem(iconGrid, "Message", func() string { return fallback(v.Message, "n/a") }),
				valueItem(iconClock, "Lease", func() string { return leaseDuration(v.LeaseSeconds) }),
				valueItem(iconEthernet, "Interface", func() string { return fallback(v.Interface, "n/a") }),
				valueItem(iconClock, "Last seen", func() string { return formatSeen(v.LastSeen) }),
			)
			items = append(items, entry)
		}
		return items
	}
	return item
}

func (u *ui) dnsFolder() *menuItem {
	item := folder("DNS", iconGrid)
	item.value = func() string { return countLabel(u.networkStats()[2]) }
	item.childrenFn = func() []*menuItem {
		records := capRecords(filterDNSByInterface(networkDNSRecords(500), u.networkInterfaceFilter))
		if len(records) == 0 {
			return noNetworkData("No DNS yet")
		}
		items := make([]*menuItem, 0, len(records))
		for _, record := range records {
			v := record
			label := v.QueryType + " " + v.Domain
			entry := entry(label, iconGrid,
				valueItem(iconWifi, "Client", func() string { return fallback(v.ClientIP, "n/a") }),
				valueItem(iconEthernet, "DNS server", func() string { return fallback(v.ServerIP, "n/a") }),
				valueItem(iconGrid, "Type", func() string { return fallback(v.QueryType, "unknown") }),
				valueItem(iconFolder, "Domain", func() string { return fallback(v.Domain, "n/a") }),
				valueItem(iconBars, "Answers", func() string { return fallback(v.Answers, "pending") }),
				valueItem(iconFilter, "RCode", func() string { return fallback(v.ResponseCode, "pending") }),
				valueItem(iconClock, "Response", func() string {
					if !v.IsResponse {
						return "pending"
					}
					return fmt.Sprintf("%d ms", v.ResponseMS)
				}),
				valueItem(iconEthernet, "Interface", func() string { return fallback(v.Interface, "n/a") }),
				valueItem(iconClock, "Seen", func() string { return formatSeen(v.FirstSeen) }),
			)
			if v.IsResponse && v.ResponseCode == "NXDOMAIN" {
				entry.value = func() string { return "NXDOMAIN" }
			}
			items = append(items, entry)
		}
		return items
	}
	return item
}

func (u *ui) arpFolder() *menuItem {
	item := folder("ARP", iconGrid)
	item.value = func() string { return countLabel(u.networkStats()[3]) }
	item.childrenFn = func() []*menuItem {
		records := capRecords(filterARPByInterface(networkARPRecords(500), u.networkInterfaceFilter))
		if len(records) == 0 {
			return noNetworkData("No ARP yet")
		}
		items := make([]*menuItem, 0, len(records))
		for _, record := range records {
			v := record
			label := v.IP
			if v.Conflict {
				label = "! " + label
			}
			entry := entry(label, iconGrid,
				valueItem(iconBars, "IP", func() string { return v.IP }),
				valueItem(iconWifi, "MAC", func() string { return v.MAC }),
				valueItem(iconGrid, "Vendor", func() string { return fallback(v.Vendor, "unknown") }),
				valueItem(iconFilter, "Operation", func() string { return v.Operation }),
				valueItem(iconEthernet, "Interface", func() string { return fallback(v.Interface, "n/a") }),
				valueItem(iconClock, "First seen", func() string { return formatSeen(v.FirstSeen) }),
				valueItem(iconClock, "Last seen", func() string { return formatSeen(v.LastSeen) }),
			)
			if v.Conflict {
				entry.value = func() string { return "MAC CHANGED" }
				entry.children = append(entry.children, valueItem(iconGrid, "Previous MAC", func() string { return fallback(v.Previous, "n/a") }))
			}
			items = append(items, entry)
		}
		return items
	}
	return item
}

func (u *ui) connectionsFolder() *menuItem {
	item := folder("Connections", iconBars)
	item.value = func() string { return countLabel(u.networkStats()[4]) }
	item.childrenFn = func() []*menuItem {
		records := capRecords(filterConversationsByInterface(networkConversationRecords(500), u.networkInterfaceFilter))
		if len(records) == 0 {
			return noNetworkData("No flows yet")
		}
		items := make([]*menuItem, 0, len(records))
		for _, record := range records {
			v := record
			label := v.Protocol + " " + endpointHost(v.EndpointA) + ">" + endpointHost(v.EndpointB)
			entry := entry(label, iconBars,
				valueItem(iconFilter, "Protocol", func() string { return v.Protocol }),
				valueItem(iconWifi, "Endpoint A", func() string { return v.EndpointA }),
				valueItem(iconEthernet, "Endpoint B", func() string { return v.EndpointB }),
				valueItem(iconBars, "Packets A>B", func() string { return formatCount(v.PacketsAB) }),
				valueItem(iconBars, "Packets B>A", func() string { return formatCount(v.PacketsBA) }),
				valueItem(iconFolder, "Bytes A>B", func() string { return formatStorageBytes(int64(minUint64(v.BytesAB, uint64(^uint64(0)>>1)))) }),
				valueItem(iconFolder, "Bytes B>A", func() string { return formatStorageBytes(int64(minUint64(v.BytesBA, uint64(^uint64(0)>>1)))) }),
				valueItem(iconGrid, "TCP state", func() string { return v.State }),
				valueItem(iconEthernet, "Interface", func() string { return fallback(v.Interface, "n/a") }),
				valueItem(iconClock, "Last seen", func() string { return formatSeen(v.LastSeen) }),
			)
			entry.value = func() string { return formatCount(v.PacketsAB + v.PacketsBA) }
			items = append(items, entry)
		}
		return items
	}
	return item
}

func valueItem(ic *icon, label string, value func() string) *menuItem {
	return &menuItem{icon: staticIcon(ic), label: label, value: value}
}

func noNetworkData(message string) []*menuItem {
	return []*menuItem{{icon: staticIcon(iconClock), label: message, value: func() string { return "-" }}}
}

func formatSeen(value time.Time) string {
	if value.IsZero() {
		return "n/a"
	}
	if time.Since(value) < 24*time.Hour {
		return value.Local().Format("15:04:05")
	}
	return value.Local().Format("01-02 15:04")
}

func fallback(value, alternate string) string {
	if strings.TrimSpace(value) == "" {
		return alternate
	}
	return value
}

func endpointHost(endpoint string) string {
	host, _, err := net.SplitHostPort(endpoint)
	if err == nil {
		return host
	}
	return endpoint
}

func leaseDuration(seconds uint32) string {
	if seconds == 0 {
		return "unknown"
	}
	if seconds >= 86400 {
		return fmt.Sprintf("%dd", seconds/86400)
	}
	if seconds >= 3600 {
		return fmt.Sprintf("%dh", seconds/3600)
	}
	return fmt.Sprintf("%dm", seconds/60)
}

func maxInt64(value, minimum int64) int64 {
	if value < minimum {
		return minimum
	}
	return value
}

func minUint64(value, maximum uint64) uint64 {
	if value > maximum {
		return maximum
	}
	return value
}

func filterIPv6ByInterface(records []storage.IPv6ObservationRecord, iface string) []storage.IPv6ObservationRecord {
	if iface == "" || iface == "ALL" {
		return records
	}
	filtered := make([]storage.IPv6ObservationRecord, 0, len(records))
	for _, record := range records {
		if record.Interface == iface {
			filtered = append(filtered, record)
		}
	}
	return filtered
}
