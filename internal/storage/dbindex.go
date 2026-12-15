// dbindex.go
//
// SQLite index over observed Wi-Fi and Ethernet metadata layered on
// top of the pcapng files and flat by-vendor/ indexes. PCAPNG remains
// the lossless record; the database stores searchable summaries such
// as BSSID/SSID/RSSI history, handshake observations, and rate-limited
// Wi-Fi/Ethernet MAC/IP/vendor sightings.
//
// DRIVER: modernc.org/sqlite is a pure-Go SQLite implementation, allowing
// the application to build for Linux ARMv6 with CGO_ENABLED=0. The database
// stores searchable summaries; PCAPNG remains the authoritative packet record.
// Network summary tables are periodically pruned to keep long-running devices
// from accumulating unbounded DNS and conversation history.
//
// SCHEMA
//
//	networks(bssid PK, ssid, vendor, channel, last_rssi,
//	         beacon_count, first_seen, last_seen, pcap_file)
//	  One row per BSSID. ssid/vendor/channel/last_rssi/last_seen/
//	  pcap_file always reflect the most recent sighting; first_seen
//	  and beacon_count only ever grow. SSID can legitimately change
//	  under a BSSID (an AP going from hidden to broadcasting, or a
//	  multi-SSID AP's probe-responses) — we don't try to reconcile
//	  that, the latest one wins, same as any Wi-Fi scanner's live
//	  view.
//
//	rssi_history(id PK, bssid, ts, rssi, channel)
//	  One row per RSSI sample, throttled per-BSSID (see
//	  rssiSampleInterval below) so a loud AP sending 10 beacons/sec
//	  doesn't turn this into one row per beacon — the point is a
//	  signal-over-time trend, not a full replay (the pcap already is
//	  the full replay).
//
//	handshakes(bssid, station, PK(bssid,station), msg_flags,
//	           first_seen, last_seen, pcap_file)
//	  msg_flags is a bitmask, bit (msgNum-1) set for each of M1-M4
//	  ever seen for that pair; msg_flags&0x3==0x3 means "M1+M2 seen,
//	  crackable" — the same condition eapol.go's in-memory
//	  handshakeStore already notifies on, just made durable and
//	  queryable across runs/restarts here.
package storage

import (
	"database/sql"
	"fmt"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS networks (
	bssid        TEXT PRIMARY KEY,
	ssid         TEXT,
	vendor       TEXT,
	channel      INTEGER,
	last_rssi    INTEGER,
	beacon_count INTEGER NOT NULL DEFAULT 0,
	first_seen   INTEGER NOT NULL,
	last_seen    INTEGER NOT NULL,
	pcap_file    TEXT
);

CREATE TABLE IF NOT EXISTS rssi_history (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	bssid   TEXT NOT NULL,
	ts      INTEGER NOT NULL,
	rssi    INTEGER NOT NULL,
	channel INTEGER
);
CREATE INDEX IF NOT EXISTS idx_rssi_history_bssid ON rssi_history(bssid);

CREATE TABLE IF NOT EXISTS network_gps_observations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    bssid       TEXT NOT NULL,
    ssid        TEXT NOT NULL DEFAULT '',
    vendor      TEXT NOT NULL DEFAULT '',
    channel     INTEGER NOT NULL DEFAULT 0,
    rssi        INTEGER NOT NULL DEFAULT 0,
    latitude    REAL NOT NULL,
    longitude   REAL NOT NULL,
    hdop        REAL NOT NULL DEFAULT 0,
    satellites  INTEGER NOT NULL DEFAULT 0,
    fix_quality INTEGER NOT NULL DEFAULT 0,
    observed_at INTEGER NOT NULL,
    pcap_file   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_network_gps_observed_at ON network_gps_observations(observed_at);
CREATE INDEX IF NOT EXISTS idx_network_gps_bssid ON network_gps_observations(bssid);

CREATE TABLE IF NOT EXISTS handshakes (
	bssid      TEXT NOT NULL,
	station    TEXT NOT NULL,
	msg_flags  INTEGER NOT NULL DEFAULT 0,
	first_seen INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL,
	pcap_file  TEXT,
	PRIMARY KEY (bssid, station)
);

CREATE TABLE IF NOT EXISTS devices (
	mac         TEXT PRIMARY KEY,
	vendor      TEXT,
	last_ip     TEXT,
	sightings   INTEGER NOT NULL DEFAULT 0,
	first_seen  INTEGER NOT NULL,
	last_seen   INTEGER NOT NULL,
	pcap_file   TEXT,
	hostname    TEXT NOT NULL DEFAULT '',
	interface   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen);

CREATE TABLE IF NOT EXISTS dhcp_leases (
	client_mac    TEXT NOT NULL,
	interface     TEXT NOT NULL DEFAULT '',
	client_ip     TEXT NOT NULL DEFAULT '',
	requested_ip  TEXT NOT NULL DEFAULT '',
	server_ip     TEXT NOT NULL DEFAULT '',
	hostname      TEXT NOT NULL DEFAULT '',
	message       TEXT NOT NULL DEFAULT '',
	lease_seconds INTEGER NOT NULL DEFAULT 0,
	first_seen    INTEGER NOT NULL,
	last_seen     INTEGER NOT NULL,
	pcap_file     TEXT,
	PRIMARY KEY(client_mac, interface)
);
CREATE INDEX IF NOT EXISTS idx_dhcp_leases_last_seen ON dhcp_leases(last_seen);

CREATE TABLE IF NOT EXISTS dns_queries (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	dns_id        INTEGER NOT NULL,
	client_ip     TEXT NOT NULL DEFAULT '',
	server_ip     TEXT NOT NULL DEFAULT '',
	domain        TEXT NOT NULL DEFAULT '',
	query_type    TEXT NOT NULL DEFAULT '',
	answers       TEXT NOT NULL DEFAULT '',
	response_code TEXT NOT NULL DEFAULT '',
	response_ms   INTEGER NOT NULL DEFAULT 0,
	is_response   INTEGER NOT NULL DEFAULT 0,
	interface     TEXT NOT NULL DEFAULT '',
	first_seen    INTEGER NOT NULL,
	last_seen     INTEGER NOT NULL,
	pcap_file     TEXT
);
CREATE INDEX IF NOT EXISTS idx_dns_queries_domain ON dns_queries(domain);
CREATE INDEX IF NOT EXISTS idx_dns_queries_last_seen ON dns_queries(last_seen);

CREATE TABLE IF NOT EXISTS arp_entries (
	ip           TEXT NOT NULL,
	interface    TEXT NOT NULL DEFAULT '',
	mac          TEXT NOT NULL,
	previous_mac TEXT NOT NULL DEFAULT '',
	vendor       TEXT NOT NULL DEFAULT '',
	operation    TEXT NOT NULL DEFAULT '',
	conflict     INTEGER NOT NULL DEFAULT 0,
	first_seen   INTEGER NOT NULL,
	last_seen    INTEGER NOT NULL,
	pcap_file    TEXT,
	PRIMARY KEY(ip, interface)
);
CREATE INDEX IF NOT EXISTS idx_arp_entries_last_seen ON arp_entries(last_seen);

CREATE TABLE IF NOT EXISTS ipv6_observations (
	kind       TEXT NOT NULL,
	address    TEXT NOT NULL,
	mac        TEXT NOT NULL DEFAULT '',
	detail     TEXT NOT NULL DEFAULT '',
	interface  TEXT NOT NULL DEFAULT '',
	count      INTEGER NOT NULL DEFAULT 1,
	first_seen INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL,
	pcap_file  TEXT,
	PRIMARY KEY(kind, address, interface)
);
CREATE INDEX IF NOT EXISTS idx_ipv6_observations_last_seen ON ipv6_observations(last_seen);

CREATE TABLE IF NOT EXISTS conversations (
	protocol   TEXT NOT NULL,
	endpoint_a TEXT NOT NULL,
	endpoint_b TEXT NOT NULL,
	interface  TEXT NOT NULL DEFAULT '',
	packets_ab INTEGER NOT NULL DEFAULT 0,
	packets_ba INTEGER NOT NULL DEFAULT 0,
	bytes_ab   INTEGER NOT NULL DEFAULT 0,
	bytes_ba   INTEGER NOT NULL DEFAULT 0,
	state      TEXT NOT NULL DEFAULT '',
	first_seen INTEGER NOT NULL,
	last_seen  INTEGER NOT NULL,
	pcap_file  TEXT,
	PRIMARY KEY(protocol, endpoint_a, endpoint_b, interface)
);
CREATE INDEX IF NOT EXISTS idx_conversations_last_seen ON conversations(last_seen);
`

// indexDB wraps the *sql.DB plus the per-BSSID RSSI-sample throttle
// state. A single instance (globalIndexDB) is opened during app startup
// and used from both parse80211 (beacons) and eapol.go
// (recordHandshakeMsg).
// GPSObservation is one passive network sighting paired with the GPS
// position of the receiving Trufflerr device at observation time. The
// coordinate is an observation location, not a surveyed AP installation site.
type GPSObservation struct {
	BSSID      string    `json:"bssid"`
	SSID       string    `json:"ssid"`
	Vendor     string    `json:"vendor"`
	Channel    int32     `json:"channel"`
	RSSI       int8      `json:"rssi"`
	Latitude   float64   `json:"latitude"`
	Longitude  float64   `json:"longitude"`
	HDOP       float64   `json:"hdop"`
	Satellites int       `json:"satellites"`
	FixQuality int       `json:"fixQuality"`
	ObservedAt time.Time `json:"observedAt"`
	PCAPFile   string    `json:"pcapFile"`
}

func (o GPSObservation) HasValidPosition() bool {
	return o.ObservedAt.IsZero() == false && o.Latitude >= -90 && o.Latitude <= 90 &&
		o.Longitude >= -180 && o.Longitude <= 180 && !(o.Latitude == 0 && o.Longitude == 0)
}

type IndexDB struct {
	db *sql.DB

	mu               sync.Mutex
	lastRSSISample   map[[6]byte]time.Time
	lastGPSample     map[[6]byte]time.Time
	lastDeviceSample map[[6]byte]time.Time
	lastNetworkPrune time.Time
}

// rssiSampleInterval is the minimum time between rssi_history rows
// for the same BSSID. 5s is arbitrary but reasonable: enough to see
// a trend over a channel-hop cycle without one busy AP dominating
// the table.
const rssiSampleInterval = 5 * time.Second

// openIndexDB opens (creating if needed) the SQLite file at path and
// applies schemaSQL. Safe to call once at startup; schemaSQL's
// CREATE TABLE/INDEX IF NOT EXISTS make it safe to re-run against an
// existing database from a previous run, too.
func OpenIndexDB(path string) (*IndexDB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	// SQLite only tolerates one writer at a time; database/sql's
	// default connection pool would otherwise open multiple
	// connections and serialize them behind SQLITE_BUSY retries we
	// haven't configured. One connection makes this program's own
	// writes serial instead, which is fine at our write rate.
	db.SetMaxOpenConns(1)

	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := migrateIndexDB(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	return &IndexDB{
		db: db, lastRSSISample: map[[6]byte]time.Time{}, lastGPSample: map[[6]byte]time.Time{},
		lastDeviceSample: map[[6]byte]time.Time{},
	}, nil
}

func (idx *IndexDB) Close() error {
	if idx == nil || idx.db == nil {
		return nil
	}
	return idx.db.Close()
}

// recordNetworkSighting upserts networks for bssid and, if enough
// time has passed since the last sample for this BSSID, appends one
// rssi_history row. ssid is whatever parseSSID returned (including
// the "<hidden>"/"<no-ssid-tag>" placeholders — filtering those out
// is a query-time concern, not a write-time one).
func (idx *IndexDB) RecordNetworkSighting(bssid [6]byte, ssid, vendor string, channel int32, rssi int8, pcapFile string, gps *GPSObservation) {
	if idx == nil {
		return
	}
	now := time.Now().Unix()
	bssidStr := formatMAC(bssid)

	_, err := idx.db.Exec(`
		INSERT INTO networks (bssid, ssid, vendor, channel, last_rssi, beacon_count, first_seen, last_seen, pcap_file)
		VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
		ON CONFLICT(bssid) DO UPDATE SET
			ssid         = excluded.ssid,
			vendor       = excluded.vendor,
			channel      = excluded.channel,
			last_rssi    = excluded.last_rssi,
			beacon_count = beacon_count + 1,
			last_seen    = excluded.last_seen,
			pcap_file    = excluded.pcap_file
	`, bssidStr, ssid, vendor, channel, rssi, now, now, pcapFile)
	if err != nil {
		fmt.Printf("dbindex: upsert network %s: %v\n", bssidStr, err)
		return
	}

	if gps != nil && gps.HasValidPosition() {
		observedAt := gps.ObservedAt
		if idx.shouldSampleGPS(bssid, observedAt) {
			_, geoErr := idx.db.Exec(`
                INSERT INTO network_gps_observations
                    (bssid, ssid, vendor, channel, rssi, latitude, longitude, hdop, satellites, fix_quality, observed_at, pcap_file)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `, bssidStr, ssid, vendor, channel, rssi, gps.Latitude, gps.Longitude, gps.HDOP,
				gps.Satellites, gps.FixQuality, observedAt.Unix(), pcapFile)
			if geoErr != nil {
				fmt.Printf("dbindex: insert GPS observation %s: %v\n", bssidStr, geoErr)
			}
		}
	}

	if !idx.shouldSampleRSSI(bssid, now) {
		return
	}
	if _, err := idx.db.Exec(
		`INSERT INTO rssi_history (bssid, ts, rssi, channel) VALUES (?, ?, ?, ?)`,
		bssidStr, now, rssi, channel,
	); err != nil {
		fmt.Printf("dbindex: insert rssi_history %s: %v\n", bssidStr, err)
	}
}

// shouldSampleGPS limits location history to one observation per BSSID per
// ten seconds. This keeps moving-session maps useful without storing a row
// for every beacon frame.
func (idx *IndexDB) shouldSampleGPS(bssid [6]byte, at time.Time) bool {
	if at.IsZero() {
		at = time.Now()
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	last, seen := idx.lastGPSample[bssid]
	if seen && at.Sub(last) < 10*time.Second {
		return false
	}
	idx.lastGPSample[bssid] = at
	return true
}

// ListNetworkGPSObservations returns recent network sightings with valid
// receiver coordinates. Coordinates represent where this device heard the
// frame; they do not prove the physical location of an access point.
func (idx *IndexDB) ListNetworkGPSObservations(limit int) []GPSObservation {
	if idx == nil || idx.db == nil {
		return []GPSObservation{}
	}
	if limit <= 0 || limit > 5000 {
		limit = 2000
	}
	rows, err := idx.db.Query(`
        SELECT bssid, ssid, vendor, channel, rssi, latitude, longitude, hdop,
               satellites, fix_quality, observed_at, pcap_file
        FROM network_gps_observations
        ORDER BY observed_at DESC, id DESC LIMIT ?
    `, limit)
	if err != nil {
		fmt.Printf("dbindex: list GPS observations: %v\n", err)
		return []GPSObservation{}
	}
	defer rows.Close()
	out := make([]GPSObservation, 0, limit)
	for rows.Next() {
		var item GPSObservation
		var observedUnix int64
		if err := rows.Scan(&item.BSSID, &item.SSID, &item.Vendor, &item.Channel, &item.RSSI,
			&item.Latitude, &item.Longitude, &item.HDOP, &item.Satellites, &item.FixQuality,
			&observedUnix, &item.PCAPFile); err != nil {
			continue
		}
		item.ObservedAt = time.Unix(observedUnix, 0)
		out = append(out, item)
	}
	return out
}

// DeleteGPSObservationsForCapture removes map observations linked to a deleted
// capture. It accepts the same path string stored by RecordNetworkSighting.
func (idx *IndexDB) DeleteGPSObservationsForCapture(pcapFile string) error {
	if idx == nil || idx.db == nil || pcapFile == "" {
		return nil
	}
	if _, err := idx.db.Exec(`DELETE FROM network_gps_observations WHERE pcap_file = ?`, pcapFile); err != nil {
		return fmt.Errorf("delete GPS observations for %s: %w", pcapFile, err)
	}
	return nil
}

// shouldSampleRSSI reports whether enough time has passed since the
// last rssi_history row for bssid, and if so, updates the throttle
// state so the next call (for the same BSSID) starts counting from
// now. nowUnix is passed in rather than read again so the throttle
// check and the timestamp actually written agree.
func (idx *IndexDB) shouldSampleRSSI(bssid [6]byte, nowUnix int64) bool {
	idx.mu.Lock()
	defer idx.mu.Unlock()

	last, seen := idx.lastRSSISample[bssid]
	now := time.Unix(nowUnix, 0)
	if seen && now.Sub(last) < rssiSampleInterval {
		return false
	}
	idx.lastRSSISample[bssid] = now
	return true
}

// recordHandshakeSighting upserts handshakes for (bssid, station),
// OR-ing msgFlag into whatever bits were already set so a later run
// that only sees, say, M3 for a pair already marked M1+M2 ends up
// with all three bits set rather than losing the earlier ones.
func (idx *IndexDB) RecordHandshakeSighting(bssid, station [6]byte, msgFlag int, pcapFile string) {
	if idx == nil {
		return
	}
	now := time.Now().Unix()
	bssidStr := formatMAC(bssid)
	stationStr := formatMAC(station)

	_, err := idx.db.Exec(`
		INSERT INTO handshakes (bssid, station, msg_flags, first_seen, last_seen, pcap_file)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(bssid, station) DO UPDATE SET
			msg_flags = handshakes.msg_flags | excluded.msg_flags,
			last_seen = excluded.last_seen,
			pcap_file = excluded.pcap_file
	`, bssidStr, stationStr, msgFlag, now, now, pcapFile)
	if err != nil {
		fmt.Printf("dbindex: upsert handshake %s/%s: %v\n", bssidStr, stationStr, err)
	}
}

// RecordDeviceSighting stores a rate-limited Ethernet endpoint observation.
// A five-second per-MAC throttle prevents busy links from turning the metadata
// database into a packet-by-packet log; the PCAPNG remains the lossless record.
func (idx *IndexDB) RecordDeviceSighting(mac [6]byte, ip, vendor, pcapFile string) {
	if idx == nil || idx.db == nil || mac == [6]byte{} || mac[0]&0x01 != 0 {
		return // ignore zero, broadcast and multicast addresses
	}
	now := time.Now()
	idx.mu.Lock()
	last := idx.lastDeviceSample[mac]
	if !last.IsZero() && now.Sub(last) < 5*time.Second {
		idx.mu.Unlock()
		return
	}
	idx.lastDeviceSample[mac] = now
	idx.mu.Unlock()

	nowUnix := now.Unix()
	_, err := idx.db.Exec(`
		INSERT INTO devices (mac, vendor, last_ip, sightings, first_seen, last_seen, pcap_file)
		VALUES (?, ?, ?, 1, ?, ?, ?)
		ON CONFLICT(mac) DO UPDATE SET
			vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE devices.vendor END,
			last_ip = CASE WHEN excluded.last_ip != '' THEN excluded.last_ip ELSE devices.last_ip END,
			sightings = devices.sightings + 1,
			last_seen = excluded.last_seen,
			pcap_file = excluded.pcap_file
	`, formatMAC(mac), vendor, ip, nowUnix, nowUnix, pcapFile)
	if err != nil {
		fmt.Printf("dbindex: upsert Ethernet device %s: %v\n", formatMAC(mac), err)
	}
}

// formatMAC renders a 6-byte MAC/BSSID as "aa:bb:cc:dd:ee:ff", the
// same format used throughout this project's stdout lines, so values
// in the database read naturally next to the live output.
func formatMAC(mac [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
}

func migrateIndexDB(db *sql.DB) error {
	for _, column := range []struct{ table, name, definition string }{
		{"devices", "hostname", "TEXT NOT NULL DEFAULT ''"},
		{"devices", "interface", "TEXT NOT NULL DEFAULT ''"},
		{"dhcp_leases", "requested_ip", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumn(db, column.table, column.name, column.definition); err != nil {
			return err
		}
	}
	return nil
}

func ensureColumn(db *sql.DB, table, column, definition string) error {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if found {
		return nil
	}
	_, err = db.Exec("ALTER TABLE " + table + " ADD COLUMN " + column + " " + definition)
	return err
}
