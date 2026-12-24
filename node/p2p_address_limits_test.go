//go:build testhooks

package node

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/armaxcoincore/armax-coin/core"
)

func newAddressBookTestNode(t *testing.T) *PeerServer {
	t.Helper()
	ps := NewPeerServer("0", nil, t.TempDir(), "ARMX-TESTNET-1")
	ps.AllowPrivatePeers = false
	ps.DisableSubnetLimit = false
	t.Cleanup(ps.Stop)
	return ps
}

// fillAddressBook adds count verified peers, each in a subnet of its own.
func fillAddressBook(ps *PeerServer, count int) {
	addrs := make([]string, count)
	for i := range addrs {
		addrs[i] = fmt.Sprintf("11.%d.%d.1:19333", i/250, i%250)
	}
	storeVerifiedPeers(ps, addrs...)
}

func storedPeers(ps *PeerServer) []string {
	ps.Lock.RLock()
	defer ps.Lock.RUnlock()
	var addrs []string
	for _, table := range []map[string]*PeerInfo{ps.triedPeers, ps.newPeers} {
		for addr := range table {
			addrs = append(addrs, addr)
		}
	}
	sort.Strings(addrs)
	return addrs
}

func waitUntil(t *testing.T, what string, timeout time.Duration, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(timeout); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// TestAddressBook_VerifiedPeersObeyLimits checks that a completed handshake does not lift the limits.
func TestAddressBook_VerifiedPeersObeyLimits(t *testing.T) {
	t.Run("one host with many ports", func(t *testing.T) {
		ps := newAddressBookTestNode(t)
		for port := 20000; port < 20020; port++ {
			addr := fmt.Sprintf("198.51.100.7:%d", port)
			if port%2 == 0 {
				if err := ps.AddPeer(addr); err != nil {
					t.Fatalf("AddPeer: %v", err)
				}
			}
			if err := ps.RecordPeerSuccess(addr, 1, ps.GetNetworkID()); err != nil {
				t.Fatalf("RecordPeerSuccess: %v", err)
			}
		}
		if got := storedPeers(ps); len(got) != MaxPeersPerSubnet {
			t.Errorf("address book holds %d entries of one host, want %d: %v", len(got), MaxPeersPerSubnet, got)
		}
	})

	t.Run("full address book", func(t *testing.T) {
		ps := newAddressBookTestNode(t)
		fillAddressBook(ps, MaxAddressBookSize)
		addr := "203.0.113.5:19333"
		if err := ps.RecordPeerSuccess(addr, 1, ps.GetNetworkID()); err != nil {
			t.Fatalf("RecordPeerSuccess: %v", err)
		}
		if got := len(storedPeers(ps)); got != MaxAddressBookSize || ps.HasPeer(addr) {
			t.Errorf("address book holds %d entries (new peer stored: %v), want %d", got, ps.HasPeer(addr), MaxAddressBookSize)
		}

		// A configured seed always gets its place.
		ps.recordSeedPeers([]string{addr})
		if err := ps.AddPeer(addr); err != nil || !ps.HasPeer(addr) {
			t.Errorf("seed not stored in a full address book (err=%v)", err)
		}
	})

	t.Run("verified peer replaces an unverified address", func(t *testing.T) {
		ps := newAddressBookTestNode(t)
		storeVerifiedPeers(ps, "198.51.100.1:19333", "198.51.100.2:19333")
		if err := ps.AddPeer("198.51.100.3:19333"); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		if err := ps.RecordPeerSuccess("198.51.100.4:19333", 1, ps.GetNetworkID()); err != nil {
			t.Fatalf("RecordPeerSuccess: %v", err)
		}
		want := []string{"198.51.100.1:19333", "198.51.100.2:19333", "198.51.100.4:19333"}
		if got := storedPeers(ps); !slices.Equal(got, want) {
			t.Errorf("address book = %v, want %v", got, want)
		}
	})

	t.Run("certificate pin replaces an unverified address", func(t *testing.T) {
		ps, bc := newSyncTestNode(t)
		ps.P2PTOFU = true
		fillAddressBook(ps, MaxAddressBookSize-1)
		if err := ps.AddPeer("203.0.113.5:19333"); err != nil || !ps.HasPeer("203.0.113.5:19333") {
			t.Fatalf("AddPeer: %v", err)
		}
		addr := honestSyncPeer(bc.GetLatestBlock(), nil).start(t)
		if _, err := ps.QueryPeer(addr, Message{NetworkID: ps.GetNetworkID(), Type: "GET_HEIGHT"}, 3*time.Second); err != nil {
			t.Fatalf("QueryPeer: %v", err)
		}
		if !ps.HasPeer(addr) || ps.HasPeer("203.0.113.5:19333") {
			t.Errorf("verified peer stored: %v, unverified address stored: %v; want true, false", ps.HasPeer(addr), ps.HasPeer("203.0.113.5:19333"))
		}
	})

	t.Run("certificate pin", func(t *testing.T) {
		ps, bc := newSyncTestNode(t)
		ps.P2PTOFU = true
		fillAddressBook(ps, MaxAddressBookSize)
		addr := honestSyncPeer(bc.GetLatestBlock(), nil).start(t)
		resp, err := ps.QueryPeer(addr, Message{NetworkID: ps.GetNetworkID(), Type: "GET_HEIGHT"}, 3*time.Second)
		if err != nil || resp.Type != "HEIGHT_RESPONSE" {
			t.Fatalf("the connection must stay usable: resp=%+v err=%v", resp, err)
		}
		if got := len(storedPeers(ps)); got != MaxAddressBookSize || ps.HasPeer(addr) {
			t.Errorf("address book holds %d entries (peer stored: %v), want %d", got, ps.HasPeer(addr), MaxAddressBookSize)
		}
	})
}

// TestAdmitAddress_Replacement checks which entry gives way to a new address at a limit.
func TestAdmitAddress_Replacement(t *testing.T) {
	verified := PeerInfo{LastSeen: time.Now()}
	unverified := PeerInfo{}
	stale := PeerInfo{Failures: 1}
	const newcomer = "198.51.100.200:19333"
	at := func(i int) string { return fmt.Sprintf("198.51.100.%d:19333", i) }

	tests := []struct {
		name           string
		book           []PeerInfo // entries at(0), at(1), ...
		staleElsewhere bool       // a stale entry in another subnet
		seed           string
		newcomer       string
		verified       bool
		noSubnetLimit  bool
		wantAdmitted   bool
		wantDropped    string
		fillOtherPlace bool // fill the address book up to its size with verified peers of other subnets
	}{
		{name: "verified peers stay", book: []PeerInfo{verified, verified, verified}, verified: true},
		{name: "verified peers stay, unverified newcomer", book: []PeerInfo{verified, verified, verified}},
		{name: "unverified replaces nothing", book: []PeerInfo{verified, unverified, verified}},
		{name: "verified replaces unverified", book: []PeerInfo{verified, unverified, verified}, verified: true, wantAdmitted: true, wantDropped: at(1)},
		{name: "unverified replaces stale", book: []PeerInfo{verified, verified, stale}, wantAdmitted: true, wantDropped: at(2)},
		{name: "stale goes before unverified", book: []PeerInfo{unverified, stale, unverified}, verified: true, wantAdmitted: true, wantDropped: at(1)},
		{name: "stale entry of another subnet does not count", book: []PeerInfo{verified, verified, verified}, staleElsewhere: true, verified: true},
		{name: "own subnet first", book: []PeerInfo{verified, verified, unverified}, staleElsewhere: true, verified: true, wantAdmitted: true, wantDropped: at(2)},
		{name: "seed entry stays", book: []PeerInfo{verified, unverified, verified}, seed: at(1), verified: true},
		{name: "stale seed entry stays", book: []PeerInfo{verified, stale, verified}, seed: at(1), verified: true},
		{name: "seed newcomer", book: []PeerInfo{verified, verified, verified}, seed: newcomer, wantAdmitted: true},
		{name: "known address", book: []PeerInfo{verified, unverified, stale}, newcomer: at(1), wantAdmitted: true},
		{name: "below the limit", book: []PeerInfo{unverified, stale}, verified: true, wantAdmitted: true},
		{name: "subnet limit disabled", book: []PeerInfo{verified, unverified, stale}, noSubnetLimit: true, wantAdmitted: true},
		{name: "full book, unverified newcomer", book: []PeerInfo{unverified}, fillOtherPlace: true},
		{name: "full book, verified newcomer", book: []PeerInfo{unverified}, fillOtherPlace: true, verified: true, wantAdmitted: true, wantDropped: at(0)},
		{name: "full book, seed newcomer", book: []PeerInfo{unverified}, fillOtherPlace: true, seed: newcomer, wantAdmitted: true},
		{name: "full book without subnet limit", book: []PeerInfo{verified, stale}, fillOtherPlace: true, noSubnetLimit: true, wantAdmitted: true, wantDropped: at(1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ps := newAddressBookTestNode(t)
			ps.DisableSubnetLimit = tc.noSubnetLimit
			if tc.seed != "" {
				ps.recordSeedPeers([]string{tc.seed})
			}
			if tc.fillOtherPlace {
				fillAddressBook(ps, MaxAddressBookSize-len(tc.book))
			}
			if tc.staleElsewhere {
				ps.newPeers["203.0.113.5:19333"] = &PeerInfo{Address: "203.0.113.5:19333", Failures: 1}
			}
			for i, info := range tc.book {
				info.Address = at(i)
				if info.LastSeen.IsZero() {
					ps.newPeers[info.Address] = &info
				} else {
					ps.triedPeers[info.Address] = &info
				}
				ps.DHT.Update(info.Address)
			}
			before := storedPeers(ps)
			if tc.newcomer == "" {
				tc.newcomer = newcomer
			}

			ps.Lock.Lock()
			admitted := ps.admitAddressLocked(tc.newcomer, tc.verified)
			ps.Lock.Unlock()

			if admitted != tc.wantAdmitted {
				t.Errorf("admitted = %v, want %v", admitted, tc.wantAdmitted)
			}
			after := storedPeers(ps)
			dropped := slices.DeleteFunc(before, func(addr string) bool { return slices.Contains(after, addr) })
			if got := fmt.Sprint(dropped); (tc.wantDropped == "" && len(dropped) > 0) || (tc.wantDropped != "" && got != "["+tc.wantDropped+"]") {
				t.Errorf("dropped %s, want [%s]", got, tc.wantDropped)
			}
			if tc.wantDropped != "" && slices.Contains(ps.DHT.GetAllAddresses(), tc.wantDropped) {
				t.Errorf("%s is still in the routing table", tc.wantDropped)
			}
		})
	}
}

// TestAddPeer_OneEntryPerEndpoint checks that spellings of one endpoint share an entry.
func TestAddPeer_OneEntryPerEndpoint(t *testing.T) {
	ps := newAddressBookTestNode(t)
	for _, addr := range []string{
		"198.51.100.7:019333", "198.51.100.7:19333", "198.51.100.7:+19333", "[::ffff:198.51.100.7]:19333",
		"[2001:DB8::7]:19333", "[2001:db8:0:0::7]:19333",
	} {
		if err := ps.AddPeer(addr); err != nil {
			t.Fatalf("AddPeer(%s): %v", addr, err)
		}
	}
	want := []string{"198.51.100.7:19333", "[2001:db8::7]:19333"}
	if got := storedPeers(ps); !slices.Equal(got, want) {
		t.Errorf("address book = %v, want %v", got, want)
	}
}

func TestAddPeer_RefusesUnusableAddresses(t *testing.T) {
	never := []string{"0.0.0.0:19333", "[::]:19333", "224.0.0.1:19333", "[ff02::1]:19333", "255.255.255.255:19333"}
	private := []string{"10.0.0.5:19333", "100.64.0.5:19333", "127.0.0.1:19333", "169.254.1.1:19333", "[fd00::5]:19333"}
	for _, allowPrivate := range []bool{false, true} {
		ps := newAddressBookTestNode(t)
		ps.AllowPrivatePeers = allowPrivate
		for _, addr := range slices.Concat(never, private) {
			if err := ps.AddPeer(addr); err != nil {
				t.Fatalf("AddPeer(%s): %v", addr, err)
			}
			if want := allowPrivate && slices.Contains(private, addr); ps.HasPeer(addr) != want {
				t.Errorf("%s stored = %v with AllowPrivatePeers = %v", addr, !want, allowPrivate)
			}
		}
	}
}

// TestTrimAddressBook applies the limits to entries that an older version stored without them.
func TestTrimAddressBook(t *testing.T) {
	now := time.Now()
	oversized := func(ps *PeerServer) {
		for i := range 10 {
			addr := fmt.Sprintf("198.51.100.%d:19333", i)
			ps.triedPeers[addr] = &PeerInfo{Address: addr, LastSeen: now.Add(time.Duration(i) * time.Second)}
		}
		for _, addr := range []string{"10.0.0.1:19333", "127.0.0.1:19333", "localhost:19333", "224.0.0.1:19333", "peer.example:19333"} {
			ps.newPeers[addr] = &PeerInfo{Address: addr}
		}
	}

	t.Run("subnet limit", func(t *testing.T) {
		ps := newAddressBookTestNode(t)
		oversized(ps)
		if dropped := ps.trimAddressBook(); dropped != 12 {
			t.Errorf("dropped %d entries, want 12", dropped)
		}
		want := []string{"198.51.100.7:19333", "198.51.100.8:19333", "198.51.100.9:19333"}
		if got := storedPeers(ps); !slices.Equal(got, want) {
			t.Errorf("address book = %v, want the peers seen last: %v", got, want)
		}
		if got := ps.GetPeersKnown(); got != len(want) {
			t.Errorf("peer list has %d entries, want %d", got, len(want))
		}
		if dropped := ps.trimAddressBook(); dropped != 0 {
			t.Errorf("second run dropped %d entries, want 0", dropped)
		}
	})

	t.Run("seeds first", func(t *testing.T) {
		ps := newAddressBookTestNode(t)
		ps.recordSeedPeers([]string{"198.51.100.0:19333", "10.0.0.1:19333"})
		oversized(ps)
		ps.triedPeers["198.51.100.1:19333"].SeedHost = "seed.example:19333"
		ps.trimAddressBook()
		want := []string{"10.0.0.1:19333", "198.51.100.0:19333", "198.51.100.1:19333", "198.51.100.9:19333"}
		if got := storedPeers(ps); !slices.Equal(got, want) {
			t.Errorf("address book = %v, want %v", got, want)
		}
	})

	t.Run("limits of a private network", func(t *testing.T) {
		ps := newAddressBookTestNode(t)
		ps.AllowPrivatePeers = true
		ps.DisableSubnetLimit = true
		oversized(ps)
		if dropped := ps.trimAddressBook(); dropped != 2 {
			t.Errorf("dropped %d entries, want only the multicast address and the DNS name", dropped)
		}
	})

	t.Run("book size", func(t *testing.T) {
		ps := newAddressBookTestNode(t)
		fillAddressBook(ps, MaxAddressBookSize+50)
		ps.trimAddressBook()
		if got := len(storedPeers(ps)); got != MaxAddressBookSize {
			t.Errorf("address book holds %d entries, want %d", got, MaxAddressBookSize)
		}
	})

	t.Run("server start", func(t *testing.T) {
		ps, _ := newSyncTestNode(t)
		storeVerifiedPeers(ps, "224.0.0.1:19333")
		go ps.StartServer()
		waitForServerRunning(t, ps, 5*time.Second)
		if got := storedPeers(ps); len(got) != 0 {
			t.Errorf("started with %v, want no unusable address", got)
		}
	})
}

// TestRecordSeedPeers_KnownBeforeLookup checks that seeds count as configured and protected before
// their names are resolved.
func TestRecordSeedPeers_KnownBeforeLookup(t *testing.T) {
	ps := newAddressBookTestNode(t)
	ps.resolveSeed = func(_ context.Context, seed string, _ bool) []string {
		t.Errorf("seed %s was looked up", seed)
		return nil
	}
	ps.recordSeedPeers([]string{" ", "seed.example:19333", "198.51.100.1:19333"})
	if !ps.isSeedEndpoint("seed.example:19333") || !ps.isSeedEndpoint("198.51.100.1:19333") {
		t.Error("recorded seeds are not protected")
	}
	ps.syncStateMu.Lock()
	configured := ps.hasConfiguredSeeds
	ps.syncStateMu.Unlock()
	if !configured {
		t.Error("the sync gate does not know about the seeds")
	}
}

// TestGossipAddress_Sources checks which addresses are accepted from which peer.
func TestGossipAddress_Sources(t *testing.T) {
	const public, private, loopback = "203.0.113.9", "192.168.1.20", "127.0.0.1"
	tests := []struct {
		addr string
		// remote hosts the address is accepted from while private peers are allowed
		from []string
		want string
	}{
		{"198.51.100.9:19333", []string{public, private, loopback, ""}, "198.51.100.9:19333"},
		{" 198.51.100.9:019333", []string{public, private, loopback, ""}, "198.51.100.9:19333"},
		{"[2001:DB8::1]:19333", []string{public, private, loopback, ""}, "[2001:db8::1]:19333"},
		{"[::ffff:198.51.100.9]:19333", []string{public, private, loopback, ""}, "198.51.100.9:19333"},
		{"10.0.0.5:19333", []string{private, loopback}, "10.0.0.5:19333"},
		{"172.16.0.5:19333", []string{private, loopback}, "172.16.0.5:19333"},
		{"100.64.0.5:19333", []string{private, loopback}, "100.64.0.5:19333"},
		{"169.254.1.1:19333", []string{private, loopback}, "169.254.1.1:19333"},
		{"[fd00::5]:19333", []string{private, loopback}, "[fd00::5]:19333"},
		{"[::ffff:10.0.0.5]:19333", []string{private, loopback}, "10.0.0.5:19333"},
		{"127.0.0.1:19333", []string{loopback}, "127.0.0.1:19333"},
		{"[::1]:19333", []string{loopback}, "[::1]:19333"},
		{addr: "0.0.0.0:19333"},
		{addr: "[::]:19333"},
		{addr: "224.0.0.1:19333"},
		{addr: "[ff02::1]:19333"},
		{addr: "255.255.255.255:19333"},
		{addr: "peer.example:19333"},
		{addr: "localhost:19333"},
		{addr: "198.51.100.9"},
		{addr: "198.51.100.9:0"},
		{addr: "198.51.100.9:65536"},
		{addr: "198.51.100.9:-1"},
		{addr: "198.51.100.9:http"},
		{addr: ""},
	}
	ps := newAddressBookTestNode(t)
	for _, tc := range tests {
		for _, remote := range []string{public, private, loopback, ""} {
			ps.AllowPrivatePeers = true
			got, ok := ps.gossipAddress(tc.addr, remote)
			if want := slices.Contains(tc.from, remote); ok != want || (ok && got != tc.want) {
				t.Errorf("gossipAddress(%q, %q) = %q, %v; want %q, %v", tc.addr, remote, got, ok, tc.want, want)
			}
			// With private peers disallowed only public addresses remain.
			ps.AllowPrivatePeers = false
			if _, ok := ps.gossipAddress(tc.addr, remote); ok != slices.Contains(tc.from, public) {
				t.Errorf("gossipAddress(%q, %q) = %v on a public network", tc.addr, remote, ok)
			}
		}
	}
}

// TestGossipIngest_FiltersAddresses checks that both address messages apply gossipAddress.
func TestGossipIngest_FiltersAddresses(t *testing.T) {
	list := []string{
		"0.0.0.0:19333", "10.0.0.5:19333", "127.0.0.1:19444", "100.64.0.5:19333", "peer.example:19333",
		"224.0.0.1:19333", "198.51.100.9:019333",
	}
	nodes := make([]DHTNodeInfo, len(list))
	for i, addr := range list {
		nodes[i] = DHTNodeInfo{Address: addr}
	}
	for name, ingest := range map[string]func(ps *PeerServer, remote string){
		"PEERS_LIST": func(ps *PeerServer, remote string) { ps.ingestPeerAddresses(list, remote, false, nil) },
		"DHT_NODES":  func(ps *PeerServer, remote string) { ps.ingestDHTNodes(nodes, remote, nil) },
	} {
		for remote, want := range map[string][]string{
			"203.0.113.9":  {"198.51.100.9:19333"},
			"192.168.1.20": {"10.0.0.5:19333", "100.64.0.5:19333", "198.51.100.9:19333"},
			"127.0.0.1":    {"10.0.0.5:19333", "100.64.0.5:19333", "127.0.0.1:19444", "198.51.100.9:19333"},
		} {
			ps := newAddressBookTestNode(t)
			ps.AllowPrivatePeers = true
			ingest(ps, remote)
			if got := storedPeers(ps); !slices.Equal(got, want) {
				t.Errorf("%s from %s stored %v, want %v", name, remote, got, want)
			}
			if n := len(ps.probingPeers); n != 0 {
				t.Errorf("%s from %s started %d probes for a peer that did not connect to this node", name, remote, n)
			}
		}
	}
}

// TestGetPeers_OffersOnlyUsableAddresses checks that private addresses are not sent to the internet.
func TestGetPeers_OffersOnlyUsableAddresses(t *testing.T) {
	ps := newAddressBookTestNode(t)
	ps.AllowPrivatePeers = true
	storeVerifiedPeers(ps, "192.168.1.5:19333", "198.51.100.9:19333")
	req, _ := json.Marshal(Message{NetworkID: ps.GetNetworkID(), Type: "GET_PEERS"})
	for remote, want := range map[string][]string{
		"203.0.113.9":  {"198.51.100.9:19333"},
		"192.168.1.20": {"192.168.1.5:19333", "198.51.100.9:19333"},
	} {
		client, server := net.Pipe()
		sess := &inboundConnSession{conn: server, remoteIP: remote, remoteAddr: remote + ":40000", deadline: time.Now().Add(10 * time.Second)}
		go ps.processInboundFrame(sess, req, nil)
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(client).ReadBytes('\n')
		_ = client.Close()
		_ = server.Close()
		var resp struct{ Payload []string }
		if err != nil || json.Unmarshal(line, &resp) != nil {
			t.Fatalf("no answer to %s: %q, %v", remote, line, err)
		}
		sort.Strings(resp.Payload)
		if !slices.Equal(resp.Payload, want) {
			t.Errorf("offered %v to %s, want %v", resp.Payload, remote, want)
		}
	}
}

// TestInboundProbeBudget covers the limit on dials that one source can cause.
func TestInboundProbeBudget(t *testing.T) {
	ps := newAddressBookTestNode(t)
	now := time.Now()
	take := func(ip string, at time.Time) bool {
		ps.reachabilityMu.Lock()
		defer ps.reachabilityMu.Unlock()
		return ps.takeInboundProbeLocked(net.ParseIP(ip), at)
	}
	for i := range maxInboundProbesPerSource {
		if !take("198.51.100.7", now) {
			t.Fatalf("probe %d refused", i+1)
		}
		if !take(fmt.Sprintf("2001:db8:0:1::%d", i+1), now) {
			t.Fatalf("IPv6 probe %d refused", i+1)
		}
	}
	if take("198.51.100.7", now) || take("::ffff:198.51.100.7", now) {
		t.Error("the limit of an IPv4 address is not applied")
	}
	if take("2001:db8:0:1::ffff", now) {
		t.Error("the limit of an IPv6 /64 is not applied")
	}
	if !take("198.51.100.8", now) || !take("2001:db8:0:2::1", now) {
		t.Error("another source was refused")
	}
	for range 10 * maxInboundProbesPerSource {
		if !take("127.0.0.1", now) {
			t.Fatal("loopback was refused")
		}
	}
	if !take("198.51.100.7", now.Add(SelfAnnounceInterval)) {
		t.Error("the limit did not end after SelfAnnounceInterval")
	}

	// The table is bounded, and expired entries make room.
	for i := range maxInboundProbeSources + 10 {
		take(fmt.Sprintf("11.%d.%d.1", i/250, i%250), now)
	}
	if got := len(ps.inboundProbeBudgets); got != maxInboundProbeSources {
		t.Errorf("table holds %d sources, want %d", got, maxInboundProbeSources)
	}
	if take("203.0.113.1", now) {
		t.Error("a new source was accepted with a full table")
	}
	if !take("203.0.113.1", now.Add(SelfAnnounceInterval)) {
		t.Error("expired entries did not make room")
	}

	for key := range ps.inboundProbeBudgets {
		ps.inboundProbeBudgets[key] = probeBudget{used: 1, resetAt: now.Add(-time.Second)}
	}
	ps.pruneStaleRuntimeMaps()
	if got := len(ps.inboundProbeBudgets); got != 0 {
		t.Errorf("%d expired entries left after the cleanup", got)
	}
}

// TestVerifyAndAddInboundPeer_RefusedWithoutDial lists announcements that must not cause a connection.
func TestVerifyAndAddInboundPeer_RefusedWithoutDial(t *testing.T) {
	const host = "198.51.100.7"
	for name, tc := range map[string]struct {
		network string
		addr    string
		prepare func(ps *PeerServer)
	}{
		"used up budget": {addr: host + ":19333", prepare: func(ps *PeerServer) {
			ps.inboundProbeBudgets = map[string]probeBudget{host: {used: maxInboundProbesPerSource, resetAt: time.Now().Add(time.Minute)}}
		}},
		"banned host":          {addr: host + ":19333", prepare: func(ps *PeerServer) { ps.AddBanScore(host, 100) }},
		"private address":      {addr: "10.0.0.5:19333"},
		"carrier-grade NAT":    {addr: "100.64.0.5:19333"},
		"multicast":            {addr: "224.0.0.1:19333", prepare: func(ps *PeerServer) { ps.AllowPrivatePeers = true }},
		"public host, regtest": {network: "ARMX-REGTEST-1", addr: host + ":19333"},
		"known unreachable, other spelling": {addr: host + ":+19333", prepare: func(ps *PeerServer) {
			ps.markPeerUnreachable(host+":19333", time.Minute)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.network == "" {
				tc.network = "ARMX-TESTNET-1"
			}
			ps := NewPeerServer("0", nil, t.TempDir(), tc.network)
			ps.AllowPrivatePeers = false
			t.Cleanup(ps.Stop)
			if tc.prepare != nil {
				tc.prepare(ps)
			}
			ps.verifyAndAddInboundPeer(tc.addr)
			ps.reachabilityMu.Lock()
			defer ps.reachabilityMu.Unlock()
			if len(ps.probingPeers) != 0 {
				t.Errorf("probe started: %v", ps.probingPeers)
			}
		})
	}
}

// TestVerifyAndAddInboundPeer_KeptWithoutFreeSlot checks that an announced peer is probed later when
// all outbound slots are in use.
func TestVerifyAndAddInboundPeer_KeptWithoutFreeSlot(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	ps.MaxInboundPeers, ps.MaxOutboundPeers = 1, 1
	busy := honestSyncPeer(bc.GetLatestBlock(), nil).start(t)
	storeVerifiedPeers(ps, busy)
	if _, err := ps.QueryPeer(busy, Message{NetworkID: ps.GetNetworkID(), Type: "GET_HEIGHT"}, 3*time.Second); err != nil {
		t.Fatalf("QueryPeer: %v", err)
	}

	announced := honestSyncPeer(bc.GetLatestBlock(), nil)
	addr := announced.start(t)
	ps.verifyAndAddInboundPeer(addr)
	waitUntil(t, "the announced address to be stored", 3*time.Second, func() bool { return ps.HasPeer(addr) })
	if ps.isPeerVerified(addr) || ps.isPeerUnreachable(addr) || announced.count("GET_HEIGHT") != 0 {
		t.Error("the announced peer was contacted or judged without a free slot")
	}
	if ps.getExistingOutboundSession(busy) == nil {
		t.Error("an unverified address displaced the session of a verified peer")
	}
}

// TestVerifyAndAddInboundPeer_FullBook checks that a reachable peer without a place in the address
// book does not enter the routing table either.
func TestVerifyAndAddInboundPeer_FullBook(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	fillAddressBook(ps, MaxAddressBookSize)
	addr := honestSyncPeer(bc.GetLatestBlock(), nil).start(t)
	ps.verifyAndAddInboundPeer(addr)
	waitUntil(t, "the probe to end", 5*time.Second, func() bool {
		ps.reachabilityMu.Lock()
		defer ps.reachabilityMu.Unlock()
		return len(ps.probingPeers) == 0
	})
	if ps.HasPeer(addr) || slices.Contains(ps.DHT.GetAllAddresses(), addr) {
		t.Errorf("peer stored: address book %v, routing table %v", ps.HasPeer(addr), ps.DHT.GetAllAddresses())
	}
}

func TestMarkPeerUnreachable_Bounded(t *testing.T) {
	ps := newAddressBookTestNode(t)
	last := ""
	for i := range maxUnreachablePeers + 500 {
		last = fmt.Sprintf("11.%d.%d.1:19333", i/250, i%250)
		ps.markPeerUnreachable(last, time.Hour)
		if n := len(ps.unreachablePeers); n > maxUnreachablePeers {
			t.Fatalf("cache holds %d addresses, want at most %d", n, maxUnreachablePeers)
		}
	}
	if !ps.isPeerUnreachable(last) {
		t.Error("the latest address was not stored")
	}
}

// TestEvictIdleOutboundSession_Ranks checks which sessions each kind of requester may displace.
func TestEvictIdleOutboundSession_Ranks(t *testing.T) {
	const seed, verified, untested = "198.51.100.1:19333", "198.51.100.2:19333", "198.51.100.3:19333"
	for name, tc := range map[string]struct {
		requester string
		want      []string // displaced sessions in order, until the request is refused
	}{
		"untested": {"203.0.113.1:19333", []string{untested}},
		"verified": {"203.0.113.2:19333", []string{verified, untested}},
		"seed":     {"203.0.113.3:19333", []string{verified, untested, seed}},
	} {
		t.Run(name, func(t *testing.T) {
			ps := newAddressBookTestNode(t)
			ps.recordSeedPeers([]string{seed, "203.0.113.3:19333"})
			storeVerifiedPeers(ps, seed, verified, "203.0.113.2:19333")
			// The seed has been idle for longest and the untested peer was used last.
			for i, addr := range []string{seed, verified, untested} {
				client, server := net.Pipe()
				t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
				sess := &outboundPeerSession{peerAddress: addr, conn: client}
				sess.lastUsed.Store(int64(i + 1))
				sess.lastAppTraffic.Store(int64(i + 1))
				ps.outboundSessions[addr] = sess
			}
			var got []string
			for {
				open := ps.outboundSessionAddresses(nil)
				if !ps.evictIdleOutboundSession(tc.requester) {
					break
				}
				left := ps.outboundSessionAddresses(nil)
				got = append(got, slices.DeleteFunc(open, func(addr string) bool { return slices.Contains(left, addr) })...)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("displaced %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRelay_SkipsUntestedAddresses checks that blocks and transactions go to verified peers only.
func TestRelay_SkipsUntestedAddresses(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	verified, untested := honestSyncPeer(genesis, nil), honestSyncPeer(genesis, nil)
	storeVerifiedPeers(ps, verified.start(t))
	untestedAddr := untested.start(t)
	if err := ps.AddPeer(untestedAddr); err != nil || !ps.HasPeer(untestedAddr) {
		t.Fatalf("AddPeer: %v", err)
	}

	sender := newTestAccount(t, "sender")
	tx := func(nonce int64) core.Transaction {
		return core.Transaction{Sender: sender.Address, Recipient: newTestAccount(t, "recipient").Address, Amount: core.CoinUnit, Fee: core.MinRelayFee, Nonce: nonce, Type: core.TxTypeStandard}
	}
	bc.Lock.Lock()
	bc.Mempool = append(bc.Mempool, tx(1))
	bc.Lock.Unlock()
	ps.RelayTransaction(tx(2), "")
	ps.RelayBlock(linkedTestBlocks(genesis, 1)[0], "")
	ps.RebroadcastMempool()
	ps.SyncMempool()

	waitUntil(t, "the verified peer to receive everything", 5*time.Second, func() bool {
		return verified.count("NEW_TX") == 2 && verified.count("NEW_BLOCK") == 1 && verified.count("GET_MEMPOOL") == 1
	})
	untested.mu.Lock()
	defer untested.mu.Unlock()
	if len(untested.seen) != 0 {
		t.Errorf("the untested address received %v", untested.seen)
	}
}

// TestRelayFanOut_WithinOutboundSlots checks that one relay never has more sends in flight than
// there are outbound slots.
func TestRelayFanOut_WithinOutboundSlots(t *testing.T) {
	ps := newAddressBookTestNode(t)
	targets := make([]string, 5*MaxOutboundPeersDefault)
	var mu sync.Mutex
	inFlight, most, sent := 0, 0, 0
	ps.relayFanOut(targets, func(string) {
		mu.Lock()
		inFlight++
		most = max(most, inFlight)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		inFlight--
		sent++
		mu.Unlock()
	}, nil)
	waitUntil(t, "all sends", 10*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return sent == len(targets)
	})
	if most > MaxOutboundPeersDefault {
		t.Errorf("%d sends in flight, want at most %d", most, MaxOutboundPeersDefault)
	}
}

// silentPeer accepts connections and never answers.
func silentPeer(t *testing.T) string {
	return startScriptedPeer(t, func(rawInboundMessage) *Message { return nil })
}

// TestSyncBestPeer_ProbesNewPeersInBackground checks that untested addresses neither delay a sync
// round nor stay untested.
func TestSyncBestPeer_ProbesNewPeersInBackground(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	blocks := linkedTestBlocks(genesis, 2)
	storeVerifiedPeers(ps, honestSyncPeer(genesis, blocks).start(t))
	silent, good := silentPeer(t), honestSyncPeer(genesis, nil).start(t)
	for _, addr := range []string{silent, good} {
		if err := ps.AddPeer(addr); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
	}

	start := time.Now()
	ps.SyncBestPeer()
	if took := time.Since(start); took >= InboundProbeTimeout-500*time.Millisecond {
		t.Errorf("the round took %v, so it waited for the silent address", took)
	}
	if tip := bc.GetLatestBlock(); tip.Hash != blocks[1].Hash {
		t.Errorf("tip = #%d, want #2 from the verified peer", tip.Index)
	}
	if ps.launchNewPeerProbes([]string{good}) {
		t.Error("a second probe round started while one was running")
	}
	waitUntil(t, "the good address to be verified", 5*time.Second, func() bool { return ps.isPeerVerified(good) })
	waitUntil(t, "the silent address to be judged", 10*time.Second, func() bool { return recordedPeerFailures(ps, silent) != 0 })
	waitUntil(t, "the probe round to end", 5*time.Second, func() bool { return !ps.newPeerProbesRunning.Load() })
}

// TestSyncBestPeer_AsksUntestedPeersAsLastResort covers the first start and the loss of all known peers.
func TestSyncBestPeer_AsksUntestedPeersAsLastResort(t *testing.T) {
	ps, bc := newSyncTestNode(t)
	genesis := bc.GetLatestBlock()
	blocks := linkedTestBlocks(genesis, 2)
	storeVerifiedPeers(ps, "127.0.0.1:"+getFreePort(t)) // offline
	addr := honestSyncPeer(genesis, blocks).start(t)
	if err := ps.AddPeer(addr); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	ps.SyncBestPeer()
	if tip := bc.GetLatestBlock(); tip.Hash != blocks[1].Hash {
		t.Errorf("tip = #%d, want #2 from the untested peer", tip.Index)
	}
	if !ps.isPeerVerified(addr) {
		t.Error("the peer that delivered blocks is not verified")
	}
}

// TestProbeNewPeers_FullSlots checks that new peers are found while every outbound slot is in use, at
// the cost of an idle session but never of a seed session.
func TestProbeNewPeers_FullSlots(t *testing.T) {
	for _, seedSession := range []bool{false, true} {
		t.Run(fmt.Sprintf("seed=%v", seedSession), func(t *testing.T) {
			ps, bc := newSyncTestNode(t)
			ps.MaxInboundPeers, ps.MaxOutboundPeers = 1, 1
			genesis := bc.GetLatestBlock()
			busy := honestSyncPeer(genesis, nil).start(t)
			if seedSession {
				ps.recordSeedPeers([]string{busy})
			}
			storeVerifiedPeers(ps, busy)
			if _, err := ps.QueryPeer(busy, Message{NetworkID: ps.GetNetworkID(), Type: "GET_HEIGHT"}, 3*time.Second); err != nil {
				t.Fatalf("QueryPeer: %v", err)
			}
			addr := honestSyncPeer(genesis, nil).start(t)
			if err := ps.AddPeer(addr); err != nil {
				t.Fatalf("AddPeer: %v", err)
			}

			ps.probeNewPeers([]string{addr})
			if got := ps.isPeerVerified(addr); got == seedSession {
				t.Errorf("new peer verified = %v, want %v", got, !seedSession)
			}
			if got := recordedPeerFailures(ps, addr); got != 0 {
				t.Errorf("new peer has %d failures, want 0", got)
			}
			if got := ps.getExistingOutboundSession(busy) != nil; got != seedSession {
				t.Errorf("existing session open = %v, want %v", got, seedSession)
			}
			if ps.getExistingOutboundSession(addr) != nil {
				t.Error("the probe kept the last outbound slot")
			}
		})
	}
}

func TestSamplePeers(t *testing.T) {
	peers := []string{"a", "b", "c", "d"}
	if got := samplePeers(slices.Clone(peers), 4); !slices.Equal(got, peers) {
		t.Errorf("samplePeers(4) = %v, want all", got)
	}
	got := samplePeers(slices.Clone(peers), 3)
	sort.Strings(got)
	if len(slices.Compact(got)) != 3 || slices.ContainsFunc(got, func(p string) bool { return !slices.Contains(peers, p) }) {
		t.Errorf("samplePeers(3) = %v, want 3 different elements", got)
	}
}
