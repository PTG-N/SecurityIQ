package respond

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		p, err := parsePrefix(s)
		if err != nil {
			panic(err)
		}
		out = append(out, p)
	}
	return out
}

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func findFilters(plan []wfpFilterSpec, layer wfpLayer, prefix string) []wfpFilterSpec {
	var out []wfpFilterSpec
	for _, f := range plan {
		if f.Layer == layer && strings.HasPrefix(f.Name, prefix) {
			out = append(out, f)
		}
	}
	return out
}

func TestWFPPlanShape(t *testing.T) {
	plan, err := testPlan(pfx("203.0.113.10", "10.20.0.0/16", "2001:db8::/64"), addrs("10.0.0.53", "fd00::53"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range wfpLayers {
		blocks := findFilters(plan, l, "block all")
		if len(blocks) != 1 || blocks[0].Action != wfpBlock || blocks[0].Weight != weightBlockAll || len(blocks[0].Conditions) != 0 {
			t.Fatalf("%s: block-all %+v", l, blocks)
		}
		lo := findFilters(plan, l, "permit loopback")
		if len(lo) != 1 || lo[0].Conditions[0].Field != fieldFlags || lo[0].Conditions[0].Match != matchFlagsAllSet ||
			lo[0].Conditions[0].U32 != condFlagIsLoopback {
			t.Fatalf("%s: loopback %+v", l, lo)
		}
		if l.key().IsZero() {
			t.Fatalf("%s has no layer key", l)
		}
	}
	// Every permit outranks the block-all filter; only block-all blocks.
	for _, f := range plan {
		if f.Action == wfpBlock && !strings.HasPrefix(f.Name, "block all") {
			t.Fatalf("unexpected block %+v", f)
		}
		if f.Action == wfpPermit && f.Weight <= weightBlockAll {
			t.Fatalf("permit not above block: %+v", f)
		}
		for _, c := range f.Conditions {
			if c.Field.key().IsZero() {
				t.Fatalf("unknown field %q", c.Field)
			}
			if c.Field == fieldRemoteAddr && c.Prefix.Addr().Is4() == f.Layer.v6() {
				t.Fatalf("address family mismatch in %+v", f)
			}
		}
	}
	// Allow hosts (SR2-04 default): outbound only, per family, and only
	// for SYSTEM (the image id is unknown in this plan).
	if h := findFilters(plan, wfpConnectV4, "permit host"); len(h) != 2 {
		t.Fatalf("v4 hosts %+v", h)
	}
	for _, h := range findFilters(plan, wfpConnectV4, "permit host") {
		if len(h.Conditions) != 2 || h.Conditions[1].Field != fieldUserID || strings.Join(h.Conditions[1].SIDs, ",") != "S-1-5-18" {
			t.Fatalf("allow host not limited to the agent: %+v", h)
		}
	}
	if h := findFilters(plan, wfpRecvV4, "permit host"); len(h) != 0 {
		t.Fatalf("v4 inbound hosts %+v", h)
	}
	if h := findFilters(plan, wfpConnectV6, "permit host"); len(h) != 1 || h[0].Conditions[0].Prefix.String() != "2001:db8::/64" {
		t.Fatalf("v6 hosts %+v", h)
	}
	// DNS only outbound, only to the resolvers, port 53, UDP or TCP.
	d := findFilters(plan, wfpConnectV4, "permit dns")
	if len(d) != 1 {
		t.Fatalf("dns %+v", d)
	}
	var gotAddr, gotPort bool
	protos := map[uint8]bool{}
	for _, c := range d[0].Conditions {
		switch c.Field {
		case fieldRemoteAddr:
			gotAddr = c.Prefix.String() == "10.0.0.53/32"
		case fieldRemotePort:
			gotPort = c.U16 == 53
		case fieldProtocol:
			protos[c.U8] = true
		}
	}
	if !gotAddr || !gotPort || !protos[protoUDP] || !protos[protoTCP] {
		t.Fatalf("dns conditions %+v", d[0].Conditions)
	}
	if len(findFilters(plan, wfpRecvV4, "permit dns")) != 0 || len(findFilters(plan, wfpRecvV6, "permit dns")) != 0 {
		t.Fatal("inbound DNS permitted")
	}
	if len(findFilters(plan, wfpConnectV6, "permit dns")) != 1 {
		t.Fatal("v6 resolver missing")
	}
	// DHCP / DHCPv6 / NDP.
	for _, c := range []struct {
		l    wfpLayer
		name string
	}{{wfpConnectV4, "permit dhcp "}, {wfpRecvV4, "permit dhcp "}, {wfpConnectV6, "permit dhcpv6"}, {wfpRecvV6, "permit dhcpv6"},
		{wfpConnectV6, "permit ndp"}, {wfpRecvV6, "permit ndp"}} {
		if len(findFilters(plan, c.l, c.name)) != 1 {
			t.Fatalf("%s missing at %s", c.name, c.l)
		}
	}
	dh := findFilters(plan, wfpConnectV4, "permit dhcp ")[0]
	if len(dh.Conditions) != 4 || dh.Conditions[1].U16 != 68 || dh.Conditions[2].U16 != 67 || dh.Conditions[3].Field != fieldUserID {
		t.Fatalf("dhcp %+v", dh)
	}
	if len(findFilters(plan, wfpConnectV4, "permit ndp")) != 0 {
		t.Fatal("ndp on v4 layer")
	}
}

func TestWFPPlanNoResolversNoOpenDNS(t *testing.T) {
	plan, err := testPlan(pfx("203.0.113.10"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range plan {
		if strings.HasPrefix(f.Name, "permit dns") {
			t.Fatalf("DNS permit without resolvers: %+v", f)
		}
		for _, c := range f.Conditions {
			if c.Field == fieldRemotePort && c.U16 == 53 {
				t.Fatalf("port 53 open: %+v", f)
			}
		}
	}
}

func TestWFPPlanRefusals(t *testing.T) {
	if _, err := testPlan(nil, nil); err == nil {
		t.Fatal("empty allow accepted")
	}
	if _, err := testPlan([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil); err == nil {
		t.Fatal("/0 accepted")
	}
	if _, err := testPlan([]netip.Prefix{{}}, nil); err == nil {
		t.Fatal("invalid prefix accepted")
	}
	many := make([]netip.Prefix, 0, 1200)
	for i := 0; i < 1200; i++ {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 32))
	}
	if _, err := testPlan(many, nil); err == nil {
		t.Fatal("oversized plan accepted")
	}
}

func TestWFPPlanDeterministic(t *testing.T) {
	a, _ := testPlan(pfx("10.1.1.1", "10.0.0.0/8", "10.1.1.1"), addrs("10.0.0.53", "10.0.0.53", "0.0.0.0"))
	b, _ := testPlan(pfx("10.0.0.0/8", "10.1.1.1"), addrs("10.0.0.53"))
	if planSignature(a) != planSignature(b) {
		t.Fatal("same inputs gave different plans")
	}
	c, _ := testPlan(pfx("10.0.0.0/8"), addrs("10.0.0.53"))
	if planSignature(a) == planSignature(c) {
		t.Fatal("different inputs gave the same signature")
	}
	if len(findFilters(a, wfpConnectV4, "permit dns")) != 1 {
		t.Fatal("duplicate or unspecified resolver kept")
	}
	// v4-mapped allow entries are treated as IPv4.
	m, err := testPlan([]netip.Prefix{netip.MustParsePrefix("::ffff:10.1.1.1/128")}, nil)
	if err != nil || len(findFilters(m, wfpConnectV4, "permit host 10.1.1.1/32")) != 1 {
		t.Fatalf("mapped %v", err)
	}
}

func TestWFPGUIDText(t *testing.T) {
	g := mustWFPGUID("{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}")
	if g.String() != "{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}" || g.Data4[0] != 0x90 || g.Data4[7] != 0x82 {
		t.Fatal(g)
	}
	b, _ := json.Marshal(struct{ K wfpGUID }{g})
	var back struct{ K wfpGUID }
	if err := json.Unmarshal(b, &back); err != nil || back.K != g {
		t.Fatalf("%s %v", b, err)
	}
	for _, bad := range []string{"", "nope", "{C38D57D1-05A7-4C33-904F-7FBCEEE60E8Z}", "C38D57D1-05A7-4C33-904F"} {
		if _, err := parseWFPGUID(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	k1, _ := newWFPKey()
	k2, _ := newWFPKey()
	if k1 == k2 || k1.IsZero() || k1.Data3>>12 != 4 {
		t.Fatal("bad random keys")
	}
}

// fakeWFP is an in-memory filter engine with transactions.
type fakeWFP struct {
	filters  map[wfpGUID]wfpFilterSpec
	inTxn    bool
	staged   map[wfpGUID]wfpFilterSpec
	opens    int
	failAdd  int // fail the n-th AddFilter (1-based) of the next transaction
	adds     int
	failOpen error
	sublayer bool
}

func newFakeWFP() *fakeWFP { return &fakeWFP{filters: map[wfpGUID]wfpFilterSpec{}} }

func (e *fakeWFP) opener() wfpOpener {
	return func() (wfpEngine, error) {
		if e.failOpen != nil {
			return nil, e.failOpen
		}
		e.opens++
		return e, nil
	}
}

func (e *fakeWFP) Begin() error {
	if e.inTxn {
		return errors.New("nested transaction")
	}
	e.inTxn, e.adds = true, 0
	e.staged = map[wfpGUID]wfpFilterSpec{}
	for k, v := range e.filters {
		e.staged[k] = v
	}
	return nil
}

func (e *fakeWFP) Commit() error {
	if !e.inTxn {
		return errors.New("no transaction")
	}
	e.filters, e.inTxn = e.staged, false
	return nil
}

func (e *fakeWFP) Abort() error { e.inTxn = false; e.staged = nil; return nil }

func (e *fakeWFP) EnsureProviderAndSubLayer() error {
	if !e.inTxn {
		return errors.New("outside transaction")
	}
	e.sublayer = true
	return nil
}

func (e *fakeWFP) AddFilter(f wfpFilterSpec) error {
	if !e.inTxn {
		return errors.New("outside transaction")
	}
	e.adds++
	if e.failAdd != 0 && e.adds == e.failAdd {
		e.failAdd = 0
		return errors.New("FWP_E_INVALID_PARAMETER")
	}
	if f.Key.IsZero() {
		return errors.New("zero key")
	}
	if _, ok := e.staged[f.Key]; ok {
		return errors.New("FWP_E_ALREADY_EXISTS")
	}
	e.staged[f.Key] = f
	return nil
}

func (e *fakeWFP) DeleteFilter(k wfpGUID) error {
	if !e.inTxn {
		return errors.New("outside transaction")
	}
	if _, ok := e.staged[k]; !ok {
		return errWFPNotFound
	}
	delete(e.staged, k)
	return nil
}

func (e *fakeWFP) FilterExists(k wfpGUID) (bool, error) {
	_, ok := e.filters[k]
	return ok, nil
}

func (e *fakeWFP) RemoveProviderAndSubLayer() error {
	if len(e.filters) == 0 {
		e.sublayer = false
	}
	return nil
}

func (e *fakeWFP) Close() error { return nil }

func TestWFPIsolateReleaseExactKeys(t *testing.T) {
	dir := t.TempDir()
	eng := newFakeWFP()
	foreign := wfpGUID{Data1: 0xdead} // somebody else's filter
	eng.filters[foreign] = wfpFilterSpec{Key: foreign, Name: "foreign"}
	fw := newWFPFirewall(dir, eng.opener(), func() ([]netip.Addr, error) { return addrs("10.0.0.53"), nil })
	ctx := context.Background()
	n, err := fw.Isolate(ctx, pfx("203.0.113.10"), DefaultIsolationOptions())
	if err != nil || n == 0 || len(eng.filters) != n+1 || !eng.sublayer {
		t.Fatalf("n=%d err=%v filters=%d", n, err, len(eng.filters))
	}
	if !fw.Isolated() {
		t.Fatal("no record")
	}
	rec, _ := fw.readRecord()
	if len(rec.Filters) != n || len(rec.Stale) != 0 || len(rec.Resolvers) != 1 {
		t.Fatalf("%+v", rec)
	}
	// Idempotent: same plan, nothing added.
	if n2, err := fw.Isolate(ctx, pfx("203.0.113.10"), DefaultIsolationOptions()); err != nil || n2 != 0 || len(eng.filters) != n+1 {
		t.Fatalf("re-isolate added %d (%v)", n2, err)
	}
	// Somebody deletes two of our filters: repaired under the same keys.
	delete(eng.filters, rec.Filters[0].Key)
	delete(eng.filters, rec.Filters[3].Key)
	if m, _ := fw.Verify(); m != 2 {
		t.Fatalf("verify missing=%d", m)
	}
	if n3, err := fw.Isolate(ctx, pfx("203.0.113.10"), DefaultIsolationOptions()); err != nil || n3 != 2 {
		t.Fatalf("repair added %d (%v)", n3, err)
	}
	if _, ok := eng.filters[rec.Filters[0].Key]; !ok {
		t.Fatal("not re-added under recorded key")
	}
	if m, _ := fw.Verify(); m != 0 {
		t.Fatal("still missing")
	}
	if err := fw.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if len(eng.filters) != 1 || eng.filters[foreign].Name != "foreign" {
		t.Fatalf("release removed the wrong filters: %v", eng.filters)
	}
	if fw.Isolated() {
		t.Fatal("record left behind")
	}
	// Releasing again (not isolated) is fine.
	if err := fw.Release(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestWFPReplaceOnNewAllowList(t *testing.T) {
	eng := newFakeWFP()
	fw := newWFPFirewall(t.TempDir(), eng.opener(), nil)
	ctx := context.Background()
	if _, err := fw.Isolate(ctx, pfx("203.0.113.10"), DefaultIsolationOptions()); err != nil {
		t.Fatal(err)
	}
	first, _ := fw.readRecord()
	n, err := fw.Isolate(ctx, pfx("203.0.113.10", "198.51.100.0/24"), DefaultIsolationOptions())
	if err != nil || n != len(eng.filters) {
		t.Fatalf("n=%d filters=%d err=%v", n, len(eng.filters), err)
	}
	for _, f := range first.Filters {
		if _, ok := eng.filters[f.Key]; ok {
			t.Fatal("old filter survived the replace")
		}
	}
	rec, _ := fw.readRecord()
	if len(rec.Stale) != 0 || rec.Signature == first.Signature {
		t.Fatalf("%+v", rec)
	}
}

func TestWFPFailedTransactionLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	eng := newFakeWFP()
	fw := newWFPFirewall(dir, eng.opener(), nil)
	eng.failAdd = 3
	if _, err := fw.Isolate(context.Background(), pfx("203.0.113.10"), DefaultIsolationOptions()); err == nil {
		t.Fatal("expected failure")
	}
	if len(eng.filters) != 0 || fw.Isolated() {
		t.Fatalf("partial state: %d filters, record=%v", len(eng.filters), fw.Isolated())
	}
	// A failed replace keeps the previous isolation and its record.
	if _, err := fw.Isolate(context.Background(), pfx("203.0.113.10"), DefaultIsolationOptions()); err != nil {
		t.Fatal(err)
	}
	before, _ := fw.readRecord()
	count := len(eng.filters)
	eng.failAdd = 2
	if _, err := fw.Isolate(context.Background(), pfx("198.51.100.1"), DefaultIsolationOptions()); err == nil {
		t.Fatal("expected failure")
	}
	after, _ := fw.readRecord()
	if len(eng.filters) != count || after.Signature != before.Signature || len(after.Stale) != 0 {
		t.Fatal("failed replace changed the applied isolation")
	}
	// Engine unavailable: error, no record.
	eng2 := newFakeWFP()
	eng2.failOpen = errors.New("access denied")
	fw2 := newWFPFirewall(t.TempDir(), eng2.opener(), nil)
	if _, err := fw2.Isolate(context.Background(), pfx("203.0.113.10"), DefaultIsolationOptions()); err == nil || fw2.Isolated() {
		t.Fatal("isolated without an engine")
	}
}

func TestWFPCrashBeforeFinalRecordStillReleasesExactly(t *testing.T) {
	dir := t.TempDir()
	eng := newFakeWFP()
	fw := newWFPFirewall(dir, eng.opener(), nil)
	ctx := context.Background()
	if _, err := fw.Isolate(ctx, pfx("203.0.113.10"), DefaultIsolationOptions()); err != nil {
		t.Fatal(err)
	}
	old, _ := fw.readRecord()
	// Simulate: a replace wrote its pending record (new keys + stale old
	// keys) and committed, then the agent died before finalising.
	plan, _ := testPlan(pfx("198.51.100.1"), nil)
	pending := &wfpRecord{Version: 1, Signature: planSignature(plan)}
	_ = eng.Begin()
	for i := range plan {
		plan[i].Key, _ = newWFPKey()
		_ = eng.AddFilter(plan[i])
	}
	for _, f := range old.Filters {
		_ = eng.DeleteFilter(f.Key)
		pending.Stale = append(pending.Stale, f.Key)
	}
	_ = eng.Commit()
	pending.Filters = plan
	if err := writeJSONAtomic(fw.statePath, pending); err != nil {
		t.Fatal(err)
	}
	// Restart re-asserts with the same allow list: the stale list forces a
	// clean replace instead of a "repair".
	if _, err := fw.Isolate(ctx, pfx("198.51.100.1"), DefaultIsolationOptions()); err != nil {
		t.Fatal(err)
	}
	if rec, _ := fw.readRecord(); len(rec.Stale) != 0 || len(eng.filters) != len(rec.Filters) {
		t.Fatalf("stale %d filters %d", len(rec.Stale), len(eng.filters))
	}
	if err := fw.Release(ctx); err != nil || len(eng.filters) != 0 {
		t.Fatalf("left %d (%v)", len(eng.filters), err)
	}
}

func TestWFPCorruptRecordRefuses(t *testing.T) {
	dir := t.TempDir()
	fw := newWFPFirewall(dir, newFakeWFP().opener(), nil)
	_ = os.WriteFile(fw.statePath, []byte("{"), 0o600)
	if _, err := fw.Isolate(context.Background(), pfx("203.0.113.10"), DefaultIsolationOptions()); err == nil {
		t.Fatal("isolated over a corrupt record")
	}
	if err := fw.Release(context.Background()); err == nil {
		t.Fatal("released with a corrupt record")
	}
}

func testPlan(allow []netip.Prefix, resolvers []netip.Addr) ([]wfpFilterSpec, error) {
	return buildWFPPlan(wfpPlanInput{Allow: allow, Resolvers: resolvers, Opts: DefaultIsolationOptions()})
}
