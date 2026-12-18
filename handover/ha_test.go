package main

import (
	"net"
	"slices"
	"testing"
)

func TestOnlyTheLastMoveStays(t *testing.T) {
	id := ikeID{1}
	ike := append([]byte{attrIKEID, 0}, append(id[:], 0)...)
	host := func(attr, last byte) []byte { return []byte{attr, 0x11, 0x94, 2, 10, 0, 1, last} }
	update := func(attrs ...[]byte) []byte {
		return slices.Concat(append([][]byte{{haVersion, ikeUpdate}, ike}, attrs...)...)
	}
	full := update(host(attrLocalAddr, 1), host(attrRemoteAddr, 40), []byte{8, 'v', 'p', 'n', 0})
	records := [][]byte{
		slices.Concat([]byte{haVersion, ikeAdd}, ike),
		full,
		slices.Concat([]byte{haVersion, childAdd}, ike, []byte{attrInboundSPI, 0, 0, 0, 7}),
		update(host(attrLocalAddr, 1), host(attrRemoteAddr, 41)),
		update(host(attrLocalAddr, 1), host(attrRemoteAddr, 40)),
	}
	s := &store{sas: map[ikeID]*lineage{}}
	inbound := map[uint32]bool{}
	for _, raw := range records {
		m, err := parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		s.add(m)
		inbound[m.spi] = m.typ == childAdd
	}
	got, _ := s.get(id, inbound)
	want := [][]byte{records[0], records[1], records[2], records[4]}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("record %v, want %v", got, want)
	}
}

func TestRecordSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	old, rekeyed := ikeID{1}, ikeID{2}
	attr := func(typ byte, id ikeID) []byte { return append([]byte{typ, 0}, append(id[:], 0)...) }
	records := [][]byte{
		slices.Concat([]byte{haVersion, ikeAdd}, attr(attrIKEID, old)),
		slices.Concat([]byte{haVersion, childAdd}, attr(attrIKEID, old), []byte{attrInboundSPI, 0, 0, 0, 7}),
		slices.Concat([]byte{haVersion, ikeAdd}, attr(attrIKEID, rekeyed), attr(attrRekeyID, old)),
		slices.Concat([]byte{haVersion, ikeDelete}, attr(attrIKEID, old)),
	}
	s := &store{sas: map[ikeID]*lineage{}, dir: dir}
	inbound := map[uint32]bool{}
	for _, raw := range records {
		m, err := parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		s.add(m)
		inbound[m.spi] = inbound[m.spi] || m.typ == childAdd
	}
	want, _ := s.get(rekeyed, inbound)

	restarted := &store{sas: map[ikeID]*lineage{}, dir: dir}
	if err := restarted.load(); err != nil {
		t.Fatal(err)
	}
	if got, _ := restarted.get(rekeyed, inbound); len(want) != 3 || !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("record %v after the restart, want %v", got, want)
	}
	if got, _ := restarted.get(old, inbound); got != nil {
		t.Fatalf("record %v of the rekeyed IKE SA", got)
	}

	restarted.remove(rekeyed)
	again := &store{sas: map[ikeID]*lineage{}, dir: dir}
	if err := again.load(); err != nil || len(again.sas) != 0 {
		t.Fatalf("%d IKE SAs after the record went, %v", len(again.sas), err)
	}
}

func TestQueuedMessagesFirst(t *testing.T) {
	ha, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	charon, err := net.DialUDP("udp", nil, ha.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	id := ikeID{3}
	if _, err := charon.Write(slices.Concat([]byte{haVersion, ikeAdd, attrIKEID, 0}, id[:], []byte{0})); err != nil {
		t.Fatal(err)
	}
	d := &daemon{store: store{sas: map[ikeID]*lineage{}}, ha: ha, charon: charon.LocalAddr().(*net.UDPAddr)}
	d.drain()
	if d.store.sas[id] == nil {
		t.Fatal("the queued message is not in the record")
	}
}
