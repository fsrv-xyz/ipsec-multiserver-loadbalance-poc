package main

import (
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
