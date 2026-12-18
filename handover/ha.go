package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// charon's ha plugin sends one message per change of an SA (ha_message.h): a version, a type, then attributes, each a
// type and a value whose encoding the type decides.
const haVersion = 6

const (
	ikeAdd = 1 + iota
	ikeUpdate
	ikeMidInitiator
	ikeMidResponder
	ikeDelete
	childAdd
	childDelete
)

const (
	attrIKEID      = 1
	attrRekeyID    = 2
	attrLocalAddr  = 6
	attrRemoteAddr = 7
	attrInboundSPI = 29
)

// ikeID is an IKE SA's initiator and responder SPI, in wire order, as vici prints them too.
type ikeID [16]byte

type message struct {
	raw        []byte
	typ        byte
	ike, rekey ikeID
	spi        uint32
	moved      bool
}

func parse(raw []byte) (message, error) {
	if len(raw) < 2 || raw[0] != haVersion {
		return message{}, fmt.Errorf("not an ha message of version %d", haVersion)
	}
	m := message{raw: raw, typ: raw[1]}
	var attrs []byte
	for b := raw[2:]; len(b) > 0; {
		attr := b[0]
		attrs = append(attrs, attr)
		b = b[1:]
		n, err := size(attr, b)
		if err != nil {
			return m, err
		}
		if n > len(b) {
			return m, fmt.Errorf("attribute %d cut short", attr)
		}
		switch attr {
		case attrIKEID:
			copy(m.ike[:], b[1:17])
		case attrRekeyID:
			copy(m.rekey[:], b[1:17])
		case attrInboundSPI:
			// htonl() of the SPI charon holds in network order: the wire order comes back in host order.
			m.spi = binary.BigEndian.Uint32(binary.NativeEndian.AppendUint32(nil, binary.BigEndian.Uint32(b)))
		}
		b = b[n:]
	}
	// What the ha plugin, as patched, sends when the client moved.
	m.moved = m.typ == ikeUpdate && bytes.Equal(attrs, []byte{attrIKEID, attrLocalAddr, attrRemoteAddr})
	return m, nil
}

// size is the length of a value of the attribute at the start of b, as ha_message.c encodes it.
func size(attr byte, b []byte) (int, error) {
	need := func(n int) error {
		if len(b) < n {
			return fmt.Errorf("attribute %d cut short", attr)
		}
		return nil
	}
	switch attr {
	case 1, 2: // IKE SA ID: version, initiator SPI, responder SPI, initiator flag
		return 18, nil
	case 3, 4, 5: // identity: type, length, encoding
		if err := need(3); err != nil {
			return 0, err
		}
		return 3 + int(binary.BigEndian.Uint16(b[1:])), nil
	case 6, 7, 11, 12, 13: // host: port, family, address
		if err := need(3); err != nil {
			return 0, err
		}
		switch b[2] {
		case 2: // AF_INET
			return 3 + 4, nil
		case 10: // AF_INET6
			return 3 + 16, nil
		}
		return 0, fmt.Errorf("address family %d", b[2])
	case 8: // string, NUL-terminated
		if i := slices.Index(b, 0); i >= 0 {
			return i + 1, nil
		}
		return 0, fmt.Errorf("attribute %d not terminated", attr)
	case 14, 27, 28, 38:
		return 1, nil
	case 20, 21, 22, 23, 24, 25, 31, 32, 36, 37, 43:
		return 2, nil
	case 9, 10, 29, 30, 35:
		return 4, nil
	case 15, 16, 17, 18, 19, 26, 39, 40, 41, 42: // length, bytes
		if err := need(2); err != nil {
			return 0, err
		}
		return 2 + int(binary.BigEndian.Uint16(b)), nil
	case 33, 34: // traffic selector: type, protocol, ports, dynamic flag, two addresses
		if err := need(1); err != nil {
			return 0, err
		}
		switch b[0] {
		case 7: // TS_IPV4_ADDR_RANGE
			return 7 + 2*4, nil
		case 8: // TS_IPV6_ADDR_RANGE
			return 7 + 2*16, nil
		}
		return 0, fmt.Errorf("traffic selector type %d", b[0])
	}
	return 0, fmt.Errorf("unknown attribute %d", attr)
}

// store holds, per IKE SA of this VPNK, the messages that recreate it elsewhere: those of the IKE SAs it rekeyed too,
// as its CHILD SAs may stem from their keys.
type store struct {
	sync.Mutex
	sas map[ikeID]*lineage
	// Where it keeps a file per lineage, for a restart of handover: the plugin never sends an SA's messages again.
	dir string
}

type lineage struct {
	current  ikeID
	messages []message
	file     string
}

// load takes up the lineages a handover before kept. The IKE SAs a lineage's current one rekeyed lead to it again,
// which get ignores.
func (s *store) load() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		id, err := hex.DecodeString(e.Name())
		if err != nil || len(id) != len(ikeID{}) {
			continue
		}
		l := &lineage{file: filepath.Join(s.dir, e.Name())}
		copy(l.current[:], id)
		data, err := os.ReadFile(l.file)
		if err != nil {
			return err
		}
		var raw [][]byte
		if err := json.Unmarshal(data, &raw); err != nil {
			return fmt.Errorf("%s: %w", l.file, err)
		}
		s.sas[l.current] = l
		for _, r := range raw {
			m, err := parse(r)
			if err != nil {
				return fmt.Errorf("%s: %w", l.file, err)
			}
			l.messages = append(l.messages, m)
			if m.typ == ikeAdd {
				s.sas[m.ike] = l
			}
		}
	}
	return nil
}

// write replaces the file: a kill while writing leaves the last whole one.
func write(file string, data []byte) error {
	if err := os.WriteFile(file+".new", data, 0o600); err != nil {
		return err
	}
	return os.Rename(file+".new", file)
}

func (s *store) save(l *lineage) {
	if s.dir == "" {
		return
	}
	var raw [][]byte
	for _, m := range l.messages {
		raw = append(raw, m.raw)
	}
	data, err := json.Marshal(raw)
	if err != nil {
		log.Print(err)
		return
	}
	file := filepath.Join(s.dir, hex.EncodeToString(l.current[:]))
	if err := write(file, data); err != nil {
		log.Print(err)
		return
	}
	if l.file != "" && l.file != file {
		os.Remove(l.file)
	}
	l.file = file
}

func (s *store) add(m message) {
	s.Lock()
	defer s.Unlock()
	l := s.sas[m.ike]
	switch m.typ {
	case ikeAdd:
		if old := s.sas[m.rekey]; old != nil && m.rekey != (ikeID{}) {
			l = old
		}
		if l == nil {
			l = &lineage{}
		}
		l.current = m.ike
		s.sas[m.ike] = l
	case ikeUpdate:
		// Only the last move counts: the target waits until it has the client where the source has it, which a move
		// away and back again still to come would pass early.
		if m.moved && l != nil {
			l.messages = slices.DeleteFunc(l.messages, func(o message) bool { return o.moved })
		}
	case childAdd:
	case ikeMidInitiator, ikeMidResponder:
		if l != nil {
			l.messages = slices.DeleteFunc(l.messages, func(o message) bool { return o.typ == m.typ && o.ike == m.ike })
		}
	case childDelete:
		if l != nil {
			l.messages = slices.DeleteFunc(l.messages, func(o message) bool { return o.typ == childAdd && o.spi == m.spi })
			s.save(l)
		}
		return
	case ikeDelete:
		delete(s.sas, m.ike)
		if l != nil && l.current == m.ike {
			s.drop(l)
		}
		return
	default:
		return
	}
	if l != nil {
		// shortcut: the messages of rekeyed IKE SAs stay until the client goes, a few per rekey; prune those no CHILD
		// SA needs any more if clients stay connected for long.
		l.messages = append(l.messages, m)
		s.save(l)
	}
}

func (s *store) drop(l *lineage) {
	for id, other := range s.sas {
		if other == l {
			delete(s.sas, id)
		}
	}
	if l.file != "" {
		os.Remove(l.file)
	}
}

// get returns the record of the IKE SA, with the CHILD SAs of those inbound SPIs only, and which of them it holds.
func (s *store) get(id ikeID, inbound map[uint32]bool) (raw [][]byte, children map[uint32]bool) {
	s.Lock()
	defer s.Unlock()
	l := s.sas[id]
	if l == nil || l.current != id {
		return nil, nil
	}
	children = map[uint32]bool{}
	for _, m := range l.messages {
		if m.typ == childAdd {
			if !inbound[m.spi] {
				continue
			}
			children[m.spi] = true
		}
		raw = append(raw, m.raw)
	}
	return raw, children
}

func (s *store) remove(id ikeID) {
	s.Lock()
	defer s.Unlock()
	if l := s.sas[id]; l != nil {
		s.drop(l)
	}
}
