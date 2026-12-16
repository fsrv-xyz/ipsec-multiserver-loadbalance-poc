// Command handover moves a client's IKE SA, with its CHILD SAs, from this VPNK to another, keys, message IDs and ESP
// sequence numbers included: the client keeps its SAs and notices nothing.
//
// charon's ha plugin, patched to hand over single IKE SAs (strongswan.patch), sends handover a message for every
// change of an SA. handover keeps each IKE SA's messages on this VPNK until the operator moves it:
//
//	handover move <ike> <target's handover, host:port>
//
// The source makes the IKE SA passive, so that its charon answers the client no more, and passes the messages and the
// CHILD SAs' sequence numbers to the target. The target's charon recreates the SAs from the messages, passive. Its
// handover sets their sequence numbers and activates them: updown and spis there take the client's routes and SPIs.
// The source then takes its routes down, waits for the routers to follow, and deletes its passive copy, which sends
// the client nothing.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/strongswan/govici/vici"
	"github.com/vishvananda/netlink"
)

const (
	control = "/run/handover.sock"
	fifo    = "/var/run/charon.ha"
	// What the source may still encrypt until the routers send the client's packets to the target: the client drops
	// whatever arrives below the highest sequence number it has seen, less its replay window.
	seqMargin = 1 << 20
	// How long the source keeps its passive copy after taking the routes down, for intern to follow.
	linger = 2 * time.Second
)

type request struct {
	IKE, To string
}

type transfer struct {
	Name     string
	IKE      ikeID
	Inbound  []uint32
	Messages [][]byte
	Replay   map[uint32]netlink.XfrmReplayState
}

type reply struct {
	Error string
}

func main() {
	log.SetFlags(0)
	if len(os.Args) == 4 && os.Args[1] == "move" {
		move(os.Args[2], os.Args[3])
		return
	}
	ha := flag.String("ha", "", "host:port the ha plugin sends to")
	charon := flag.String("charon", "", "host:port the ha plugin receives on")
	listen := flag.String("listen", "", "host:port the other VPNKs' handover pass SAs to")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("usage: handover -ha host:port -charon host:port -listen host:port | handover move <ike> <host:port>")
	}
	serve(*ha, *charon, *listen)
}

func move(ike, to string) {
	conn, err := net.Dial("unix", control)
	if err != nil {
		log.Fatal(err)
	}
	if err := exchange(conn, request{ike, to}); err != nil {
		log.Fatal(err)
	}
}

func exchange(conn net.Conn, in any) error {
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(in); err != nil {
		return err
	}
	var out reply
	if err := json.NewDecoder(conn).Decode(&out); err != nil {
		return err
	}
	if out.Error != "" {
		return fmt.Errorf("%s", out.Error)
	}
	return nil
}

type daemon struct {
	store  store
	ha     *net.UDPConn
	charon *net.UDPAddr
	// One move or import at a time: charon reads one command per opening of its FIFO.
	sync.Mutex
	// Opened per move or import, as charon starts after handover.
	vici *vici.Session
}

func serve(ha, charon, listen string) {
	d := &daemon{store: store{sas: map[ikeID]*lineage{}}}
	var err error
	if d.charon, err = net.ResolveUDPAddr("udp", charon); err != nil {
		log.Fatal(err)
	}
	local, err := net.ResolveUDPAddr("udp", ha)
	if err != nil {
		log.Fatal(err)
	}
	if d.ha, err = net.ListenUDP("udp", local); err != nil {
		log.Fatal(err)
	}
	peers, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatal(err)
	}
	os.Remove(control)
	operator, err := net.Listen("unix", control)
	if err != nil {
		log.Fatal(err)
	}

	go d.record()
	go accept(peers, func(t *transfer) error { return d.take(*t) })
	accept(operator, func(r *request) error { return d.give(r.IKE, r.To) })
}

func accept[T any](l net.Listener, handle func(*T) error) {
	for {
		conn, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer conn.Close()
			var in T
			out := reply{}
			if err := json.NewDecoder(conn).Decode(&in); err != nil {
				out.Error = err.Error()
			} else if err := handle(&in); err != nil {
				out.Error = err.Error()
			}
			if out.Error != "" {
				log.Print(out.Error)
			}
			json.NewEncoder(conn).Encode(out)
		}()
	}
}

func (d *daemon) record() {
	buf := make([]byte, 1<<16)
	for {
		n, from, err := d.ha.ReadFromUDP(buf)
		if err != nil {
			log.Fatal(err)
		}
		if !from.IP.Equal(d.charon.IP) || from.Port != d.charon.Port {
			continue
		}
		m, err := parse(bytes.Clone(buf[:n]))
		if err != nil {
			log.Print(err)
			continue
		}
		d.store.add(m)
	}
}

// give hands the IKE SA of that name over to the handover at to.
func (d *daemon) give(name, to string) error {
	if err := d.lock(); err != nil {
		return err
	}
	defer d.unlock()
	sas, err := d.list(name)
	if err != nil {
		return err
	}
	if len(sas) != 1 {
		return fmt.Errorf("%d IKE SAs named %s", len(sas), name)
	}
	sa := sas[0]
	if err := d.await(sa, "p", "PASSIVE"); err != nil {
		return fmt.Errorf("%w; %s stays here: %v", err, name, command("a"+sa.uid))
	}
	if err := send(sa, to, &d.store); err != nil {
		return fmt.Errorf("%w; %s stays here: %v", err, name, d.await(sa, "a", "ESTABLISHED"))
	}

	if err := command("w" + sa.uid); err != nil {
		return err
	}
	time.Sleep(linger)
	d.store.remove(sa.id)
	return d.terminate(sa.uid)
}

// send passes a passive IKE SA, whose record no longer changes, to the handover at to.
func send(sa ikeSA, to string, s *store) error {
	messages, children := s.get(sa.id)
	for _, spi := range sa.in {
		if !children[spi] {
			return fmt.Errorf("no record of CHILD SA %08x of %s, made before handover started", spi, sa.name)
		}
	}
	replay, err := replays(spis(sa.in, sa.out))
	if err != nil {
		return err
	}
	for _, spi := range sa.out {
		r := replay[spi]
		r.OSeq += seqMargin
		replay[spi] = r
	}
	conn, err := net.DialTimeout("tcp", to, 5*time.Second)
	if err != nil {
		return err
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	return exchange(conn, transfer{Name: sa.name, IKE: sa.id, Inbound: sa.in, Messages: messages, Replay: replay})
}

// take recreates an IKE SA another VPNK hands over and activates it.
func (d *daemon) take(t transfer) error {
	if err := d.lock(); err != nil {
		return err
	}
	defer d.unlock()
	var messages []message
	for _, raw := range t.Messages {
		m, err := parse(raw)
		if err != nil {
			return err
		}
		messages = append(messages, m)
	}
	for _, m := range messages {
		d.store.add(m)
		if _, err := d.ha.WriteToUDP(m.raw, d.charon); err != nil {
			return err
		}
	}
	sa, err := d.wait(t.Name, t.IKE, "PASSIVE", t.Inbound)
	if err == nil {
		err = setReplays(t.Replay)
	}
	if err == nil {
		err = d.await(sa, "a", "ESTABLISHED")
	}
	if err != nil {
		d.discard(t.Name, t.IKE)
	}
	return err
}

// discard deletes what charon made of a transfer that failed, in whatever state, without a word to the client.
func (d *daemon) discard(name string, id ikeID) {
	d.store.remove(id)
	sas, _ := d.list(name)
	for _, sa := range sas {
		if sa.id == id {
			if sa.state == "ESTABLISHED" {
				d.await(sa, "p", "PASSIVE")
			}
			d.terminate(sa.uid)
		}
	}
}

func (d *daemon) lock() (err error) {
	d.Lock()
	if d.vici, err = vici.NewSession(); err != nil {
		d.Unlock()
	}
	return err
}

func (d *daemon) unlock() {
	d.vici.Close()
	d.Unlock()
}

type ikeSA struct {
	name, uid, state string
	id               ikeID
	in, out          []uint32
}

// await sends charon the command for the IKE SA and waits for the state it leads to.
func (d *daemon) await(sa ikeSA, op, state string) error {
	if err := command(op + sa.uid); err != nil {
		return err
	}
	_, err := d.wait(sa.name, sa.id, state, nil)
	return err
}

func (d *daemon) wait(name string, id ikeID, state string, inbound []uint32) (ikeSA, error) {
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		sas, err := d.list(name)
		if err != nil {
			return ikeSA{}, err
		}
		for _, sa := range sas {
			// inbound all among its CHILD SAs.
			if sa.id == id && sa.state == state && len(spis(inbound, sa.in)) == len(spis(sa.in)) {
				return sa, nil
			}
		}
		if time.Now().After(deadline) {
			return ikeSA{}, fmt.Errorf("IKE SA %x not %s", id, state)
		}
	}
}

func command(cmd string) error {
	f, err := os.OpenFile(fifo, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(cmd)
	return err
}

func (d *daemon) terminate(uid string) error {
	m := vici.NewMessage()
	if err := m.Set("ike-id", uid); err != nil {
		return err
	}
	_, err := d.vici.Call(context.Background(), "terminate", m)
	return err
}

func (d *daemon) list(name string) ([]ikeSA, error) {
	filter := vici.NewMessage()
	if name != "" {
		if err := filter.Set("ike", name); err != nil {
			return nil, err
		}
	}
	var sas []ikeSA
	for msg, err := range d.vici.CallStreaming(context.Background(), "list-sas", "list-sa", filter) {
		if err != nil {
			return nil, err
		}
		for _, key := range msg.Keys() {
			ike, ok := msg.Get(key).(*vici.Message)
			if !ok {
				continue
			}
			sa := ikeSA{name: key, uid: str(ike, "uniqueid"), state: str(ike, "state")}
			spi, err := hex.DecodeString(str(ike, "initiator-spi") + str(ike, "responder-spi"))
			if err != nil || len(spi) != len(sa.id) {
				return nil, fmt.Errorf("IKE SA %s without SPIs", sa.uid)
			}
			copy(sa.id[:], spi)
			children, _ := ike.Get("child-sas").(*vici.Message)
			for _, child := range children.Keys() {
				c, _ := children.Get(child).(*vici.Message)
				in, err1 := strconv.ParseUint(str(c, "spi-in"), 16, 32)
				out, err2 := strconv.ParseUint(str(c, "spi-out"), 16, 32)
				if err1 != nil || err2 != nil {
					return nil, fmt.Errorf("CHILD SA %s of IKE SA %s without SPIs", child, sa.uid)
				}
				sa.in = append(sa.in, uint32(in))
				sa.out = append(sa.out, uint32(out))
			}
			sas = append(sas, sa)
		}
	}
	return sas, nil
}

func str(m *vici.Message, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m.Get(key).(string)
	return s
}

func spis(lists ...[]uint32) map[uint32]bool {
	set := map[uint32]bool{}
	for _, l := range lists {
		for _, spi := range l {
			set[spi] = true
		}
	}
	return set
}
