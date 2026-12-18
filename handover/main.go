// Command handover moves a client's IKE SA, with its CHILD SAs, from this VPNK to another, keys, message IDs and ESP
// sequence numbers included: the client keeps its SAs and notices nothing.
//
// charon's ha plugin, patched to hand over single IKE SAs (strongswan.patch), sends handover a message for every
// change of an SA. handover keeps each IKE SA's messages on this VPNK until the operator moves it:
//
//	handover move <ike> <target's handover, host:port>
//
// The source makes the IKE SA passive, so that its charon answers the client no more, and passes the messages and the
// CHILD SAs' sequence numbers to the target. The target's charon recreates the SAs from the messages, passive, and its
// handover sets their sequence numbers. The source then sends what it gets for the client on to the target instead of
// encrypting it and commits, upon which the target activates the SAs: updown and spis there take the client's routes
// and SPIs. The source takes its routes down, waits for the routers to follow, and deletes its passive copy, which
// sends the client nothing.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/strongswan/govici/vici"
	"github.com/vishvananda/netlink"
)

const (
	control = "/run/handover.sock"
	fifo    = "/var/run/charon.ha"
	// What handover keeps for its restart: a file per lineage and took.
	state    = "/run/handover"
	tookFile = state + "/took"
	// What the source may still encrypt until the routers send the client's packets to the target: the client drops
	// whatever arrives below the highest sequence number it has seen, less its replay window.
	seqMargin = 1 << 20
	// How long the source keeps its passive copy after taking the routes down, for intern to follow: at least, until
	// no packet for the client reached it for a while, and at most.
	linger, lull, lingerMax = 2 * time.Second, 2 * time.Second, 15 * time.Second
	// For a whole transfer between two handovers.
	deadline = 30 * time.Second
	// How long a move waits for an IKE or CHILD SA being rekeyed.
	settle = 10 * time.Second
	// How long a source whose commit went unanswered keeps asking the target whether it took the SA, and how much
	// longer than the source the target waits for the commit: the source asks first.
	confirming = 15 * time.Second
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
	Remote   string
	// Whether the target has the SA active, asked by a source whose commit went unanswered.
	Ask bool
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
	charon := flag.String("charon", "", "host:port the ha plugin receives on")
	listen := flag.String("listen", "", "host:port the other VPNKs' handover pass SAs to")
	flag.Parse()
	if flag.NArg() != 0 {
		log.Fatal("usage: handover -charon host:port -listen host:port | handover move <ike> <host:port>")
	}
	serve(*charon, *listen)
}

func move(ike, to string) {
	conn, err := net.Dial("unix", control)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if err := json.NewEncoder(conn).Encode(request{ike, to}); err != nil {
		log.Fatal(err)
	}
	if err := answer(json.NewDecoder(conn)); err != nil {
		log.Fatal(err)
	}
}

// confirm asks the target whether it has the SA active, until it answers or the time is up.
func confirm(to string, t transfer) (took, answered bool) {
	ask := transfer{Name: t.Name, IKE: t.IKE, Ask: true}
	for until := time.Now().Add(confirming); time.Now().Before(until); time.Sleep(time.Second) {
		conn, err := net.DialTimeout("tcp", to, time.Second)
		if err != nil {
			continue
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		var r reply
		if err = json.NewEncoder(conn).Encode(ask); err == nil {
			err = json.NewDecoder(conn).Decode(&r)
		}
		conn.Close()
		if err == nil && (r.Error == "" || r.Error == errNotTaken.Error()) {
			return r.Error == "", true
		}
	}
	return false, false
}

func answer(dec *json.Decoder) error {
	var r reply
	if err := dec.Decode(&r); err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	return nil
}

type daemon struct {
	store  store
	ha     *net.UDPConn
	charon *net.UDPAddr
	// Held while charon is told something, never across a call to another handover: charon reads one command per
	// opening of its FIFO.
	sync.Mutex
	vici *vici.Session
	// Takes waiting for their commit, true once their source asked whether it took the SA: no commit activates it then.
	pending map[ikeID]bool
	// When each SA taken here was activated, by its IKE SA's SPIs in hex: until its source can no longer ask, as the SA
	// may since have been handed on or rekeyed.
	took map[string]time.Time
}

func serve(charon, listen string) {
	d := &daemon{
		store:   store{sas: map[ikeID]*lineage{}, dir: state},
		pending: map[ikeID]bool{},
		took:    map[string]time.Time{},
	}
	if err := d.store.load(); err != nil {
		log.Fatal(err)
	}
	if data, err := os.ReadFile(tookFile); err == nil {
		if err := json.Unmarshal(data, &d.took); err != nil {
			log.Fatal(err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		log.Fatal(err)
	}
	var err error
	if d.charon, err = net.ResolveUDPAddr("udp", charon); err != nil {
		log.Fatal(err)
	}
	// From systemd's socket unit, which holds what the ha plugin sends while handover restarts.
	if os.Getenv("LISTEN_FDS") != "1" {
		log.Fatal("no socket for the ha plugin's messages from systemd")
	}
	conn, err := net.FilePacketConn(os.NewFile(3, "ha"))
	if err != nil {
		log.Fatal(err)
	}
	d.ha = conn.(*net.UDPConn)
	d.drain()
	if err := detourRules(); err != nil {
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
	go accept(peers, deadline+confirming, d.take)
	accept(operator, 0, func(dec *json.Decoder, _ *json.Encoder) error {
		var r request
		if err := dec.Decode(&r); err != nil {
			return err
		}
		return d.give(r.IKE, r.To)
	})
}

// accept ends each connection with the reply to what its handler returns.
func accept(l net.Listener, limit time.Duration, handle func(*json.Decoder, *json.Encoder) error) {
	for {
		conn, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer conn.Close()
			if limit > 0 {
				conn.SetDeadline(time.Now().Add(limit))
			}
			enc := json.NewEncoder(conn)
			out := reply{}
			if err := handle(json.NewDecoder(conn), enc); err != nil {
				out.Error = err.Error()
				log.Print(err)
			}
			enc.Encode(out)
		}()
	}
}

func (d *daemon) record() {
	buf := make([]byte, 1<<16)
	for {
		if err := d.receive(buf); err != nil {
			log.Fatal(err)
		}
	}
}

// drain records what the socket held while handover was down, before a move or a transfer may read the records.
func (d *daemon) drain() {
	buf := make([]byte, 1<<16)
	for d.ha.SetReadDeadline(time.Now().Add(100*time.Millisecond)) == nil && d.receive(buf) == nil {
	}
	d.ha.SetReadDeadline(time.Time{})
}

func (d *daemon) receive(buf []byte) error {
	n, from, err := d.ha.ReadFromUDP(buf)
	if err != nil {
		return err
	}
	if !from.IP.Equal(d.charon.IP) || from.Port != d.charon.Port {
		return nil
	}
	m, err := parse(bytes.Clone(buf[:n]))
	if err != nil {
		log.Print(err)
		return nil
	}
	d.store.add(m)
	return nil
}

// locked runs f with charon to itself.
func (d *daemon) locked(f func() error) error {
	d.Lock()
	defer d.Unlock()
	var err error
	if d.vici, err = vici.NewSession(); err != nil {
		return err
	}
	defer d.vici.Close()
	return f()
}

var errBusy = errors.New("an IKE or CHILD SA is being rekeyed or authenticated anew")

// As when the client connected anew with INITIAL_CONTACT, charon deleted the passive SA.
var errGone = errors.New("the IKE SA is gone here")

// What a target answers when it did not activate the SA; any other error is no answer.
var errNotTaken = errors.New("did not take the SA")

// give hands the IKE SA of that name over to the handover at to.
func (d *daemon) give(name, to string) error {
	var sa ikeSA
	var t transfer
	var err error
	for start := time.Now(); ; time.Sleep(500 * time.Millisecond) {
		err = d.locked(func() (err error) {
			sa, t, err = d.export(name)
			return err
		})
		if !errors.Is(err, errBusy) || time.Since(start) > settle {
			break
		}
	}
	if err != nil {
		return err
	}

	host, _, err := net.SplitHostPort(to)
	target := net.ParseIP(host)
	if err != nil || target == nil {
		return fmt.Errorf("%q is no IP address and port", to)
	}
	var det *detour
	sent, err := hand(to, t, func() error {
		dsts, err := addresses(sa)
		if err == nil {
			det, err = reroute(dsts, target)
		}
		return err
	})
	if err != nil && sent {
		took, answered := confirm(to, t)
		switch {
		case took:
			err = nil
		case answered:
			err = fmt.Errorf("%w; %s did not take it", err, to)
		default:
			return fmt.Errorf("%w; no word whether %s took %s, left passive here, sent on there", err, to, name)
		}
	}
	if err != nil {
		if det != nil {
			if err := overtake(sa, t); err != nil {
				log.Print(err)
			}
			det.clear()
		}
		return fmt.Errorf("%w; %s stays here: %v", err, name, d.locked(func() error { return d.resume(sa) }))
	}

	if err := d.locked(func() error { return d.withdraw(sa) }); err != nil {
		// The client's addresses may be back here, in an SA the client made anew.
		if errors.Is(err, errGone) {
			det.clear()
		}
		return err
	}
	det.drain(linger, lull, lingerMax)
	d.store.remove(sa.id)
	defer det.clear()
	return d.locked(func() error { return d.terminate(sa.uid) })
}

// export makes the IKE SA of that name passive and takes what the target needs of it.
func (d *daemon) export(name string) (ikeSA, transfer, error) {
	sas, err := d.list(name)
	if err != nil {
		return ikeSA{}, transfer{}, err
	}
	if len(sas) == 0 {
		return ikeSA{}, transfer{}, fmt.Errorf("no IKE SA named %s", name)
	}
	// Two in a reauthentication, none established in one that deletes the old IKE SA first.
	if len(sas) > 1 || sas[0].state != "ESTABLISHED" || sas[0].busy {
		return ikeSA{}, transfer{}, errBusy
	}
	sa := sas[0]
	if err := d.await(sa, "p", "PASSIVE"); err != nil {
		return sa, transfer{}, fmt.Errorf("%w; %s stays here: %v", err, name, d.resume(sa))
	}
	// Passive, its record no longer changes; one of its CHILD SAs may have been rekeyed just before.
	t, err := d.snapshot(sa)
	if err != nil {
		if err := d.resume(sa); err != nil {
			return sa, t, fmt.Errorf("%s left passive: %w", name, err)
		}
	}
	return sa, t, err
}

func (d *daemon) snapshot(sa ikeSA) (transfer, error) {
	sa, err := d.wait(sa.name, sa.id, "PASSIVE", nil, "", time.Second)
	if err != nil {
		return transfer{}, err
	}
	if sa.busy {
		return transfer{}, errBusy
	}
	messages, children := d.store.get(sa.id, spis(sa.in))
	for _, spi := range sa.in {
		if !children[spi] {
			return transfer{}, fmt.Errorf("no record of CHILD SA %08x of %s, made before handover started", spi, sa.name)
		}
	}
	replay, err := replays(spis(sa.in, sa.out))
	if err != nil {
		return transfer{}, err
	}
	for _, spi := range sa.out {
		r := replay[spi]
		r.OSeq += seqMargin
		replay[spi] = r
	}
	return transfer{Name: sa.name, IKE: sa.id, Inbound: sa.in, Messages: messages, Replay: replay, Remote: sa.remote}, nil
}

func (d *daemon) activate(sa ikeSA) error {
	return d.await(sa, "a", "ESTABLISHED")
}

// overtake raises the SA's outbound sequence numbers past those the target may have sent through the detour: the
// client would drop what the source sends as replayed.
func overtake(sa ikeSA, t transfer) error {
	now, err := replays(spis(sa.out))
	if err != nil {
		return err
	}
	for spi, r := range now {
		r.OSeq = max(r.OSeq, t.Replay[spi].OSeq+seqMargin)
		now[spi] = r
	}
	return setReplays(now)
}

// resume takes the SA back where export made it passive: its CHILD SAs were never reported down.
func (d *daemon) resume(sa ikeSA) error {
	return d.await(sa, "r", "ESTABLISHED")
}

// hand passes the transfer to the handover at to and, once that is ready and before has done, commits: until then the
// source may take the SA back. sent tells whether the commit went out.
func hand(to string, t transfer, before func() error) (sent bool, err error) {
	conn, err := net.DialTimeout("tcp", to, 5*time.Second)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(deadline))
	enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
	if err := enc.Encode(t); err != nil {
		return false, err
	}
	if err := answer(dec); err != nil {
		return false, err
	}
	if err := before(); err != nil {
		return false, err
	}
	if err := enc.Encode(true); err != nil {
		return false, err
	}
	// Past this, the source asks instead: the target answers once it is done activating.
	conn.SetDeadline(time.Now().Add(settle))
	var r reply
	if err := dec.Decode(&r); err != nil {
		return true, err
	}
	if r.Error != "" {
		// The target has deleted its copy before it said so.
		return false, errors.New(r.Error)
	}
	return true, nil
}

// take recreates an IKE SA another VPNK hands over, passive, and activates it once the source commits.
func (d *daemon) take(dec *json.Decoder, enc *json.Encoder) error {
	var t transfer
	if err := dec.Decode(&t); err != nil {
		return err
	}
	if t.Ask {
		// No vici session: asks come in bulk, and connections closed before charon accepted them fill its backlog of 3.
		d.Lock()
		defer d.Unlock()
		return d.holds(t)
	}
	var sa ikeSA
	err := d.locked(func() (err error) {
		if sa, err = d.recreate(t); err == nil {
			d.pending[t.IKE] = false
			delete(d.took, hex.EncodeToString(t.IKE[:]))
			d.saveTook()
		}
		return err
	})
	if err != nil {
		return err
	}
	var commit bool
	if err = enc.Encode(reply{}); err == nil {
		err = dec.Decode(&commit)
	}
	return d.locked(func() error {
		if err == nil && d.pending[t.IKE] {
			err = errors.New("the source asked before the commit came")
		}
		delete(d.pending, t.IKE)
		if err == nil {
			err = d.activate(sa)
		}
		if err != nil {
			d.discard(t.Name, t.IKE)
			return err
		}
		for id, at := range d.took {
			if time.Since(at) > deadline+confirming {
				delete(d.took, id)
			}
		}
		d.took[hex.EncodeToString(t.IKE[:])] = time.Now()
		d.saveTook()
		return nil
	})
}

func (d *daemon) saveTook() {
	data, err := json.Marshal(d.took)
	if err == nil {
		err = write(tookFile, data)
	}
	if err != nil {
		log.Print(err)
	}
}

// holds tells a source whose commit went unanswered whether this target activated the SA. If not yet, it will not:
// the passive copy goes once the source has its own back, as the detour sends here until then.
func (d *daemon) holds(t transfer) error {
	if _, ok := d.took[hex.EncodeToString(t.IKE[:])]; ok {
		return nil
	}
	if asked, ok := d.pending[t.IKE]; ok && !asked {
		d.pending[t.IKE] = true
		time.AfterFunc(linger, func() {
			d.locked(func() error {
				d.discard(t.Name, t.IKE)
				return nil
			})
		})
	}
	return errNotTaken
}

func (d *daemon) recreate(t transfer) (ikeSA, error) {
	var messages []message
	for _, raw := range t.Messages {
		m, err := parse(raw)
		if err != nil {
			return ikeSA{}, err
		}
		messages = append(messages, m)
	}
	for _, m := range messages {
		d.store.add(m)
		if _, err := d.ha.WriteToUDP(m.raw, d.charon); err != nil {
			d.discard(t.Name, t.IKE)
			return ikeSA{}, err
		}
	}
	// With the client where the source has it, charon has moved the CHILD SAs there too: moving an SA gives it the
	// sequence numbers it had, which may predate setReplays.
	sa, err := d.wait(t.Name, t.IKE, "PASSIVE", t.Inbound, t.Remote, 5*time.Second)
	if err == nil {
		err = setReplays(t.Replay)
	}
	if err != nil {
		d.discard(t.Name, t.IKE)
	}
	return sa, err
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

type ikeSA struct {
	name, uid, state string
	id               ikeID
	in, out          []uint32
	vips             []net.IP
	// Those of the XFRM interfaces its CHILD SAs go through.
	ifids []uint32
	// The client's address and port.
	remote string
	// A CHILD SA being set up, rekeyed or deleted.
	busy bool
}

// tell sends charon the command for the IKE SA until done sees it take effect: charon reads one command per opening of
// its FIFO and acts on it before it closes the FIFO, dropping what another writer has slipped in. The commands bear
// repeating.
func (d *daemon) tell(sa ikeSA, op string, done func() bool) error {
	for try := 0; try < 10; try++ {
		if try > 0 {
			log.Printf("charon did not act on %s%s, repeating it", op, sa.uid)
		}
		if err := command(op + sa.uid); err != nil {
			return err
		}
		if done() {
			return nil
		}
	}
	return fmt.Errorf("charon did not act on %s%s", op, sa.uid)
}

// await tells charon the command for the IKE SA and waits for the state it leads to.
func (d *daemon) await(sa ikeSA, op, state string) error {
	return d.tell(sa, op, func() bool {
		_, err := d.wait(sa.name, sa.id, state, nil, "", time.Second)
		return err == nil
	})
}

// withdraw has charon report the CHILD SAs of the passive IKE SA down, to updown among others.
func (d *daemon) withdraw(sa ikeSA) error {
	events := make(chan vici.Event, 16)
	d.vici.NotifyEvents(events)
	defer d.vici.StopEvents(events)
	if err := d.vici.Subscribe("child-updown"); err != nil {
		return err
	}
	gone := false
	err := d.tell(sa, "w", func() bool {
		for timeout := time.After(time.Second); ; {
			select {
			case e := <-events:
				ike, _ := e.Message.Get(sa.name).(*vici.Message)
				if e.Message.Get("up") != "yes" && str(ike, "uniqueid") == sa.uid {
					// charon raises the event before it has checked the SA in and closed its FIFO, which drops a
					// command written meanwhile: listing waits for the checkin.
					d.list(sa.name)
					return true
				}
			case <-timeout:
				sas, err := d.list(sa.name)
				gone = err == nil && !slices.ContainsFunc(sas, func(o ikeSA) bool { return o.id == sa.id })
				return gone
			}
		}
	})
	if gone {
		return errGone
	}
	return err
}

func (d *daemon) wait(name string, id ikeID, state string, inbound []uint32, remote string, limit time.Duration) (
	ikeSA, error,
) {
	for until := time.Now().Add(limit); ; time.Sleep(10 * time.Millisecond) {
		sas, err := d.list(name)
		if err != nil {
			return ikeSA{}, err
		}
		for _, sa := range sas {
			// inbound all among its CHILD SAs.
			if sa.id == id && sa.state == state && len(spis(inbound, sa.in)) == len(spis(sa.in)) &&
				(remote == "" || sa.remote == remote) {
				return sa, nil
			}
		}
		if time.Now().After(until) {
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
			sa := ikeSA{
				name:   key,
				uid:    str(ike, "uniqueid"),
				state:  str(ike, "state"),
				remote: net.JoinHostPort(str(ike, "remote-host"), str(ike, "remote-port")),
			}
			spi, err := hex.DecodeString(str(ike, "initiator-spi") + str(ike, "responder-spi"))
			if err != nil || len(spi) != len(sa.id) {
				return nil, fmt.Errorf("IKE SA %s without SPIs", sa.uid)
			}
			copy(sa.id[:], spi)
			vips, _ := ike.Get("remote-vips").([]string)
			for _, vip := range vips {
				sa.vips = append(sa.vips, net.ParseIP(vip))
			}
			children, _ := ike.Get("child-sas").(*vici.Message)
			for _, child := range children.Keys() {
				c, _ := children.Get(child).(*vici.Message)
				switch str(c, "state") {
				case "INSTALLED":
				// Replaced in a rekey, kept 5 s for what is still under way (charon.delete_rekeyed_delay): the target
				// does without.
				case "DELETED":
					continue
				default:
					sa.busy = true
					continue
				}
				in, err1 := strconv.ParseUint(str(c, "spi-in"), 16, 32)
				out, err2 := strconv.ParseUint(str(c, "spi-out"), 16, 32)
				if err1 != nil || err2 != nil {
					return nil, fmt.Errorf("CHILD SA %s of IKE SA %s without SPIs", child, sa.uid)
				}
				sa.in = append(sa.in, uint32(in))
				sa.out = append(sa.out, uint32(out))
				if ifid, err := strconv.ParseUint(str(c, "if-id-out"), 16, 32); err == nil {
					sa.ifids = append(sa.ifids, uint32(ifid))
				}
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
