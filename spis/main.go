// Command spis tells the router which SAs this VPNK holds, so that the router sends their packets here whatever
// address the client sends them from. After every change charon reports, it lists the SAs again and sends the router
// one line per SPI that came or went:
//
//	update <key> <mark>
//	delete <key>
//
// <key> is the SPI as the router finds it in a packet, the initiator's IKE SPI or the inbound ESP SPI, its bytes in
// wire order padded to eight, in hex. <mark> is this VPNK's mark as the router's map stores it, in hex.
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strings"

	"github.com/strongswan/govici/vici"
)

func main() {
	router := flag.String("router", "", "host:port the router takes the lines on")
	mark := flag.Uint("mark", 0, "the mark that sends packets to this VPNK")
	flag.Parse()

	session, err := vici.NewSession()
	if err != nil {
		log.Fatal(err)
	}
	events := make(chan vici.Event, 16)
	session.NotifyEvents(events)
	if err := session.Subscribe("ike-updown", "ike-rekey", "child-updown", "child-rekey"); err != nil {
		log.Fatal(err)
	}

	conn, err := net.Dial("tcp", *router)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		// The router sends nothing: a read ends only when it closes the connection. Start over, so that it gets every
		// SPI again.
		io.Copy(io.Discard, conn)
		log.Fatal("router closed the connection")
	}()
	value := hex.EncodeToString(binary.NativeEndian.AppendUint32(nil, uint32(*mark)))

	held := map[string]bool{}
	for {
		now, err := spis(session)
		if err != nil {
			log.Fatal(err)
		}
		for key := range now {
			if !held[key] {
				send(conn, "update %s %s\n", key, value)
			}
		}
		for key := range held {
			if !now[key] {
				send(conn, "delete %s\n", key)
			}
		}
		held = now
		if _, ok := <-events; !ok {
			log.Fatal("event stream closed")
		}
	}
}

func spis(session *vici.Session) (map[string]bool, error) {
	keys := map[string]bool{}
	for msg, err := range session.CallStreaming(context.Background(), "list-sas", "list-sa", nil) {
		if err != nil {
			return nil, err
		}
		for _, name := range msg.Keys() {
			ike, ok := msg.Get(name).(*vici.Message)
			if !ok {
				continue
			}
			add(keys, ike.Get("initiator-spi"))
			children, _ := ike.Get("child-sas").(*vici.Message)
			if children == nil {
				continue
			}
			for _, child := range children.Keys() {
				if sa, ok := children.Get(child).(*vici.Message); ok {
					add(keys, sa.Get("spi-in"))
				}
			}
		}
	}
	return keys, nil
}

func add(keys map[string]bool, spi any) {
	if s, ok := spi.(string); ok && len(s) <= 16 {
		keys[s+strings.Repeat("0", 16-len(s))] = true
	}
}

func send(conn net.Conn, format string, args ...any) {
	if _, err := fmt.Fprintf(conn, format, args...); err != nil {
		log.Fatal(err)
	}
}
