package main

import (
	"encoding/binary"
	"fmt"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The ha plugin installs a CHILD SA with no packet counted yet. Its peer, though, drops what comes in below its replay
// window, and replays the counted ones are.

func esp(spis map[uint32]bool) (map[uint32]netlink.XfrmState, error) {
	states, err := netlink.XfrmStateList(netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	found := map[uint32]netlink.XfrmState{}
	for _, s := range states {
		if s.Proto == netlink.XFRM_PROTO_ESP && spis[uint32(s.Spi)] {
			found[uint32(s.Spi)] = s
		}
	}
	if len(found) != len(spis) {
		return nil, fmt.Errorf("found %d of %d ESP SAs", len(found), len(spis))
	}
	return found, nil
}

func replays(spis map[uint32]bool) (map[uint32]netlink.XfrmReplayState, error) {
	states, err := esp(spis)
	if err != nil {
		return nil, err
	}
	replay := map[uint32]netlink.XfrmReplayState{}
	for spi, s := range states {
		if s.Replay == nil {
			return nil, fmt.Errorf("SA %08x has extended sequence numbers, which handover does not carry", spi)
		}
		replay[spi] = *s.Replay
	}
	return replay, nil
}

// raw is header data: AddRawData would put it after the attributes.
type raw []byte

func (r raw) Len() int          { return len(r) }
func (r raw) Serialize() []byte { return r }

// setReplays sends XFRM_MSG_NEWAE: XFRM_MSG_UPDSA does not touch an installed SA's sequence numbers
// (xfrm_state_update).
func setReplays(replay map[uint32]netlink.XfrmReplayState) error {
	spis := map[uint32]bool{}
	for spi := range replay {
		spis[spi] = true
	}
	states, err := esp(spis)
	if err != nil {
		return err
	}
	for spi, s := range states {
		id := nl.XfrmUsersaId{Spi: nl.Swap32(spi), Family: uint16(nl.GetIPFamily(s.Dst)), Proto: uint8(s.Proto)}
		id.Daddr.FromIP(s.Dst)
		var src nl.XfrmAddress
		src.FromIP(s.Src)
		// struct xfrm_aevent_id: the SA, its source, flags (which xfrm_new_ae ignores) and reqid.
		aevent := append(id.Serialize(), src[:]...)
		aevent = binary.NativeEndian.AppendUint32(aevent, 0)
		aevent = binary.NativeEndian.AppendUint32(aevent, uint32(s.Reqid))
		r := replay[spi]
		req := nl.NewNetlinkRequest(nl.XFRM_MSG_NEWAE, unix.NLM_F_REPLACE|unix.NLM_F_ACK)
		req.AddData(raw(aevent))
		req.AddData(nl.NewRtAttr(nl.XFRMA_REPLAY_VAL,
			(&nl.XfrmReplayState{OSeq: r.OSeq, Seq: r.Seq, BitMap: r.BitMap}).Serialize()))
		if _, err := req.Execute(unix.NETLINK_XFRM, 0); err != nil {
			return fmt.Errorf("setting the sequence numbers of SA %08x: %w", spi, err)
		}
	}
	return nil
}
