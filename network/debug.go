package network

import (
	//"crypto/ed25519"
	//"net"
	//"time"

	//"github.com/Arceliar/phony"
)

type Debug struct {
	c *core
}

func (d *Debug) init(c *core) {
	d.c = c
}

/*

type DebugSelfInfo struct {
	Key            ed25519.PublicKey
	RoutingEntries uint64
}

type DebugPeerInfo struct {
	Key      ed25519.PublicKey
	Root     ed25519.PublicKey
	Port     uint64
	Cost     uint64
	Priority uint8
	RX       uint64
	TX       uint64
	Updated  time.Time
	Conn     net.Conn
	Latency  time.Duration
}

type DebugTreeInfo struct {
	Key      ed25519.PublicKey
	Parent   ed25519.PublicKey
	Sequence uint64
}

type DebugPathInfo struct {
	Key      ed25519.PublicKey
	Path     []uint64
	Sequence uint64
}

type DebugLookupInfo struct {
	Key    ed25519.PublicKey
	Path   []uint64
	Target ed25519.PublicKey
}

func (d *Debug) GetSelf() (info DebugSelfInfo) {
	info.Key = append(info.Key[:0], d.c.crypto.publicKey[:]...)
	phony.Block(&d.c.router, func() {
		info.RoutingEntries = uint64(len(d.c.router.infos))
	})
	return
}

func (d *Debug) GetPeers() (infos []DebugPeerInfo) {
	costs := map[*peer]uint64{}
	phony.Block(&d.c.router, func() {
		for p := range d.c.router.lags {
			costs[p] = d.c.router._getCost(p)
		}
	})
	phony.Block(&d.c.peers, func() {
		for _, peers := range d.c.peers.peers {
			for peer := range peers {
				var info DebugPeerInfo
				info.Port = uint64(peer.port)
				info.Cost = uint64(costs[peer])
				info.Key = append(info.Key[:0], peer.key[:]...)
				info.Priority = peer.prio
				info.Conn = peer.conn
				if rtt := peer.srrt.Sub(peer.srst).Round(time.Millisecond / 100); rtt > 0 {
					info.Latency = rtt
				}
				infos = append(infos, info)
			}
		}
	})
	return
}

func (d *Debug) GetTree() (infos []DebugTreeInfo) {
	phony.Block(&d.c.router, func() {
		for key, dinfo := range d.c.router.infos {
			var info DebugTreeInfo
			info.Key = append(info.Key[:0], key[:]...)
			info.Parent = append(info.Parent[:0], dinfo.parent[:]...)
			info.Sequence = dinfo.seq
			infos = append(infos, info)
		}
	})
	return
}

*/
