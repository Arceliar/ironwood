package network

import (
	//crand "crypto/rand"
	//"encoding/binary"
	"time"

	//"fmt"

	"github.com/Arceliar/phony"

	"github.com/Arceliar/ironwood/types"
)

/***********
 * router *
 ***********/

type router struct {
	phony.Inbox
	core    *core
	seq     uint64
	self    *treeInfo
	peers   map[*peer]struct{} // peers to send announcements etc to
	tinfos  map[*peer]treeInfo // can be missing for a peer if they e.g. haven't sent tree info yet
	ainfos  map[anchorID]anchorInfo
	dinfos  map[publicKey]destInfo
	expired map[rootInfo]*time.Timer
}

type rootInfo struct{}

type treeInfo struct {
	ann routerTreeAnnounce
}

type anchorID struct{}

type anchorInfo struct{}

type destInfo struct{}

func (r *router) init(c *core) {
	r.core = c
	r.tinfos = make(map[*peer]treeInfo)
	r.ainfos = make(map[anchorID]anchorInfo)
	r.dinfos = make(map[publicKey]destInfo)
	r.expired = make(map[rootInfo]*time.Timer)
	// Run _fix to initialize self as root and start up any timers etc.
	r._fix()
}

func (r *router) _fix() { panic("TODO") }

func (r *router) _shutdown() { panic("TODO") }

func (r *router) addPeer(from phony.Actor, p *peer) { panic("TODO") }

func (r *router) removePeer(from phony.Actor, p *peer) { panic("TODO") }

func (r *router) _handleTree(p *peer, ann *routerTreeAnnounce) { panic("TODO") }

func (r *router) handleTree(from phony.Actor, p *peer, ann *routerTreeAnnounce) {
	r.Act(from, func() {
		r._handleTree(p, ann)
	})
}

func (r *router) _handleAnchor(p *peer, ann *routerAnchorAnnounce) { panic("TODO") }

func (r *router) handleAnchor(from phony.Actor, p *peer, ann *routerAnchorAnnounce) {
	r.Act(from, func() {
		r._handleAnchor(p, ann)
	})
}

func (r *router) _handleDest(p *peer, ann *routerDestAnnounce) { panic("TODO") }

func (r *router) handleDest(from phony.Actor, p *peer, ann *routerDestAnnounce) {
	r.Act(from, func() {
		r._handleDest(p, ann)
	})
}

func (r *router) sendTraffic(tr *traffic) { panic("TODO") }

func (r *router) _handleTraffic(tr *traffic) { panic("TODO") }

func (r *router) handleTraffic(from phony.Actor, tr *traffic) {
	r.Act(from, func() {
		r._handleTraffic(tr)
	})
}

func (r *router) newAnnounce(next *peer) *routerTreeAnnounce {
	return r.self.ann.add(r.core.crypto.privateKey, r.seq, next)
}

/**********************
 * routerTreeAnnounce *
 **********************/

type routerTreeAnnounce struct {
	root publicKey
	hops []treeHop
}

type treeHop struct {
	seq  uint64 // Seq of *the signer*, not next
	next publicKey
	port peerPort
	sig  signature
}

func (ann *routerTreeAnnounce) sender() publicKey {
	key := ann.root
	if len(ann.hops) > 1 {
		key = ann.hops[len(ann.hops)-2].next
	}
	return key
}

// treeFingerprint is used to recognize if this is the latest info for this node
// If yes, then it's safe to switch to paths using this info
// If no, then we'll still track it, but it's not a valid parent
type treeFingerprint struct {
	seq uint64    // seq *of* this node, index hops-1
	sig signature // sig of route *to* this node, index hops-2
}

func (ann *routerTreeAnnounce) fingerprint() treeFingerprint {
	var fp treeFingerprint
	if len(ann.hops) > 1 {
		fp.sig = ann.hops[len(ann.hops)-2].sig
	}
	fp.seq = ann.hops[len(ann.hops)-1].seq
	return fp
}

func (ann *routerTreeAnnounce) checkSigs() bool {
	if len(ann.hops) == 0 {
		return false
	}
	var bs []byte
	key := ann.root
	bs = append(bs, ann.root[:]...)
	for _, hop := range ann.hops {
		bs = wireAppendUint(bs, hop.seq)
		bs = append(bs, hop.next[:]...)
		bs = wireAppendUint(bs, uint64(hop.port))
		if !key.verify(bs, &hop.sig) {
			return false
		}
		key = hop.next
	}
	return true
}

func (ann *routerTreeAnnounce) checkLoops() bool {
	key := ann.root
	keys := make(map[publicKey]bool, 1+len(ann.hops))
	for _, hop := range ann.hops {
		if keys[key] {
			return false
		}
		keys[key] = true
		key = hop.next
	}
	return !keys[key]
}

func (ann *routerTreeAnnounce) add(priv privateKey, seq uint64, next *peer) *routerTreeAnnounce {
	newAnn := *ann
	newAnn.hops = nil
	newAnn.hops = append(newAnn.hops, ann.hops...)
	newHop := treeHop{seq: seq, next: next.key, port: next.port}
	newAnn.hops = append(newAnn.hops, newHop)
	var bs []byte
	bs = append(bs, newAnn.root[:]...)
	for _, hop := range newAnn.hops {
		bs = wireAppendUint(bs, hop.seq)
		bs = append(bs, hop.next[:]...)
		bs = wireAppendUint(bs, uint64(hop.port))
	}
	sig := priv.sign(bs)
	newAnn.hops[len(newAnn.hops)-1].sig = sig
	return &newAnn
}

func (ann *routerTreeAnnounce) check() bool {
	panic("TODO")
	return false
}

func (ann *routerTreeAnnounce) size() int {
	size := len(ann.root)
	for _, hop := range ann.hops {
		size += wireSizeUint(hop.seq)
		size += len(hop.next)
		size += wireSizeUint(uint64(hop.port))
		size += len(hop.sig)
	}
	return size
}

func (ann *routerTreeAnnounce) encode(out []byte) ([]byte, error) {
	start := len(out)
	out = append(out, ann.root[:]...)
	for _, hop := range ann.hops {
		out = wireAppendUint(out, hop.seq)
		out = append(out, hop.next[:]...)
		out = wireAppendUint(out, uint64(hop.port))
		out = append(out, hop.sig[:]...)
	}
	end := len(out)
	if end-start != ann.size() {
		panic("this should never happen")
	}
	return out, nil
}

func (hop *treeHop) chop(data *[]byte) error {
	var tmp treeHop
	orig := *data
	if !wireChopUint(&tmp.seq, &orig) {
		return types.ErrDecode
	} else if !wireChopSlice(tmp.next[:], &orig) {
		return types.ErrDecode
	} else if !wireChopUint((*uint64)(&tmp.port), &orig) {
		return types.ErrDecode
	} else if !wireChopSlice(tmp.sig[:], &orig) {
		return types.ErrDecode
	}
	*hop = tmp
	*data = orig
	return nil
}

func (ann *routerTreeAnnounce) decode(data []byte) error {
	var tmp routerTreeAnnounce
	if !wireChopSlice(tmp.root[:], &data) {
		return types.ErrDecode
	}
	for len(data) > 0 {
		var hop treeHop
		if err := hop.chop(&data); err != nil {
			return types.ErrDecode
		}
		tmp.hops = append(tmp.hops, hop)
	}
	if len(data) != 0 {
		panic("this should never happen")
	}
	*ann = tmp
	return nil
}

/**********************
 * routerAnchorAnnounce *
 **********************/

type routerAnchorAnnounce struct {
	path []peerPort
}

func (ann *routerAnchorAnnounce) identity() anchorID {
	panic("TODO")
	// This should basically return a hash of the path xored with a hash of the root path
	// I.e. the root is by definition the zero value
	var id anchorID
	return id
}

func (ann *routerAnchorAnnounce) encode(out []byte) ([]byte, error) {
	out = wireAppendPath(out, ann.path)
	return out, nil
}

func (ann *routerAnchorAnnounce) decode(data []byte) error {
	var tmp routerAnchorAnnounce
	if !wireChopPath(&tmp.path, &data) {
		return types.ErrDecode
	} else if len(data) != 0 {
		return types.ErrDecode
	}
	*ann = tmp
	return nil
}

/**********************
 * routerDestAnnounce *
 **********************/

type routerDestAnnounce struct {
	key  publicKey
	path []peerPort
	seq  uint64
	sig  signature
}

func (ann *routerDestAnnounce) encode(out []byte) ([]byte, error) {
	out = append(out, ann.key[:]...)
	out = wireAppendPath(out, ann.path)
	out = wireAppendUint(out, ann.seq)
	out = append(out, ann.sig[:]...)
	return out, nil
}

func (ann *routerDestAnnounce) chop(data *[]byte) error {
	var tmp routerDestAnnounce
	orig := *data
	if !wireChopSlice(tmp.key[:], &orig) {
		return types.ErrDecode
	} else if !wireChopPath(&tmp.path, &orig) {
		return types.ErrDecode
	} else if !wireChopUint(&tmp.seq, &orig) {
		return types.ErrDecode
	} else if !wireChopSlice(tmp.sig[:], &orig) {
		return types.ErrDecode
	}
	*ann = tmp
	*data = orig
	return nil
}

func (ann *routerDestAnnounce) decode(data []byte) error {
	var tmp routerDestAnnounce
	if err := tmp.chop(&data); err != nil {
		return err
	} else if len(data) != 0 {
		return types.ErrDecode
	}
	*ann = tmp
	return nil
}
