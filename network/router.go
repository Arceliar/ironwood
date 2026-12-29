package network

import (
	//crand "crypto/rand"
	//"encoding/binary"
	"time"

	//"fmt"

	"github.com/Arceliar/phony"
	//"github.com/Arceliar/ironwood/types"
)

/***********
 * router *
 ***********/

type router struct {
	phony.Inbox
	core    *core
	self    *treeInfo
	peers   map[*peer]struct{} // peers to send announcements etc to
	tinfos  map[*peer]treeInfo // can be missing for a peer if they e.g. haven't sent tree info yet
	ainfos  map[anchorID]anchorInfo
	dinfos  map[publicKey]destInfo
	expired map[rootInfo]*time.Timer
}

type rootInfo struct{}

type treeInfo struct{}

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

func (r *router) handleTree(from phony.Actor, p *peer, ann *routerTreeAnnounce) { panic("TODO") }

func (r *router) handleAnchor(from phony.Actor, p *peer, ann *routerAnchorAnnounce) { panic("TODO") }

func (r *router) handleDest(from phony.Actor, p *peer, ann *routerDestAnnounce) { panic("TODO") }

func (r *router) sendTraffic(tr *traffic) { panic("TODO") }

func (r *router) handleTraffic(from phony.Actor, tr *traffic) { panic("TODO") }

/**********************
 * routerTreeAnnounce *
 **********************/

type routerTreeAnnounce struct{}

func (ann *routerTreeAnnounce) encode(out []byte) ([]byte, error) {
	panic("TODO")
	return nil, nil
}

func (ann *routerTreeAnnounce) decode(data []byte) error {
	panic("TODO")
	return nil
}

/**********************
 * routerAnchorAnnounce *
 **********************/

type routerAnchorAnnounce struct{}

func (ann *routerAnchorAnnounce) encode(out []byte) ([]byte, error) {
	panic("TODO")
	return nil, nil
}

func (ann *routerAnchorAnnounce) decode(data []byte) error {
	panic("TODO")
	return nil
}

/**********************
 * routerDestAnnounce *
 **********************/

type routerDestAnnounce struct{}

func (ann *routerDestAnnounce) encode(out []byte) ([]byte, error) {
	panic("TODO")
	return nil, nil
}

func (ann *routerDestAnnounce) decode(data []byte) error {
	panic("TODO")
	return nil
}
