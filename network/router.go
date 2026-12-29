package network

import (
	//crand "crypto/rand"
	//"encoding/binary"
	//"time"

	//"fmt"

	"github.com/Arceliar/phony"

	//"github.com/Arceliar/ironwood/types"
)

/***********
 * router *
 ***********/

type router struct {
	phony.Inbox
	core       *core
}

func (r *router) init(c *core) {
	r.core = c
	// TODO everything else
}

func (r *router) _shutdown() {}

func (r *router) addPeer(from phony.Actor, p *peer) {}

func (r *router) removePeer(from phony.Actor, p *peer) {}

func (r *router) sendTraffic(tr *traffic) {}

func (r *router) handleTraffic(from phony.Actor, tr *traffic) {}

func (r *router) _getRootAndDists(dest publicKey) (publicKey, map[publicKey]uint64, bool) {
	// TODO implement or just remove this function and do things differently...
	return publicKey{}, nil, false
}
