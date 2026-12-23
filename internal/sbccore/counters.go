package sbccore

import (
	"cmp"
	"slices"
	"sort"
	"sync"

	"sing-box-control/internal/protocol"
)

type Counters struct {
	mu        sync.Mutex
	runtime   *Runtime
	user      string
	id        uint64
	rx, tx    uint64
	reclaimed bool
}

func (r *Runtime) counter(user string) *Counters {
	if c := r.counters[user]; c != nil {
		return c
	}
	r.lastCounter++
	c := &Counters{runtime: r, user: user, id: r.lastCounter}
	r.counters[user] = c
	r.counterOrder = append(r.counterOrder, c)
	return c
}

func (c *Counters) AddRX(n int64) { c.add(uint64(n), 0) }
func (c *Counters) AddTX(n int64) { c.add(0, uint64(n)) }

func (c *Counters) add(rx, tx uint64) {
	c.mu.Lock()
	if !c.reclaimed {
		c.rx, c.tx = c.rx+rx, c.tx+tx
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	// A copy loop may report its final bytes after the transport has closed.
	// Put those bytes under a new ID so the Agent can collect them separately.
	r := c.runtime
	r.mu.Lock()
	next := r.counter(c.user)
	next.mu.Lock()
	next.rx, next.tx = next.rx+rx, next.tx+tx
	next.mu.Unlock()
	r.mu.Unlock()
}

func (r *Runtime) activeCounters() map[string]bool {
	active := make(map[string]bool)
	for _, grants := range r.grants {
		for _, user := range grants {
			active[user] = true
		}
	}
	for session := range r.sessions {
		active[session.counters.user] = true
	}
	return active
}

func (r *Runtime) counterPage(after, through uint64) protocol.CoreCounterPage {
	r.mu.Lock()
	defer r.mu.Unlock()
	if through == 0 || through > r.lastCounter {
		through = r.lastCounter
	}
	page := protocol.CoreCounterPage{Generation: r.generation, Through: through}
	start := sort.Search(len(r.counterOrder), func(i int) bool { return r.counterOrder[i].id > after })
	active := r.activeCounters()
	for _, c := range r.counterOrder[start:] {
		if c.id > through {
			break
		}
		if len(page.Counters) == protocol.CoreCounterPageSize {
			page.Next = page.Counters[len(page.Counters)-1].ID
			break
		}
		c.mu.Lock()
		page.Counters = append(page.Counters, protocol.CoreCounter{ID: c.id, User: c.user, RX: c.rx, TX: c.tx, Retired: !active[c.user]})
		c.mu.Unlock()
	}
	return page
}

func (r *Runtime) acknowledgeCounters(ack protocol.CoreCounterAck) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ack.Generation != r.generation {
		return false
	}
	active := r.activeCounters()
	removed := false
	for _, observed := range ack.Counters {
		pos, found := slices.BinarySearchFunc(r.counterOrder, observed.ID, func(c *Counters, id uint64) int { return cmp.Compare(c.id, id) })
		if !found {
			continue
		}
		c := r.counterOrder[pos]
		if active[c.user] || c.user != observed.User {
			continue
		}
		c.mu.Lock()
		if c.rx == observed.RX && c.tx == observed.TX && !c.reclaimed {
			c.reclaimed = true
			delete(r.counters, c.user)
			removed = true
		}
		c.mu.Unlock()
	}
	if removed {
		r.counterOrder = slices.DeleteFunc(r.counterOrder, func(c *Counters) bool { return c.reclaimed })
	}
	return true
}
