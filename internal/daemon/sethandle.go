package daemon

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aghman/openaim/internal/store"
)

// SetBuddyHandle attaches handle h to a buddy already on the list, or
// replaces its handle, after verifying that h proves the buddy's pinned key
// (design §5.3 rule 4). It never re-pins: a handle that proves another key
// or nothing fails with ErrHandleUnverified, a lookup that couldn't be done
// with ErrHandleUnreachable, and the buddy is left as it was. A bare label
// is the handle under the registry (NormalizeHandle). An empty h removes
// the buddy's handle and its check state.
//
// The returned check is the new handle's state (nil when removed).
func (n *Node) SetBuddyHandle(ctx context.Context, sel, h string) (store.Buddy, *store.HandleCheck, error) {
	b, err := n.FindBuddy(ctx, sel)
	if err != nil {
		return b, nil, err
	}
	if strings.TrimSpace(h) == "" {
		return n.storeHandle(ctx, b, "", nil)
	}
	if h, err = n.NormalizeHandle(h); err != nil {
		return b, nil, err
	}
	res, err := n.verifyHandle(ctx, h)
	if err != nil {
		return b, nil, err
	}
	if res.Key != b.Key {
		return b, nil, fmt.Errorf("%w: %s points to a different key (%s), not %s; the buddy stays pinned to %s",
			ErrHandleUnverified, h, res.Key.KeyID(), b.Key.KeyID(), b.Key.KeyID())
	}
	c := verifiedCheck(n.now(), res)
	return n.storeHandle(ctx, b, h, &c)
}

// storeHandle stores b's new handle (or none) with its check state, unless
// the buddy was removed or re-keyed while the lookup ran.
func (n *Node) storeHandle(ctx context.Context, b store.Buddy, h string, c *store.HandleCheck) (store.Buddy, *store.HandleCheck, error) {
	n.writeMu.Lock()
	cur, err := n.store.Buddy(ctx, b.ID)
	if errors.Is(err, store.ErrNotFound) || err == nil && cur.Key != b.Key {
		n.writeMu.Unlock()
		return b, nil, fmt.Errorf("%w: %s", ErrUnknownBuddy, b.Key.KeyID()) // removed meanwhile
	} else if err != nil {
		n.writeMu.Unlock()
		return b, nil, err
	}
	if err := n.store.SetBuddyHandle(ctx, cur.ID, h, c); err != nil {
		n.writeMu.Unlock()
		return cur, nil, err
	}
	old := cur.Handle
	cur.Handle = h
	if c != nil {
		c.BuddyID = cur.ID
	}
	n.log.Info("buddy handle set", "buddy", cur.Key.KeyID(), "handle", h, "was", old)
	n.events.publish(Event{Kind: EventBuddyChanged, Buddy: &cur, HandleCheck: c, Details: n.detailsOrNil(ctx, cur)})
	n.writeMu.Unlock()
	if c != nil {
		n.WakeHandleChecks() // reschedule the loop around the new check
	}
	return cur, c, nil
}
