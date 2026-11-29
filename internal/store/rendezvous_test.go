package store

import (
	"math"
	"path/filepath"
	"testing"
)

func TestRendezvousSeqs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openaim.db")
	s := open(t, path)
	if seq, err := s.RendezvousSeq(ctx, "/openaim-rv/a"); err != nil || seq != 0 {
		t.Fatalf("unknown key: %d, %v", seq, err)
	}
	for _, c := range []struct {
		key  string
		day  uint32
		seq  uint64
		want uint64
	}{
		{"/openaim-rv/a", 100, 5000, 5000},
		{"/openaim-rv/a", 100, 6000, 6000},
		{"/openaim-rv/a", 100, 5500, 6000}, // seqs only go up
		{"/openaim-rv/b", 101, 7000, 7000},
		{"/openaim-rv/c", 102, 1, 1},
	} {
		if err := s.SaveRendezvousSeq(ctx, c.key, c.day, c.seq); err != nil {
			t.Fatal(err)
		}
		if got, err := s.RendezvousSeq(ctx, c.key); err != nil || got != c.want {
			t.Fatalf("%s after saving %d: %d, %v; want %d", c.key, c.seq, got, err, c.want)
		}
	}
	if err := s.SaveRendezvousSeq(ctx, "/openaim-rv/d", 100, math.MaxUint64); err == nil {
		t.Error("seq above int64 saved")
	}

	// Survives a reopen.
	s.Close()
	s = open(t, path)
	if got, _ := s.RendezvousSeq(ctx, "/openaim-rv/a"); got != 6000 {
		t.Fatalf("after reopen: %d", got)
	}

	// Day 100's entries go at day 102, day 101's at 103.
	if n, err := s.PruneRendezvousSeqs(ctx, 101); err != nil || n != 0 {
		t.Fatalf("prune at 101: %d, %v", n, err)
	}
	if n, err := s.PruneRendezvousSeqs(ctx, 102); err != nil || n != 1 {
		t.Fatalf("prune at 102: %d, %v", n, err)
	}
	if got, _ := s.RendezvousSeq(ctx, "/openaim-rv/a"); got != 0 {
		t.Errorf("pruned key still has seq %d", got)
	}
	if got, _ := s.RendezvousSeq(ctx, "/openaim-rv/b"); got != 7000 {
		t.Errorf("day 101 pruned at 102: %d", got)
	}
}
