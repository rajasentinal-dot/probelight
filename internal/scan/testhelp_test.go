package scan

import (
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

type storeFlow = store.Flow

func newStoreFlow(t sender.Target) *store.Flow {
	return &store.Flow{Target: t}
}

// Scope exposes a trivial scope for the scope test.
func Scope() store.Scope { return store.Scope{{Host: "example.com"}} }
