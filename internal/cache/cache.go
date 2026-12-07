// Package cache is the in-process L1 cache: a size-bounded LRU whose entries
// expire after a TTL (hashicorp/golang-lru expirable). It is per process:
// other processes see a change only when their entry expires, so keep TTLs
// as short as the staleness the caller can accept.
package cache

import (
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

// L1 is a concurrency-safe LRU cache with a TTL per entry.
type L1[K comparable, V any] struct {
	lru *expirable.LRU[K, V]
}

// New returns a cache of at most size entries that live for ttl.
func New[K comparable, V any](size int, ttl time.Duration) *L1[K, V] {
	return &L1[K, V]{lru: expirable.NewLRU[K, V](size, nil, ttl)}
}

// Get returns the value of k if present and not expired.
func (c *L1[K, V]) Get(k K) (V, bool) { return c.lru.Get(k) }

// Set adds or replaces k (resetting its TTL).
func (c *L1[K, V]) Set(k K, v V) { c.lru.Add(k, v) }

// Delete removes k.
func (c *L1[K, V]) Delete(k K) { c.lru.Remove(k) }

// Purge removes every entry.
func (c *L1[K, V]) Purge() { c.lru.Purge() }

// Len is the number of entries (expired ones may still count until evicted).
func (c *L1[K, V]) Len() int { return c.lru.Len() }
