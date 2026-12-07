package cache

import (
	"sync"
	"testing"
	"time"
)

func TestL1(t *testing.T) {
	c := New[string, int](2, 50*time.Millisecond)
	c.Set("a", 1)
	c.Set("b", 2)
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatalf("get a: %v %v", v, ok)
	}
	c.Set("c", 3) // evicts b, the least recently used
	if _, ok := c.Get("b"); ok {
		t.Fatal("b must be evicted")
	}
	c.Delete("a")
	if _, ok := c.Get("a"); ok {
		t.Fatal("a must be deleted")
	}
	time.Sleep(80 * time.Millisecond)
	if _, ok := c.Get("c"); ok {
		t.Fatal("c must expire")
	}
	c.Set("d", 4)
	c.Purge()
	if c.Len() != 0 {
		t.Fatal("purge")
	}
}

func TestL1Concurrent(t *testing.T) {
	c := New[int, int](100, time.Minute)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				c.Set(i%200, i)
				c.Get(i % 150)
				if i%97 == 0 {
					c.Delete(i % 200)
				}
			}
		}()
	}
	wg.Wait()
	if c.Len() > 100 {
		t.Fatalf("size bound: %d", c.Len())
	}
}
