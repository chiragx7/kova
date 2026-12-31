//go:build ignore

package main

import "fmt"

func main() {
	counts := make(map[int64]int64)
	var state int64 = 123456789
	const modVal int64 = 2147483647
	const buckets int64 = 50000

	for i := int64(0); i < 2000000; i++ {
		state = (state*1103515245 + 12345) % modVal
		key := state % buckets
		counts[key] = counts[key] + 1

		if i%5 == 0 {
			evictKey := (key + 7) % buckets
			delete(counts, evictKey)
		}
	}

	var checksum int64 = 0
	for k := int64(0); k < buckets; k++ {
		if v, ok := counts[k]; ok {
			checksum += v * (k + 1)
		}
	}

	fmt.Println(len(counts))
	fmt.Println(checksum)
}
