//go:build ignore

package main

import "fmt"

// Fair, idiomatic Go implementation (pre-allocated slice)
func main() {
	const limit = 10000000
	isPrime := make([]bool, limit)
	for i := 2; i < limit; i++ {
		isPrime[i] = true
	}

	for p := 2; p*p < limit; p++ {
		if isPrime[p] {
			for multiple := p * p; multiple < limit; multiple += p {
				isPrime[multiple] = false
			}
		}
	}

	count := 0
	lastPrime := 0
	maxGap := 0
	for i := 2; i < limit; i++ {
		if isPrime[i] {
			count++
			if lastPrime > 0 {
				gap := i - lastPrime
				if gap > maxGap {
					maxGap = gap
				}
			}
			lastPrime = i
		}
	}

	fmt.Println(count)
	fmt.Println(maxGap)
}
