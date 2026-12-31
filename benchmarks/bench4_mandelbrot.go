//go:build ignore

package main

import "fmt"

func main() {
	const size = 1000
	const maxIter = 200
	totalIters := 0
	insideCount := 0

	step := 3.0 / 1000.0
	cy := -1.5
	for y := 0; y < size; y++ {
		cx := -2.0
		for x := 0; x < size; x++ {
			zr := 0.0
			zi := 0.0
			iter := 0
			for iter < maxIter {
				zr2 := zr * zr
				zi2 := zi * zi
				if zr2+zi2 > 4.0 {
					break
				}
				zi = 2.0*zr*zi + cy
				zr = zr2 - zi2 + cx
				iter++
			}
			totalIters += iter
			if iter == maxIter {
				insideCount++
			}
			cx += step
		}
		cy += step
	}

	fmt.Println(insideCount)
	fmt.Println(totalIters)
}
