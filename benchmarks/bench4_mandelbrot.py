def main():
    size = 1000
    max_iter = 200
    total_iters = 0
    inside_count = 0

    step = 3.0 / 1000.0
    cy = -1.5
    for _ in range(size):
        cx = -2.0
        for _ in range(size):
            zr = 0.0
            zi = 0.0
            it = 0
            while it < max_iter:
                zr2 = zr * zr
                zi2 = zi * zi
                if zr2 + zi2 > 4.0:
                    break
                zi = 2.0 * zr * zi + cy
                zr = zr2 - zi2 + cx
                it += 1
            total_iters += it
            if it == max_iter:
                inside_count += 1
            cx += step
        cy += step

    print(inside_count)
    print(total_iters)

if __name__ == "__main__":
    main()
