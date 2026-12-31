# Fair, idiomatic Python implementation (pre-allocated list)
def main():
    limit = 10000000
    is_prime = [True] * limit
    is_prime[0] = False
    is_prime[1] = False

    p = 2
    while p * p < limit:
        if is_prime[p]:
            multiple = p * p
            while multiple < limit:
                is_prime[multiple] = False
                multiple += p
        p += 1

    count = 0
    last_prime = 0
    max_gap = 0
    for i in range(2, limit):
        if is_prime[i]:
            count += 1
            if last_prime > 0:
                gap = i - last_prime
                if gap > max_gap:
                    max_gap = gap
            last_prime = i

    print(count)
    print(max_gap)

if __name__ == "__main__":
    main()
