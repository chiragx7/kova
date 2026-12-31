def main():
    counts = {}
    state = 123456789
    mod_val = 2147483647
    buckets = 50000

    for i in range(2000000):
        state = (state * 1103515245 + 12345) % mod_val
        key = state % buckets
        counts[key] = counts.get(key, 0) + 1

        if i % 5 == 0:
            evict_key = (key + 7) % buckets
            counts.pop(evict_key, None)

    checksum = 0
    for k in range(buckets):
        v = counts.get(k)
        if v is not None:
            checksum += v * (k + 1)

    print(len(counts))
    print(checksum)

if __name__ == "__main__":
    main()
