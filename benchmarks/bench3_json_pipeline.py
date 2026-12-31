import json

def process_event(i: int) -> int:
    payload = {
        "service": "  Billing-API  ",
        "amount": str((i % 500) + 1),
        "note": f'order "confirmed"\nseq={i}',
    }
    wire = json.dumps(payload)
    parsed = json.loads(wire)
    svc = parsed.get("service", "").strip().lower()
    amt = int(parsed.get("amount", "0"))
    if svc.startswith("billing"):
        return amt + len(svc)
    return 0

def main():
    total = 0
    for i in range(100000):
        total += process_event(i)
    print(total)

if __name__ == "__main__":
    main()
