//go:build ignore

package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

func processEvent(id int) (int, error) {
	payload := map[string]string{
		"service": "  Billing-API  ",
		"amount":  strconv.Itoa((id % 500) + 1),
		"note":    "order \"confirmed\"\nseq=" + strconv.Itoa(id),
	}
	wire, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var parsed map[string]string
	if err := json.Unmarshal(wire, &parsed); err != nil {
		return 0, err
	}
	svc := strings.ToLower(strings.TrimSpace(parsed["service"]))
	amt, err := strconv.Atoi(parsed["amount"])
	if err != nil {
		return 0, err
	}
	if strings.HasPrefix(svc, "billing") {
		return amt + len(svc), nil
	}
	return 0, nil
}

func main() {
	total := 0
	for i := 0; i < 100000; i++ {
		v, err := processEvent(i)
		if err != nil {
			fmt.Println("ERR:", err)
			continue
		}
		total += v
	}
	fmt.Println(total)
}
