package main

import (
	"bufio"
	"encoding/json"
	"kagishiro.local/recovery/proof-lab"
	"os"
)

func main() {
	var scope prooflab.PairScope
	if len(os.Args) != 5 || json.Unmarshal([]byte(os.Args[2]), &scope) != nil {
		os.Exit(2)
	}
	service, err := prooflab.NewPairAuthority(os.Args[1], scope, os.Args[3], os.Args[4])
	if err != nil {
		os.Exit(3)
	}
	in := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var c prooflab.PairCommand
		if json.Unmarshal(in.Bytes(), &c) != nil {
			os.Exit(4)
		}
		v, e := service.Step(c)
		if e != nil {
			out.Encode(map[string]string{"error": "proof-or-channel-refused"})
		} else {
			out.Encode(map[string]any{"value": v})
		}
	}
}
