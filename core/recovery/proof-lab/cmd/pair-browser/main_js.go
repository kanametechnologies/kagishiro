//go:build js && wasm

package main

import (
	"encoding/json"
	"kagishiro.local/recovery/proof-lab"
	"syscall/js"
)

func main() {
	client := new(prooflab.PairClient)
	fn := js.FuncOf(func(_ js.Value, args []js.Value) any {
		var c prooflab.PairCommand
		if len(args) != 1 || json.Unmarshal([]byte(args[0].String()), &c) != nil {
			return "{\"error\":\"invalid-input\"}"
		}
		v, e := client.Step(c)
		if e != nil {
			return "{\"error\":\"password-or-binding-refused\"}"
		}
		b, e := json.Marshal(map[string]any{"value": v})
		if e != nil {
			return "{\"error\":\"encoding-error\"}"
		}
		return string(b)
	})
	js.Global().Set("pairOpaqueStep", fn)
	select {}
}
