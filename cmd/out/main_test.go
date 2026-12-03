package main

import (
	"os"
	_ "testing"
)

func Example() {
	// deliver test pipeline file content as stdin to "out" the same as actual pipeline execution
	os.Stdin, _ = os.OpenFile("fixtures/token_kv.json", os.O_RDONLY, 0o644)
	defer os.Stdin.Close()

	// invoke main and validate stdout
	main()
	// Output: {"metadata":[{"name":"kv-thebar-LeaseID","value":""},{"name":"kv-thebar-LeaseDuration","value":"0s"},{"name":"kv-thebar-Renewable","value":"false"},{"name":"kv-thebaz-LeaseID","value":""},{"name":"kv-thebaz-LeaseDuration","value":"0s"},{"name":"kv-thebaz-Renewable","value":"false"},{"name":"secret-thefoo-LeaseID","value":""},{"name":"secret-thefoo-LeaseDuration","value":"0s"},{"name":"secret-thefoo-Renewable","value":"false"}],"version":{"kv-thebar":"0","kv-thebaz":"0","secret-thefoo":"1"}}
}
