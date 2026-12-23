// Command gravity is a placeholder that proves the Go toolchain in the image build. It is not installed in the image.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "pihole: not implemented")
	os.Exit(1)
}
