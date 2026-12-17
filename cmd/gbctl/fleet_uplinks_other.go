//go:build !windows

package main

import "fmt"

func detectUplinks(names []string) (map[string]any, error) {
	return nil, fmt.Errorf("-uplinks detects Windows adapters; run gbctl on the client machine")
}
