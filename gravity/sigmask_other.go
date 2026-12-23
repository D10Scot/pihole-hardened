//go:build !linux

package main

// The image is Linux only; this lets the package build elsewhere.
func clearSignalMask() error { return nil }
