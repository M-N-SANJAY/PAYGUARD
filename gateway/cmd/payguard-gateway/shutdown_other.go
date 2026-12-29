//go:build !windows

package main

// listenLocalShutdown is a no-op on Unix systems where SIGTERM/SIGINT handle graceful
// background shutdown natively.
func listenLocalShutdown() (stopCh <-chan struct{}, eventName string, cleanup func(), err error) {
	return nil, "", func() {}, nil
}
