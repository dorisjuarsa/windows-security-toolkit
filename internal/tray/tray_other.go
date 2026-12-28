//go:build !windows

package tray

import (
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

type consoleTray struct {
	cb         Callbacks
	mu         sync.RWMutex
	statusText string
	quitCh     chan struct{}
	once       sync.Once
}

func New(cb Callbacks) Controller {
	return &consoleTray{
		cb:         cb,
		statusText: "Dashboard Lokal Aktif",
		quitCh:     make(chan struct{}),
	}
}

func (c *consoleTray) SetStatus(statusText string) {
	c.mu.Lock()
	c.statusText = statusText
	c.mu.Unlock()
	log.Printf("[TRAY] %s", statusText)
}

func (c *consoleTray) Quit() {
	c.once.Do(func() {
		close(c.quitCh)
	})
}

func (c *consoleTray) Run() error {
	log.Printf("Windows Security Toolkit berjalan — Dashboard: %s", c.cb.DashboardURL)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case <-sigCh:
	case <-c.quitCh:
	}

	if c.cb.OnQuit != nil {
		c.cb.OnQuit()
	}
	return nil
}
