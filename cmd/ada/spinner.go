package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

const spinnerInterval = 80 * time.Millisecond

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

type terminalSpinner struct {
	w       io.Writer
	tty     bool
	mu      sync.Mutex
	msg     string
	frame   int
	stopped bool
	stopCh  chan struct{}
	doneCh  chan struct{}
}

func startSpinner(w io.Writer, initialMsg string) *terminalSpinner {
	tty := false
	if f, ok := w.(*os.File); ok {
		tty = isTerminal(f)
	}
	return newSpinner(w, tty, initialMsg)
}

func newSpinner(w io.Writer, tty bool, initialMsg string) *terminalSpinner {
	s := &terminalSpinner{
		w:   w,
		tty: tty,
		msg: initialMsg,
	}
	if !tty {
		fmt.Fprintln(w, initialMsg)
		return s
	}

	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	s.mu.Lock()
	s.renderLocked()
	s.mu.Unlock()
	go s.run()
	return s
}

func (s *terminalSpinner) run() {
	defer close(s.doneCh)
	ticker := time.NewTicker(spinnerInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.mu.Lock()
			if !s.stopped {
				s.frame = (s.frame + 1) % len(spinnerFrames)
				s.renderLocked()
			}
			s.mu.Unlock()
		}
	}
}

func (s *terminalSpinner) renderLocked() {
	fmt.Fprintf(s.w, "\r\033[K%s %s", spinnerFrames[s.frame], s.msg)
}

func (s *terminalSpinner) Update(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || msg == s.msg {
		return
	}
	s.msg = msg
	if s.tty {
		s.renderLocked()
	} else {
		fmt.Fprintln(s.w, msg)
	}
}

func (s *terminalSpinner) Stop() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	tty := s.tty
	if tty {
		close(s.stopCh)
	}
	s.mu.Unlock()

	if tty {
		<-s.doneCh
		s.mu.Lock()
		fmt.Fprint(s.w, "\r\033[K")
		s.mu.Unlock()
	}
}
