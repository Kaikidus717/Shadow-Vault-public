// Package fswatch centralizes all filesystem monitoring logic for
// the Shadow Vault shared/ directory and related paths.
//
// It is responsible for:
//   - Setting up fsnotify watchers on sensitive folders (e.g. shared/)
//   - Normalizing event streams (write/create/remove/etc.)
//   - Emitting high-level events to other subsystems (Vault, Canary,
//     Dead Man's Switch, logging).
//
// This package must be the only place that directly interacts with
// fsnotify. Other packages consume a higher-level interface exposed here.
package fswatch

import (
	"context"
	"time"

	"github.com/fsnotify/fsnotify"
)

// EventType is a high-level classification of a filesystem event.
type EventType string

const (
	EventUnknown EventType = "unknown"
	EventModify  EventType = "modify"
	EventCreate  EventType = "create"
	EventRemove  EventType = "remove"
	EventRename  EventType = "rename"
	EventChmod   EventType = "chmod"
)

// Event represents a normalized filesystem event emitted by the watcher.
type Event struct {
	Path string    `json:"path"`
	Type EventType `json:"type"`
	At   time.Time `json:"at"`
}

// Watcher wraps fsnotify.Watcher and exposes normalized events on channels.
type Watcher struct {
	Events chan Event
	Errors chan error

	cancel context.CancelFunc
}

// NewWatcher starts watching the given path and returns a Watcher that
// emits normalized events until the context is cancelled or Close is called.
func NewWatcher(ctx context.Context, path string) (*Watcher, error) {
	ctx, cancel := context.WithCancel(ctx)

	raw, err := fsnotify.NewWatcher()
	if err != nil {
		cancel()
		return nil, err
	}

	if err := raw.Add(path); err != nil {
		raw.Close()
		cancel()
		return nil, err
	}

	w := &Watcher{
		Events: make(chan Event, 16),
		Errors: make(chan error, 1),
		cancel: cancel,
	}

	go func() {
		defer close(w.Events)
		defer close(w.Errors)
		defer raw.Close()

		for {
			select {
			case ev, ok := <-raw.Events:
				if !ok {
					return
				}
				w.Events <- Event{
					Path: ev.Name,
					Type: classify(ev),
					At:   time.Now(),
				}
			case err, ok := <-raw.Errors:
				if !ok {
					return
				}
				w.Errors <- err
			case <-ctx.Done():
				return
			}
		}
	}()

	return w, nil
}

// Close stops the watcher and releases underlying resources.
func (w *Watcher) Close() {
	if w.cancel != nil {
		w.cancel()
	}
}

func classify(ev fsnotify.Event) EventType {
	switch {
	case ev.Op&fsnotify.Create == fsnotify.Create:
		return EventCreate
	case ev.Op&fsnotify.Write == fsnotify.Write:
		return EventModify
	case ev.Op&fsnotify.Remove == fsnotify.Remove:
		return EventRemove
	case ev.Op&fsnotify.Rename == fsnotify.Rename:
		return EventRename
	case ev.Op&fsnotify.Chmod == fsnotify.Chmod:
		return EventChmod
	default:
		return EventUnknown
	}
}

