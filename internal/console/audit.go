package console

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	auditVersion = 1
	auditFile    = "audit.jsonl"
	actionBroken = "chain.broken"
	actionFailed = "grant.failed"
)

// auditActor is who acted. Only the audit log keeps it; it never reaches the pod log.
type auditActor struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
	Name    string `json:"name,omitempty"`
}

// auditEntry is one line of the log. Prev is the SHA-256 of the previous line as written, so a
// changed, removed or inserted line breaks the chain from there on.
type auditEntry struct {
	V       int            `json:"v"`
	Seq     uint64         `json:"seq"`
	Time    time.Time      `json:"time"`
	Action  string         `json:"action"`
	Actor   *auditActor    `json:"actor,omitempty"`
	Grant   string         `json:"grant,omitempty"`
	Tailnet string         `json:"tailnet,omitempty"`
	Details map[string]any `json:"details,omitempty"`
	Prev    string         `json:"prev"`
}

// chainHead names the last line: its number and hash. The zero value is an empty log.
type chainHead struct {
	Seq  uint64
	Hash string
}

// anchor keeps the head outside the volume, so a log rewritten or cut on the volume alone shows.
type anchor interface {
	load(ctx context.Context) (head chainHead, ok bool, err error)
	store(ctx context.Context, head chainHead) error
}

// auditState is what the audit page shows.
type auditState struct {
	Entries []auditEntry
	Breaks  []string // every break ever recorded, in the order found
	Err     error    // the log or its anchor cannot be read
}

// auditLog appends to one file on the console's volume. The console has one replica; the mutex
// orders the entries of its requests.
type auditLog struct {
	path   string
	anchor anchor
	log    logr.Logger
	now    func() time.Time

	mu         sync.Mutex
	ready      bool      // the file was verified and its breaks recorded
	head       chainHead // last line of the file
	newline    bool      // the file ends without "\n" (a write cut short)
	unanchored chainHead // a line this process wrote whose anchor update failed
	seen       verified  // the part of the file already read and checked
	scanned    bool      // seen describes the file; false means: read it whole
}

// verified is what scan already read of the file, from its start to size. A check that is not
// full continues behind it, so an appended line costs only its own bytes.
type verified struct {
	size    int64
	modTime time.Time
	entries []auditEntry
	breaks  []string
	lines   int       // lines read, for the line numbers in a break
	head    chainHead // last line of this part
	want    uint64    // the number the next line must carry
}

func newAuditLog(dir string, a anchor, log logr.Logger, now func() time.Time) *auditLog {
	return &auditLog{path: filepath.Join(dir, auditFile), anchor: a, log: log, now: now}
}

func lineHash(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

// scan checks the chain line by line. Without full it starts at the end of the part already
// verified, as long as the file only grew or did not change at all; in every other case, and
// whenever the file ends without "\n", it reads from the start again.
// ponytail: the entries stay in memory, one copy, linear in their number, and every page walks
// them; an index by grant and request would bound both.
func (l *auditLog) scan(full bool) (entries []auditEntry, breaks []string, head chainHead, cut bool, err error) {
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		l.seen, l.scanned = verified{}, false
		return nil, nil, chainHead{}, false, nil
	}
	if err != nil {
		return nil, nil, chainHead{}, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, chainHead{}, false, err
	}
	v := verified{want: 1}
	switch {
	case full || !l.scanned: // read the file whole
	case fi.Size() == l.seen.size && fi.ModTime().Equal(l.seen.modTime):
		return l.seen.entries, l.seen.breaks[:len(l.seen.breaks):len(l.seen.breaks)], l.seen.head, false, nil
	case fi.Size() > l.seen.size: // only the appended bytes are new
		v = l.seen
		if _, err := f.Seek(v.size, io.SeekStart); err != nil {
			return nil, nil, chainHead{}, false, err
		}
	}
	read := v.size
	br := bufio.NewReaderSize(f, 1<<20)
	for !cut {
		line, rerr := br.ReadSlice('\n')
		read += int64(len(line))
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				return nil, nil, chainHead{}, false, rerr // a line over 1 MiB is unreadable too
			}
			if len(line) == 0 {
				break
			}
			cut = true // a write cut short: the line has no "\n" yet
		}
		v.lines++
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		var e auditEntry
		switch {
		case json.Unmarshal(line, &e) != nil || e.V == 0:
			v.breaks = append(v.breaks, fmt.Sprintf("line %d: unreadable", v.lines))
			e.Seq = v.want
		case e.Seq != v.want:
			v.breaks = append(v.breaks, fmt.Sprintf("line %d: number %d, expected %d", v.lines, e.Seq, v.want))
		case e.Prev != v.head.Hash:
			v.breaks = append(v.breaks, fmt.Sprintf("line %d: does not continue line %d", v.lines, v.lines-1))
		}
		if e.Action != "" {
			v.entries = append(v.entries, e)
		}
		v.head = chainHead{Seq: e.Seq, Hash: lineHash(line)}
		v.want = e.Seq + 1
	}
	breaks = v.breaks[:len(v.breaks):len(v.breaks)]
	if cut {
		// The next write completes the line, so what was read ends mid-file: check it again.
		l.scanned = false
		breaks = append(breaks, "last line is incomplete")
	} else {
		if fi, err = f.Stat(); err != nil {
			return nil, nil, chainHead{}, false, err
		}
		v.size, v.modTime = read, fi.ModTime()
		l.seen, l.scanned = v, true
	}
	return v.entries, breaks, v.head, cut, nil
}

// check compares the file with the anchor and returns all breaks. Call with mu held.
func (l *auditLog) check(ctx context.Context, full bool) (auditState, error) {
	entries, breaks, head, cut, err := l.scan(full)
	if err != nil {
		return auditState{}, fmt.Errorf("audit log unreadable: %w", err)
	}
	a, ok, err := l.anchor.load(ctx)
	if err != nil {
		return auditState{}, fmt.Errorf("audit anchor unreadable: %w", err)
	}
	// A line this process wrote just before its anchor update failed is not a break.
	own := l.unanchored == head && head.Seq == a.Seq+1
	switch {
	case a == head || own:
	case !ok:
		breaks = append(breaks, fmt.Sprintf("anchor missing, the log has %d entries", head.Seq))
	default:
		breaks = append(breaks, fmt.Sprintf("anchor names entry %d (%.12s), the log ends at entry %d (%.12s)", a.Seq, a.Hash, head.Seq, head.Hash))
	}
	l.head, l.newline = head, cut
	// A caller that appends to the entries must not write into the verified part.
	return auditState{Entries: entries[:len(entries):len(entries)], Breaks: breaks}, nil
}

// ensure verifies the log once and records every break not yet recorded. Call with mu held.
func (l *auditLog) ensure(ctx context.Context, full bool) (auditState, error) {
	st, err := l.check(ctx, full)
	if err != nil {
		return st, err
	}
	// A recorded break stays on the page even when its record moved the anchor past it.
	var all []string
	recorded := map[string]bool{}
	for _, e := range st.Entries {
		if b, ok := e.Details["break"].(string); ok && e.Action == actionBroken && !recorded[b] {
			recorded[b] = true
			all = append(all, b)
		}
	}
	for _, b := range st.Breaks {
		if recorded[b] {
			continue
		}
		e, err := l.write(ctx, auditEntry{Action: actionBroken, Details: map[string]any{"break": b}})
		if err != nil {
			return st, err
		}
		recorded[b] = true
		all = append(all, b)
		st.Entries = append(st.Entries, e)
		l.log.Error(nil, "audit chain broken", "seq", e.Seq)
	}
	st.Breaks = all
	l.ready = true
	return st, nil
}

// write appends one entry, syncs it and moves the anchor. Call with mu held.
func (l *auditLog) write(ctx context.Context, e auditEntry) (auditEntry, error) {
	e.V, e.Seq, e.Time, e.Prev = auditVersion, l.head.Seq+1, l.now().UTC(), l.head.Hash
	line, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return e, fmt.Errorf("audit log not writable: %w", err)
	}
	out := append(line, '\n')
	if l.newline {
		out = append([]byte{'\n'}, out...)
	}
	_, err = f.Write(out)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		// What reached the disk is unknown: the next write reads and verifies the file again.
		l.ready, l.scanned = false, false
		return e, fmt.Errorf("audit log not writable: %w", err)
	}
	l.head, l.newline = chainHead{Seq: e.Seq, Hash: lineHash(line)}, false
	if err := l.anchor.store(ctx, l.head); err != nil {
		l.unanchored = l.head
		return e, fmt.Errorf("audit anchor not writable: %w", err)
	}
	l.unanchored = chainHead{}
	l.log.Info("audit head", "seq", l.head.Seq, "hash", l.head.Hash)
	return e, nil
}

// append records e before the change it describes. An error means: do not make the change.
func (l *auditLog) append(ctx context.Context, e auditEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.ready {
		if _, err := l.ensure(ctx, true); err != nil {
			return err
		}
	}
	_, err := l.write(ctx, e)
	return err
}

// state verifies what was appended since the last check, for display, and records new breaks.
func (l *auditLog) state(ctx context.Context) auditState {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, err := l.ensure(ctx, false)
	st.Err = err
	return st
}

// verify reads and checks the whole file, so a line changed in place also shows.
func (l *auditLog) verify(ctx context.Context) auditState {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, err := l.ensure(ctx, true)
	st.Err = err
	return st
}

// configMapAnchor keeps the head in a ConfigMap the chart creates empty; only the console may
// write it.
type configMapAnchor struct {
	c         client.Client
	namespace string
	name      string
}

func (a configMapAnchor) load(ctx context.Context) (chainHead, bool, error) {
	var cm corev1.ConfigMap
	if err := a.c.Get(ctx, client.ObjectKey{Namespace: a.namespace, Name: a.name}, &cm); err != nil {
		return chainHead{}, false, err
	}
	seq, hash := cm.Data["seq"], cm.Data["hash"]
	if seq == "" && hash == "" {
		return chainHead{}, false, nil
	}
	n, err := strconv.ParseUint(seq, 10, 64)
	if err != nil {
		return chainHead{}, true, nil // a garbled anchor matches no log
	}
	return chainHead{Seq: n, Hash: hash}, true, nil
}

func (a configMapAnchor) store(ctx context.Context, head chainHead) error {
	var cm corev1.ConfigMap
	if err := a.c.Get(ctx, client.ObjectKey{Namespace: a.namespace, Name: a.name}, &cm); err != nil {
		return err
	}
	cm.Data = map[string]string{"seq": strconv.FormatUint(head.Seq, 10), "hash": head.Hash}
	return a.c.Update(ctx, &cm)
}
