package apxstats

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

const (
	defaultStopWaitMs         = 2_000
	defaultShutdownDeadlineMs = 30_000
	// shipQueueCap bounds encoded bodies waiting for shipLoop. A full queue
	// drops the oldest: fresher data is worth more to live signals.
	shipQueueCap = 2
)

func (c ingestRuntime) stopWaitOrDefault() time.Duration {
	if c.stopWait > 0 {
		return c.stopWait
	}
	return defaultStopWaitMs * time.Millisecond
}

func (c ingestRuntime) shutdownDeadlineOrDefault() time.Duration {
	if c.shutdownDeadline > 0 {
		return c.shutdownDeadline
	}
	return defaultShutdownDeadlineMs * time.Millisecond
}

// shipJob is one encoded flush waiting to ship: one queue entry however many
// parts it has, so its parts never push each other out or ship out of turn.
type shipJob struct {
	parts    []batchPart // left to ship, in order
	rows     int         // rows in parts
	retries  int         // per part
	shutdown bool        // ship under the shutdown deadline and a retired slot
	health   *domainHealthLease
	// healthParts counts parts holding the health frame (two once halved).
	healthParts int
	halvings    int             // parts halved after a 413, at most maxHalvings
	carry       *challengeCarry // challenge minutes and loss rows this flush carries
}

// shipQueue is a small FIFO with drop-oldest overflow. One consumer
// (shipLoop); producers are flushLoop and shipLoop's own requeue.
type shipQueue struct {
	mu     sync.Mutex
	jobs   []*shipJob
	closed bool
	notify chan struct{}
}

func newShipQueue() *shipQueue {
	return &shipQueue{notify: make(chan struct{}, 1)}
}

func (q *shipQueue) signal() {
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// push appends j, returning the job dropped to make room (nil if none).
func (q *shipQueue) push(j *shipJob) (dropped *shipJob) {
	q.mu.Lock()
	if len(q.jobs) >= shipQueueCap {
		dropped = q.shiftLocked()
	}
	q.jobs = append(q.jobs, j)
	q.mu.Unlock()
	q.signal()
	return dropped
}

// pushFront requeues a job cut short by Stop, ahead of everything else.
// Allowed after close: only the consumer calls it.
func (q *shipQueue) pushFront(j *shipJob) {
	q.mu.Lock()
	q.jobs = append([]*shipJob{j}, q.jobs...)
	q.mu.Unlock()
	q.signal()
}

// shiftLocked removes the head in place and clears the vacated slot, so a
// retired generation's queue never pins bodies it already shipped.
func (q *shipQueue) shiftLocked() *shipJob {
	j := q.jobs[0]
	n := copy(q.jobs, q.jobs[1:])
	q.jobs[n] = nil
	q.jobs = q.jobs[:n]
	return j
}

func (q *shipQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.signal()
}

// pop blocks for the next job. ok is false once closed and empty.
func (q *shipQueue) pop() (*shipJob, bool) {
	for {
		q.mu.Lock()
		if len(q.jobs) > 0 {
			j := q.shiftLocked()
			q.mu.Unlock()
			return j, true
		}
		closed := q.closed
		q.mu.Unlock()
		if closed {
			return nil, false
		}
		<-q.notify
	}
}

// retiredShipSlots bounds shipping by stopping/retired generations
// process-wide. With reloads every few seconds against a hung ingest this
// caps live goroutines and retained bodies at its capacity.
var retiredShipSlots = make(chan struct{}, 2)

func acquireRetiredSlot() bool {
	select {
	case retiredShipSlots <- struct{}{}:
		return true
	default:
		return false
	}
}

func releaseRetiredSlot() { <-retiredShipSlots }

// shipFailureResult labels a failed shutdown-phase or retired ship.
func shipFailureResult(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil:
		return "deadline"
	case isPermanent(err):
		return "permanent"
	default:
		return "exhausted"
	}
}

// startShipper builds the queue and contexts and starts shipLoop. shipLoop
// is deliberately not in a.wg: Stop waits for it only up to stopWait.
func (a *StatsApp) startShipper() {
	a.shipQ = newShipQueue()
	a.shipDone = make(chan struct{})
	a.shutdownReady = make(chan struct{})
	a.tickCtx, a.tickCancel = context.WithCancel(context.Background())
	a.attemptCtx, a.attemptCancel = context.WithCancel(context.Background())
	go a.shipLoop()
}

// beginShutdownShipping starts the shutdown deadline. Called by flushLoop
// once, on stop, after cancelling the tick context. A tick attempt still in
// flight is cut only when the deadline expires.
func (a *StatsApp) beginShutdownShipping() {
	a.shutdownCtx, a.shutdownCancel = context.WithTimeout(context.Background(), a.cfg.shutdownDeadlineOrDefault())
	context.AfterFunc(a.shutdownCtx, a.attemptCancel)
	close(a.shutdownReady)
}

// processExiting reports whether Caddy is exiting the process (it then
// os.Exits right after stopping apps). A variable so tests can set it.
var processExiting = caddy.Exiting

func (a *StatsApp) enqueueShip(j *shipJob) {
	if dropped := a.shipQ.push(j); dropped != nil {
		rows := dropped.lose(domainHealthDropQueue)
		atomic.AddUint64(&a.dropped, uint64(rows))
		metricDroppedRows.Add(float64(rows))
		metricShipQueueDroppedRows.Add(float64(rows))
		if a.logger != nil {
			a.logger.Warn("apx_stats: ship queue full; dropping oldest batch",
				zap.Int("rows", rows))
		}
	}
}

// awaitShipper waits for the final drain, encode and ship (shipDone closes
// only after flushLoop closed the queue), at most stopWait from start. A
// healthy ingest (50–300 ms POST) finishes inside the wait, so graceful
// shutdown keeps today's no-loss behaviour; a hung one keeps going in the
// background under the shutdown deadline. On process exit nothing runs
// after Stop, so it waits up to the shutdown deadline instead.
func (a *StatsApp) awaitShipper(start time.Time) {
	if a.shipDone == nil {
		a.wg.Wait()
		return
	}
	wait := a.cfg.stopWaitOrDefault()
	if processExiting() {
		wait = a.cfg.shutdownDeadlineOrDefault()
	}
	t := time.NewTimer(wait - time.Since(start))
	defer t.Stop()
	select {
	case <-a.shipDone:
	case <-t.C:
		if a.logger != nil {
			a.logger.Warn("apx_stats: stop returned before the final batch shipped; continuing in the background",
				zap.Duration("wait", wait))
		}
	}
	metricStopWait.Observe(time.Since(start).Seconds())
}

func (a *StatsApp) shipLoop() {
	var slot bool
	defer func() {
		if slot {
			releaseRetiredSlot()
		}
		if a.shutdownCancel != nil {
			a.shutdownCancel()
		}
		close(a.shipDone)
	}()
	for {
		j, ok := a.shipQ.pop()
		if !ok {
			return
		}
		ctx, wait := a.attemptCtx, a.tickCtx
		if j.shutdown || a.tickCtx.Err() != nil {
			<-a.shutdownReady
			ctx, wait = a.shutdownCtx, a.shutdownCtx
			if !j.shutdown {
				j.shutdown = true
				j.retries = a.cfg.shutdownMaxRetries
			}
			if !slot {
				if !acquireRetiredSlot() {
					a.dropRows(j.lose(domainHealthDropDelivery), "busy", nil)
					a.dropQueued("busy")
					return
				}
				slot = true
			}
		}
		err := a.shipParts(ctx, wait, j)
		switch {
		case err == nil:
			if j.shutdown {
				metricRetiredShip.WithLabelValues("ok").Inc()
			}
		case !j.shutdown && a.tickCtx.Err() != nil:
			// Retries ended by Stop: put the parts left back at the head and
			// retry them under the shutdown deadline instead of dropping them.
			a.shipQ.pushFront(j)
		case j.shutdown:
			// A retired instance's failure hands its loss to the replacement.
			a.dropRows(j.lose(domainHealthDropDelivery), shipFailureResult(ctx, err), err)
		default:
			// The ingest is failing: drop the rest of the flush with the part,
			// as the queue prefers fresher flushes.
			a.dropRows(j.lose(domainHealthDropDelivery), "", err)
		}
	}
}

// shipParts ships j's parts in order, each with j's retry budget. A part the
// app refuses as too large is halved in place: the app stores nothing from a
// 413, so no row is sent twice. A single row, or a part refused once the
// flush used maxHalvings, is dropped alone, as is a part refused for any
// other reason. A transient failure returns with that part still first.
func (a *StatsApp) shipParts(ctx, wait context.Context, j *shipJob) error {
	for len(j.parts) > 0 {
		p := j.parts[0]
		err := a.shipWithRetryWait(ctx, wait, p.body, j.retries)
		if err != nil && !isPermanent(err) {
			return err
		}
		if isTooLarge(err) && p.rows > 1 && j.halvings < maxHalvings {
			if halves, herr := halve(p); herr == nil {
				j.halvings++
				j.parts = append(halves[:], j.parts[1:]...)
				if p.marks&partHealth != 0 {
					j.healthParts++
				}
				metricSplitBodies.Inc()
				continue
			}
		}
		j.parts[0] = batchPart{}
		j.parts = j.parts[1:]
		j.rows -= p.rows
		j.settle(p, err == nil, domainHealthDropDelivery)
		if err != nil {
			if isTooLarge(err) {
				metricTooLargeRows.Add(float64(p.rows))
			}
			result := ""
			if j.shutdown {
				result = shipFailureResult(ctx, err)
			}
			a.dropRows(p.rows, result, err)
		}
	}
	return nil
}

// dropQueued counts every job still queued as dropped.
func (a *StatsApp) dropQueued(result string) {
	for {
		j, ok := a.shipQ.pop()
		if !ok {
			return
		}
		a.dropRows(j.lose(domainHealthDropDelivery), result, nil)
	}
}
