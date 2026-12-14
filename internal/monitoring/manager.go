package monitoring

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"dns-sentinel/internal/config"
	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
	"dns-sentinel/internal/logger"
)

type MonitorJob struct {
	ID     int
	Domain string
	Type   string
	Server string
}

// Manager runs due monitoring profiles on a bounded worker pool.
type Manager struct {
	db          *database.DB
	cfg         *config.Config
	jobs        chan MonitorJob
	workerWG    sync.WaitGroup
	schedWG     sync.WaitGroup
	ctx         context.Context
	cancel      context.CancelFunc
	workerCount int
	tick        time.Duration

	running  atomic.Bool
	hook     AlertHook
	inflight sync.Map // profile id -> struct{}
	sem      chan struct{}
}

func NewManager(db *database.DB, cfg *config.Config, workerCount int) *Manager {
	if workerCount < 1 {
		workerCount = 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		db:          db,
		cfg:         cfg,
		jobs:        make(chan MonitorJob, workerCount*2),
		ctx:         ctx,
		cancel:      cancel,
		workerCount: workerCount,
		tick:        10 * time.Second,
		sem:         make(chan struct{}, workerCount),
	}
}

// SetAlertHook registers a callback invoked for every alert written.
func (m *Manager) SetAlertHook(h AlertHook) { m.hook = h }

// SetTick overrides the scheduler interval (used by tests).
func (m *Manager) SetTick(d time.Duration) { m.tick = d }

func (m *Manager) Running() bool            { return m.running.Load() }
func (m *Manager) Workers() int             { return m.workerCount }
func (m *Manager) TickEvery() time.Duration { return m.tick }

func (m *Manager) Start() {
	if !m.running.CompareAndSwap(false, true) {
		return
	}
	logger.Info("Starting monitoring manager with %d workers", m.workerCount)

	for i := 0; i < m.workerCount; i++ {
		m.workerWG.Add(1)
		go m.worker(i)
	}
	m.schedWG.Add(1)
	go m.scheduler()
}

func (m *Manager) Stop() {
	if !m.running.CompareAndSwap(true, false) {
		return
	}
	logger.Info("Stopping monitoring manager")
	m.cancel()
	// The scheduler is the only sender: wait for it before closing the channel.
	m.schedWG.Wait()
	close(m.jobs)
	m.workerWG.Wait()
	logger.Info("Monitoring manager stopped gracefully")
}

func (m *Manager) worker(id int) {
	defer m.workerWG.Done()
	for job := range m.jobs {
		m.processJob(job)
	}
}

// CheckNow runs one profile immediately, sharing the worker concurrency limit.
func (m *Manager) CheckNow(id int) (*Profile, error) {
	p, err := Get(m.db, id)
	if err != nil {
		return nil, err
	}
	if _, busy := m.inflight.LoadOrStore(p.ID, struct{}{}); busy {
		return p, nil // a check is already running for this profile
	}
	m.sem <- struct{}{}
	m.processJob(MonitorJob{ID: p.ID, Domain: p.Domain, Type: p.Type, Server: p.Server})
	<-m.sem
	return Get(m.db, id)
}

func (m *Manager) processJob(job MonitorJob) {
	defer m.inflight.Delete(job.ID)

	res := dns.Resolve(job.Domain, job.Type, job.Server, m.cfg.Timeout, m.cfg.Retries)

	if res.Err != nil {
		logger.Warn("Monitor: failed to resolve %s (%s): %v", job.Domain, job.Type, res.Err)
		recordCheck(m.db, job.ID, "ERROR", res.Err.Error(), 0)
		return
	}

	if res.Rcode != "NOERROR" {
		logger.Warn("Monitor: non-NOERROR response for %s (%s): %s", job.Domain, job.Type, res.Rcode)
	}

	if err := DetectAndRecordChangesFor(m.db.DB, res, "monitor", m.hook); err != nil {
		logger.Error("Monitor: failed to record changes for %s: %v", job.Domain, err)
		recordCheck(m.db, job.ID, "ERROR", "failed to record result", res.Latency.Milliseconds())
		return
	}
	recordCheck(m.db, job.ID, res.Rcode, "", res.Latency.Milliseconds())
	logger.Info("Monitor: checked %s (%s) rcode=%s latency=%v", job.Domain, job.Type, res.Rcode, res.Latency)
}

func (m *Manager) scheduler() {
	defer m.schedWG.Done()
	ticker := time.NewTicker(m.tick)
	defer ticker.Stop()

	m.enqueueDue() // run due profiles right away instead of waiting a full tick
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.enqueueDue()
		}
	}
}

func (m *Manager) enqueueDue() {
	profiles, err := List(m.db)
	if err != nil {
		logger.Error("Scheduler: failed to fetch profiles: %v", err)
		return
	}
	now := time.Now().UTC()
	for _, p := range profiles {
		if !p.Active {
			continue
		}
		if p.LastCheckedAt != nil && now.Before(p.LastCheckedAt.Add(time.Duration(p.IntervalSeconds)*time.Second)) {
			continue
		}
		if _, busy := m.inflight.LoadOrStore(p.ID, struct{}{}); busy {
			continue
		}
		select {
		case m.jobs <- MonitorJob{ID: p.ID, Domain: p.Domain, Type: p.Type, Server: p.Server}:
		case <-m.ctx.Done():
			m.inflight.Delete(p.ID)
			return
		default:
			m.inflight.Delete(p.ID)
			logger.Warn("Scheduler: worker pool full, deferring %s", p.Domain)
		}
	}
}
