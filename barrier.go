package main

// barrier.go — 两个工作线程的可控屏障。
//
// 每个工作线程在“真正写入”之前调用 Arrive(name) 阻塞；控制器等两个线程
// 都到达后，按选择好的顺序逐个 Release。由此可以确定性地制造：
//   * 新组织先写、旧组织后写；
//   * 旧组织先写、新组织后写（撤销抢先）；
//   * 两者都停在门前，再由控制器放行。
// 这比 sleep/竞速可靠：交错完全由控制器决定，不依赖调度抖动。

import (
	"sync"
)

type Rendezvous struct {
	mu       sync.Mutex
	cond     *sync.Cond
	arrived  map[string]bool
	released map[string]bool
}

func NewRendezvous() *Rendezvous {
	r := &Rendezvous{
		arrived:  map[string]bool{},
		released: map[string]bool{},
	}
	r.cond = sync.NewCond(&r.mu)
	return r
}

// Arrive 阻塞直到控制器 Release 了同名点。返回后线程继续执行写入。
func (r *Rendezvous) Arrive(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.arrived[name] = true
	r.cond.Broadcast()
	for !r.released[name] {
		r.cond.Wait()
	}
}

// WaitArrive 阻塞直到 name 已到达。
func (r *Rendezvous) WaitArrive(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for !r.arrived[name] {
		r.cond.Wait()
	}
}

// Release 放行 name。
func (r *Rendezvous) Release(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.released[name] = true
	r.cond.Broadcast()
}

// ReleaseAll 放行全部（兜底，避免测试挂死）。
func (r *Rendezvous) ReleaseAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.arrived {
		r.released[k] = true
	}
	r.cond.Broadcast()
}
