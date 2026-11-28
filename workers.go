package main

// workers.go — 两个工作线程 + 可控屏障。
//
// 线程“新组织”在写交接提交前到达屏障 "new:before"；线程“旧组织”在写撤销
// 前到达屏障 "old:before"。控制器等两者都到达后，按选定顺序逐个 Release，
// 前一个线程完全结束后才放行后一个。交错完全由控制器决定，不依赖调度抖动。
//
// 写入点在 Store 的临界区内，原子 rename 成功即承诺成立。处理日志（证据）
// 默认在写入之后追加，也可以由调用方延后、甚至按相反顺序追加，用来证明
// 日志顺序不可拿来裁决承诺顺序。

import "fmt"

type WorkerResult struct {
	Org       string
	Name      string
	Committed bool // 是否已有对应核准文件落盘（与返回错误无关）
	Replayed  bool // 命中已落盘记录，走了幂等重放
	Err       error
	Crashed   bool
}

// WorkerOpts 控制证据日志是否由工作线程立即追加，以及可替换的记录（用于
// 让“旧版同号异摘要”这类对抗样本也走同一对工作线程）。
type WorkerOpts struct {
	DeferEvidence bool
	NewRecord     *Handover
	OldRecord     *Revocation
}

func NewOrgWorker(st *Store, w *World, bar *Rendezvous, crash *crashEnv, opt WorkerOpts) func() WorkerResult {
	return func() WorkerResult {
		res := WorkerResult{Org: OrgNew, Name: "新组织/接手"}
		bar.Arrive("new:before")

		var created bool
		var h *Handover
		var err error
		rec := w.HandoverRecord()
		if opt.NewRecord != nil {
			rec = opt.NewRecord
		}
		crashed := crash.runCatching(func() {
			created, h, err = st.CommitHandover(rec)
		})
		res.Crashed = crashed
		// 承诺与否只看核准文件是否落盘，不看本线程是否返回。
		if _, ok, _ := readMaybe(st.CommitPath(rec.CommitID)); ok {
			res.Committed = true
		}
		if crashed {
			return res
		}
		if err != nil {
			res.Err = err
			return res
		}
		res.Replayed = !created
		if created && !opt.DeferEvidence {
			st.AppendEvidence(OrgNew, fmt.Sprintf("respond accept commit=%s seq=%d grant=%s",
				h.CommitID, h.Seq, h.Grant.Ref().Header()))
		}
		return res
	}
}

func OldOrgWorker(st *Store, w *World, bar *Rendezvous, crash *crashEnv, opt WorkerOpts) func() WorkerResult {
	return func() WorkerResult {
		res := WorkerResult{Org: OrgOld, Name: "旧组织/撤回"}
		bar.Arrive("old:before")

		var created bool
		var r *Revocation
		var err error
		rec := w.RevokeRecord()
		if opt.OldRecord != nil {
			rec = opt.OldRecord
		}
		crashed := crash.runCatching(func() {
			created, r, err = st.RevokeOld(rec)
		})
		res.Crashed = crashed
		if _, ok, _ := readMaybe(st.RevokePath(rec.RevokeID)); ok {
			res.Committed = true
		}
		if crashed {
			return res
		}
		if err != nil {
			res.Err = err
			return res
		}
		res.Replayed = !created
		if created && !opt.DeferEvidence {
			st.AppendEvidence(OrgOld, fmt.Sprintf("respond withdraw revoke=%s target=%s seq=%d",
				r.RevokeID, r.Target.Header(), r.Seq))
		}
		return res
	}
}

// PairResult 汇总两个线程的结果。
type PairResult struct {
	New, Old WorkerResult
	Order    string // 期望的写入先后
}

// RunPair 按 orderFirst（"new" 或 "old"）确定性地安排两个线程的写入顺序。
func RunPair(st *Store, w *World, crash *crashEnv, orderFirst string, opt WorkerOpts) PairResult {
	bar := NewRendezvous()
	newCh := make(chan WorkerResult, 1)
	oldCh := make(chan WorkerResult, 1)
	go func() { newCh <- NewOrgWorker(st, w, bar, crash, opt)() }()
	go func() { oldCh <- OldOrgWorker(st, w, bar, crash, opt)() }()

	bar.WaitArrive("new:before")
	bar.WaitArrive("old:before")

	release := func(which string) {
		if which == "new" {
			bar.Release("new:before")
		} else {
			bar.Release("old:before")
		}
	}
	take := func(which string) WorkerResult {
		if which == "new" {
			return <-newCh
		}
		return <-oldCh
	}
	release(orderFirst)
	first := take(orderFirst)
	other := "old"
	if orderFirst == "old" {
		other = "new"
	}
	release(other)
	second := take(other)

	res := PairResult{Order: orderFirst}
	if orderFirst == "new" {
		res.New, res.Old = first, second
	} else {
		res.Old, res.New = first, second
	}
	return res
}

// StaleVersion 构造“旧版同号异摘要”：编号相同、版本相同、摘要不同。
// 返回应被拒绝的撤销，以及绑定到旧版摘要的一对确认。
func StaleVersion(w *World) (*Revocation, Attestation, Attestation) {
	stale := w.ArchivedLicense("synthetic:archived-rotated-holder")
	staleRef := stale.Ref()
	if !sameNumberDifferentDigest(staleRef, w.Original.Ref()) {
		panic("StaleVersion 构造失败：摘要未变化")
	}
	from, to := w.AttestationsBinding(staleRef)
	rev := &Revocation{
		RevokeID:  "RVK-" + shortHash("stale|" + staleRef.Header())[:16],
		Target:    staleRef,
		PrevEpoch: stale.Epoch,
		From:      from,
		To:        to,
	}
	return rev, from, to
}
