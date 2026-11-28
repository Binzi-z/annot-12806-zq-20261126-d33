package main

// scenarios.go — 三处必做复测 + 根相同 + 同号异摘要的加载期检测。
//
// 每个复测都经“两个工作线程 + 可控屏障”驱动（单侧观察中间态时显式只放行
// 一侧），以确保测的是真实并发路径，而不是串行调用。
//
// 复测一：新许可写入后丢回应
//   - 新组织先落盘交接核准文件，然后在“回应/证据”之前被截断；
//   - 客户端没收到回应（证据日志缺失），但承诺已成立；
//   - 重启后新许可仍可见；重试走幂等重放，不产生第二份文件。
//
// 复测二：旧许可撤回抢先
//   - 屏障放行旧组织先落盘撤销，出现 (old=false,new=false) 空窗；
//   - 再放行新组织落盘新许可，收敛为 (old=false,new=true)；
//   - 承诺顺序 = 撤销在先；日志顺序可被安排成相反，证明其不可裁决。
//
// 复测三：旧版同号异摘要
//   - 伪造“编号相同、版本相同、摘要不同”的旧许可；
//   - 双向确认、交接、撤销绑定的伪造摘要全部被拒；
//   - 同一对工作线程 + 屏障下两侧都尝试写入，都必须被拒且不留文件；
//   - 已落盘核准文件被篡改后，重启加载即报同号异摘要。

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type ScenarioResult struct {
	Name     string
	Lines    []string
	Problems []string
}

func (r *ScenarioResult) logf(format string, args ...any) {
	r.Lines = append(r.Lines, fmt.Sprintf(format, args...))
}

func (r *ScenarioResult) problemf(format string, args ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
}

func freshDir(base, name string) (string, error) {
	dir := filepath.Join(base, name)
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func countJSON(dir string) int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			n++
		}
	}
	return n
}

// RunOne 只启动一个工作线程并立即放行（用于观察中间态），其余线程不启动。
func RunOne(st *Store, w *World, crash *crashEnv, which string, opt WorkerOpts) WorkerResult {
	bar := NewRendezvous()
	ch := make(chan WorkerResult, 1)
	if which == "new" {
		go func() { ch <- NewOrgWorker(st, w, bar, crash, opt)() }()
		bar.WaitArrive("new:before")
		bar.Release("new:before")
	} else {
		go func() { ch <- OldOrgWorker(st, w, bar, crash, opt)() }()
		bar.WaitArrive("old:before")
		bar.Release("old:before")
	}
	return <-ch
}

// ---- 复测一：新许可写入后丢回应 ----

func ScenarioDropResponse(base string) ScenarioResult {
	res := ScenarioResult{Name: "复测一：新许可写入后丢回应"}
	dir, err := freshDir(base, "01-drop-response")
	if err != nil {
		res.problemf("准备目录失败: %v", err)
		return res
	}
	w := DefaultWorld()
	if err := w.Verify(); err != nil {
		res.problemf("前置双向确认应通过却失败: %v", err)
		return res
	}
	crash := newCrashEnv()
	st := NewStore(dir, crash).WithRegistry(w.Reg)
	if err := st.SeedOriginal(w.Original); err != nil {
		res.problemf("写入原许可失败: %v", err)
		return res
	}

	// 两个工作线程同时就绪；屏障先放行新组织，并在“核准文件已落盘、回应
	// 尚未发出”处截断。旧组织随后才被放行。
	crash.arm("handover-file", 1)
	pair := RunPair(st, w, crash, "new", WorkerOpts{})
	crash.disarm()
	res.logf("新组织线程: crashed=%t committed=%t replayed=%t err=%v",
		pair.New.Crashed, pair.New.Committed, pair.New.Replayed, pair.New.Err)
	if !pair.New.Crashed {
		res.problemf("预期在 handover-file 崩点被截断，实际未崩溃")
	}
	if !pair.New.Committed {
		res.problemf("核准文件应已落盘（承诺成立），实际未发现")
	}
	res.logf("旧组织线程: committed=%t err=%v", pair.Old.Committed, pair.Old.Err)
	if !pair.Old.Committed {
		res.problemf("旧组织撤销应落盘，实际未落盘")
	}

	// 回应/证据应缺失：证明承诺成立不依赖日志。
	if b, ok, _ := readMaybe(st.logPath(OrgNew)); ok && len(strings.TrimSpace(string(b))) > 0 {
		res.problemf("预期新组织处理日志缺失（回应已丢），实际存在: %q", string(b))
	} else {
		res.logf("新组织处理日志缺失（回应丢失），但核准文件已落盘：承诺不依赖日志")
	}

	// 重启：只用原许可 + 核准文件恢复。
	st2 := NewStore(dir, newCrashEnv()).WithRegistry(w.Reg)
	if err := st2.Load(); err != nil {
		res.problemf("重启加载失败: %v", err)
		return res
	}
	view := st2.ViewNow()
	res.logf("重启后可见性: %s", view)
	if !view.Equal(View{OldVisible: false, NewVisible: true}) {
		res.problemf("重启后应 old=false,new=true，实际 %s", view)
	}
	order := st2.CommitmentOrder()
	logOrder := st2.LogOrder()
	res.logf("承诺顺序（按落盘序号）: %s；日志顺序: %s", order, logOrder)
	if order != "交接提交先成为承诺" {
		res.problemf("承诺顺序应为交接在先（交接=%d 撤销=%d），实际: %s",
			st2.HandoverSeq(), st2.RevokeSeq(), order)
	}
	if logOrder == order {
		res.logf("本次日志顺序恰好与承诺一致；复测二将展示二者可以相反")
	}

	// 客户端因没收到回应而重试：必须幂等，不产生第二份文件。
	replay := RunOne(st2, w, newCrashEnv(), "new", WorkerOpts{})
	res.logf("重试交接: replayed=%t committed=%t err=%v", replay.Replayed, replay.Committed, replay.Err)
	if !replay.Replayed {
		res.problemf("重试应命中已落盘记录（幂等重放），实际未命中")
	}
	if n := countJSON(st2.path("commits")); n != 1 {
		res.problemf("交接核准文件应恰有 1 份，实际 %d 份", n)
	}

	rep, err := AuditDir(dir)
	if err != nil {
		res.problemf("重启核对失败: %v", err)
		return res
	}
	res.logf("核对: 原许可=%s 交接文件=%d 撤销文件=%d 可见=%v 问题=%v",
		rep.OriginalHeader, rep.HandoverFiles, rep.RevokeFiles, rep.Visible, rep.Problems)
	if len(rep.Problems) > 0 {
		res.problemf("核对报告存在问题: %v", rep.Problems)
	}
	return res
}

// ---- 复测二：旧许可撤回抢先 ----

func ScenarioRevokePreempts(base string) ScenarioResult {
	res := ScenarioResult{Name: "复测二：旧许可撤回抢先"}
	dir, err := freshDir(base, "02-revoke-preempts")
	if err != nil {
		res.problemf("准备目录失败: %v", err)
		return res
	}
	w := DefaultWorld()
	if err := w.Verify(); err != nil {
		res.problemf("前置双向确认应通过却失败: %v", err)
		return res
	}
	crash := newCrashEnv()
	st := NewStore(dir, crash).WithRegistry(w.Reg)
	if err := st.SeedOriginal(w.Original); err != nil {
		res.problemf("写入原许可失败: %v", err)
		return res
	}

	// 屏障放行旧组织先落盘撤销。
	pair := RunPair(st, w, crash, "old", WorkerOpts{})
	res.logf("屏障放行旧组织先写: 旧 committed=%t err=%v；新 committed=%t err=%v",
		pair.Old.Committed, pair.Old.Err, pair.New.Committed, pair.New.Err)
	if !pair.Old.Committed || !pair.New.Committed {
		res.problemf("两侧都应落盘，实际 旧=%t 新=%t", pair.Old.Committed, pair.New.Committed)
	}
	order := st.CommitmentOrder()
	res.logf("承诺顺序（按落盘序号）: %s（交接=%d 撤销=%d）", order, st.HandoverSeq(), st.RevokeSeq())
	if order != "撤销先成为承诺" {
		res.problemf("承诺顺序应为撤销在先，实际: %s", order)
	}
	final := st.ViewNow()
	res.logf("最终可见性: %s", final)
	if !final.Equal(View{OldVisible: false, NewVisible: true}) {
		res.problemf("最终应为 old=false,new=true，实际 %s", final)
	}

	// 中间态观察：撤销已落盘、交接尚未落盘时，谁都没有权限（空窗）。
	dirGap, _ := freshDir(base, "02-gap")
	stG := NewStore(dirGap, newCrashEnv()).WithRegistry(w.Reg)
	if err := stG.SeedOriginal(w.Original); err != nil {
		res.problemf("(空窗版) 写入原许可失败: %v", err)
		return res
	}
	if r := RunOne(stG, w, newCrashEnv(), "old", WorkerOpts{}); !r.Committed {
		res.problemf("(空窗版) 撤销应落盘")
	}
	gap := stG.ViewNow()
	res.logf("撤销抢先、交接未落盘的中间态: %s（空窗：谁都没有权限）", gap)
	if !gap.Equal(View{OldVisible: false, NewVisible: false}) {
		res.problemf("中间态应为 (false,false)，实际 %s", gap)
	}
	if r := RunOne(stG, w, newCrashEnv(), "new", WorkerOpts{}); !r.Committed {
		res.problemf("(空窗版) 交接应落盘")
	}
	if !stG.ViewNow().Equal(View{OldVisible: false, NewVisible: true}) {
		res.problemf("(空窗版) 收敛后应为 (false,true)，实际 %s", stG.ViewNow())
	}

	// 对照：屏障放行新组织先写，承诺顺序相反但终态相同。
	dirB, _ := freshDir(base, "02b-new-first")
	stB := NewStore(dirB, newCrashEnv()).WithRegistry(w.Reg)
	if err := stB.SeedOriginal(w.Original); err != nil {
		res.problemf("(对照版) 写入原许可失败: %v", err)
		return res
	}
	pairB := RunPair(stB, w, newCrashEnv(), "new", WorkerOpts{})
	res.logf("对照（新组织先写）: 新=%t 旧=%t 承诺顺序=%s 可见=%s",
		pairB.New.Committed, pairB.Old.Committed, stB.CommitmentOrder(), stB.ViewNow())
	if stB.CommitmentOrder() != "交接提交先成为承诺" {
		res.problemf("对照版承诺顺序应为交接在先，实际 %s", stB.CommitmentOrder())
	}
	if !stB.ViewNow().Equal(View{OldVisible: false, NewVisible: true}) {
		res.problemf("对照版终态应为 (false,true)，实际 %s", stB.ViewNow())
	}

	rep, err := AuditDir(dir)
	if err != nil {
		res.problemf("重启核对失败: %v", err)
		return res
	}
	res.logf("核对: 交接文件=%d 撤销文件=%d 可见=%v 承诺顺序=%s 日志顺序=%s",
		rep.HandoverFiles, rep.RevokeFiles, rep.Visible, rep.CommitmentOrder, rep.LogOrder)
	if len(rep.Problems) > 0 {
		res.problemf("核对报告存在问题: %v", rep.Problems)
	}
	return res
}

// ---- 复测三：旧版同号异摘要 ----

func ScenarioStaleDigest(base string) ScenarioResult {
	res := ScenarioResult{Name: "复测三：旧版同号异摘要"}
	dir, err := freshDir(base, "03-stale-digest")
	if err != nil {
		res.problemf("准备目录失败: %v", err)
		return res
	}
	w := DefaultWorld()
	crash := newCrashEnv()
	st := NewStore(dir, crash).WithRegistry(w.Reg)
	if err := st.SeedOriginal(w.Original); err != nil {
		res.problemf("写入原许可失败: %v", err)
		return res
	}

	staleRev, staleFrom, staleTo := StaleVersion(w)
	staleRef := staleRev.Target
	res.logf("伪造旧许可: %s（与真实 %s 同号同版异摘要）",
		staleRef.Header(), w.Original.Ref().Header())
	if staleRef.Digest == w.Original.Ref().Digest {
		res.problemf("伪造样本摘要未变化，测试无效")
	}

	// 1) 双向确认绑定伪造摘要：以真实原许可为基准校验，必须拒绝。
	err = VerifyPair(w.Reg, staleFrom, staleTo, w.Original.Ref(), w.Original.Epoch)
	res.logf("双向确认（绑定伪造摘要）校验: %v", err)
	if !isApprovalCode(err, "E_SAME_NUMBER_DIFF_DIGEST") {
		res.problemf("应拒绝旧版同号异摘要，实际: %v", err)
	}

	// 2) 交接把伪造摘要绑成来源：必须拒绝。
	badH := w.HandoverRecord()
	badH.Prev = staleRef
	_, _, err = st.CommitHandover(badH)
	res.logf("交接（绑定伪造摘要）: %v", err)
	if !errors.Is(err, ErrTargetMismatch) {
		res.problemf("交接应拒绝伪造来源，实际: %v", err)
	}

	// 3) 撤销指向伪造摘要：必须拒绝。
	_, _, err = st.RevokeOld(staleRev)
	res.logf("撤销（指向伪造摘要）: %v", err)
	if !errors.Is(err, ErrTargetMismatch) {
		res.problemf("撤销应拒绝伪造目标，实际: %v", err)
	}

	// 任何拒绝都不应留下核准文件，可见性保持不变。
	if n := countJSON(st.path("commits")); n != 0 {
		res.problemf("被拒绝的交接不应留下文件，实际 %d", n)
	}
	if n := countJSON(st.path("revokes")); n != 0 {
		res.problemf("被拒绝的撤销不应留下文件，实际 %d", n)
	}
	if v := st.ViewNow(); !v.Equal(View{OldVisible: true, NewVisible: false}) {
		res.problemf("拒绝后可见性应保持 (true,false)，实际 %s", v)
	}

	// 4) 同一对工作线程 + 屏障：两侧都尝试写入，都必须被拒且不留文件。
	dirC, _ := freshDir(base, "03c-stale-barrier")
	stC := NewStore(dirC, newCrashEnv()).WithRegistry(w.Reg)
	if err := stC.SeedOriginal(w.Original); err != nil {
		res.problemf("(屏障版) 写入原许可失败: %v", err)
		return res
	}
	pair := RunPair(stC, w, newCrashEnv(), "new", WorkerOpts{
		NewRecord: badH,
		OldRecord: staleRev,
	})
	res.logf("屏障版（伪造交接先放行）: 新 committed=%t err=%v；旧 committed=%t err=%v",
		pair.New.Committed, pair.New.Err, pair.Old.Committed, pair.Old.Err)
	if pair.New.Committed || pair.Old.Committed {
		res.problemf("(屏障版) 伪造样本不应落盘，实际 新=%t 旧=%t", pair.New.Committed, pair.Old.Committed)
	}
	if !errors.Is(pair.New.Err, ErrTargetMismatch) || !errors.Is(pair.Old.Err, ErrTargetMismatch) {
		res.problemf("(屏障版) 两侧都应因同号异摘要被拒绝，实际 新=%v 旧=%v", pair.New.Err, pair.Old.Err)
	}
	if n := countJSON(stC.path("commits")); n != 0 {
		res.problemf("(屏障版) 不应留下交接文件，实际 %d", n)
	}
	if n := countJSON(stC.path("revokes")); n != 0 {
		res.problemf("(屏障版) 不应留下撤销文件，实际 %d", n)
	}

	// 5) 已落盘文件被篡改：重启加载必须报同号异摘要。
	dir2, _ := freshDir(base, "03b-tamper-load")
	st2 := NewStore(dir2, newCrashEnv()).WithRegistry(w.Reg)
	if err := st2.SeedOriginal(w.Original); err != nil {
		res.problemf("(篡改版) 写入原许可失败: %v", err)
		return res
	}
	if _, _, err := st2.CommitHandover(w.HandoverRecord()); err != nil {
		res.problemf("(篡改版) 正常交接应成功，实际: %v", err)
		return res
	}
	if err := tamperCommit(st2.CommitPath(w.CommitID)); err != nil {
		res.problemf("(篡改版) 篡改文件失败: %v", err)
		return res
	}
	st3 := NewStore(dir2, newCrashEnv()).WithRegistry(w.Reg)
	err = st3.Load()
	res.logf("篡改后重启加载: %v", err)
	if err == nil || !strings.Contains(err.Error(), "同号异摘要") {
		res.problemf("篡改后加载应报同号异摘要，实际: %v", err)
	}
	return res
}

func tamperCommit(path string) error {
	b, ok, err := readMaybe(path)
	if err != nil || !ok {
		return fmt.Errorf("读取交接文件失败: %v", err)
	}
	var h Handover
	if err := json.Unmarshal(b, &h); err != nil {
		return err
	}
	h.Grant.Holder = "synthetic:tampered-holder" // 改正文但不改 Hash
	return os.WriteFile(path, mustJSON(h), 0o644)
}

func isApprovalCode(err error, code string) bool {
	var ae *ApprovalError
	return errors.As(err, &ae) && ae.Code == code
}

// ---- 根相同：不满足独立双人审批 ----

func ScenarioSameRoot() ScenarioResult {
	res := ScenarioResult{Name: "补充：根相同不满足独立双人审批"}
	w := SameRootWorld()
	err := w.Verify()
	res.logf("两个确认共用根 %s，校验: %v", w.OldRoot, err)
	if !isApprovalCode(err, "E_SAME_ROOT") {
		res.problemf("根相同应被拒绝为 E_SAME_ROOT，实际: %v", err)
	}
	// 对照：不同根时同一套身份可通过。
	if err := DefaultWorld().Verify(); err != nil {
		res.problemf("对照（根不同）应通过却失败: %v", err)
	}
	return res
}
