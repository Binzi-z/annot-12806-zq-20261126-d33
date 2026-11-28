package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "handover-test-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func seed(t *testing.T, dir string, w *World) *Store {
	t.Helper()
	return seedWith(t, dir, w, newCrashEnv())
}

func seedWith(t *testing.T, dir string, w *World, crash *crashEnv) *Store {
	t.Helper()
	st := NewStore(dir, crash).WithRegistry(w.Reg)
	if err := st.SeedOriginal(w.Original); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestConfirmBoundaries(t *testing.T) {
	if err := DefaultWorld().Verify(); err != nil {
		t.Fatalf("正常确认应通过: %v", err)
	}
	if err := SameRootWorld().Verify(); !isApprovalCode(err, "E_SAME_ROOT") {
		t.Fatalf("根相同应拒绝: %v", err)
	}
}

func TestSameRootRejectedEvenIfOtherwiseValid(t *testing.T) {
	w := SameRootWorld()
	// 两侧签名、绑定都自洽，唯一的问题是根相同。
	if isApprovalCode(w.Verify(), "E_SIG") || isApprovalCode(w.Verify(), "E_ROOT_MEMBER") {
		t.Fatalf("样本应仅在根相同上失败: %v", w.Verify())
	}
	if !isApprovalCode(w.Verify(), "E_SAME_ROOT") {
		t.Fatalf("应以 E_SAME_ROOT 拒绝: %v", w.Verify())
	}
}

// 即使调用方绕过 VerifyPair，Store 在承诺前也必须自行拒绝根相同的确认。
func TestStoreEnforcesSameRootAtCommit(t *testing.T) {
	w := SameRootWorld()
	// 构造把共用根写进记录的交接与撤销；Prev 绑定真实旧许可，其余自洽。
	h := w.HandoverRecord()
	r := w.RevokeRecord()

	dir := tempDir(t)
	st := NewStore(dir, newCrashEnv()).WithRegistry(w.Reg)
	if err := st.SeedOriginal(w.Original); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CommitHandover(h); !isApprovalCode(err, "E_SAME_ROOT") {
		t.Fatalf("Store 应在交接承诺前拒绝根相同: %v", err)
	}
	if _, _, err := st.RevokeOld(r); !isApprovalCode(err, "E_SAME_ROOT") {
		t.Fatalf("Store 应在撤销承诺前拒绝根相同: %v", err)
	}
	if countJSON(st.path("commits")) != 0 || countJSON(st.path("revokes")) != 0 {
		t.Fatal("根相同不应留下任何核准文件")
	}
}

func TestBarrierBothOrdersConverge(t *testing.T) {
	for _, first := range []string{"new", "old"} {
		dir := tempDir(t)
		w := DefaultWorld()
		st := seed(t, dir, w)
		pair := RunPair(st, w, newCrashEnv(), first, WorkerOpts{})
		if !pair.New.Committed || !pair.Old.Committed {
			t.Fatalf("%s: 两侧都应落盘 new=%t old=%t", first, pair.New.Committed, pair.Old.Committed)
		}
		if !st.ViewNow().Equal(View{OldVisible: false, NewVisible: true}) {
			t.Fatalf("%s: 终态应为 (false,true)，实际 %s", first, st.ViewNow())
		}
		want := "交接提交先成为承诺"
		if first == "old" {
			want = "撤销先成为承诺"
		}
		if got := st.CommitmentOrder(); got != want {
			t.Fatalf("%s: 承诺顺序应为 %q，实际 %q", first, want, got)
		}
	}
}

func TestDropResponseThenRestart(t *testing.T) {
	dir := tempDir(t)
	w := DefaultWorld()
	crash := newCrashEnv()
	st := seedWith(t, dir, w, crash)

	crash.arm("handover-file", 1)
	pair := RunPair(st, w, crash, "new", WorkerOpts{})
	crash.disarm()
	if !pair.New.Crashed || !pair.New.Committed {
		t.Fatalf("应崩溃且已落盘: crashed=%t committed=%t", pair.New.Crashed, pair.New.Committed)
	}
	if b, ok, _ := readMaybe(st.logPath(OrgNew)); ok && strings.TrimSpace(string(b)) != "" {
		t.Fatalf("回应日志应缺失，实际存在")
	}

	st2 := NewStore(dir, newCrashEnv()).WithRegistry(w.Reg)
	if err := st2.Load(); err != nil {
		t.Fatal(err)
	}
	if !st2.ViewNow().Equal(View{OldVisible: false, NewVisible: true}) {
		t.Fatalf("重启后应为 (false,true)，实际 %s", st2.ViewNow())
	}
	if st2.CommitmentOrder() != "交接提交先成为承诺" {
		t.Fatalf("承诺顺序应为交接在先: %s", st2.CommitmentOrder())
	}

	// 重试幂等。
	replay := RunOne(st2, w, newCrashEnv(), "new", WorkerOpts{})
	if !replay.Replayed {
		t.Fatalf("重试应命中幂等重放")
	}
	if n := countJSON(st2.path("commits")); n != 1 {
		t.Fatalf("应恰有 1 份交接文件，实际 %d", n)
	}
}

func TestRevokePreemptsGapAndConverge(t *testing.T) {
	dir := tempDir(t)
	w := DefaultWorld()
	st := seed(t, dir, w)

	// 只放行旧组织，观察空窗。
	if r := RunOne(st, w, newCrashEnv(), "old", WorkerOpts{}); !r.Committed {
		t.Fatal("撤销应落盘")
	}
	if !st.ViewNow().Equal(View{OldVisible: false, NewVisible: false}) {
		t.Fatalf("应出现 (false,false) 空窗，实际 %s", st.ViewNow())
	}
	if r := RunOne(st, w, newCrashEnv(), "new", WorkerOpts{}); !r.Committed {
		t.Fatal("交接应落盘")
	}
	if !st.ViewNow().Equal(View{OldVisible: false, NewVisible: true}) {
		t.Fatalf("应变 (false,true)，实际 %s", st.ViewNow())
	}
	if st.CommitmentOrder() != "撤销先成为承诺" {
		t.Fatalf("承诺顺序应为撤销在先: %s", st.CommitmentOrder())
	}
}

func TestStaleSameNumberDifferentDigest(t *testing.T) {
	dir := tempDir(t)
	w := DefaultWorld()
	st := seed(t, dir, w)

	staleRev, staleFrom, staleTo := StaleVersion(w)
	if !sameNumberDifferentDigest(staleRev.Target, w.Original.Ref()) {
		t.Fatal("样本应同号同版异摘要")
	}
	if err := VerifyPair(w.Reg, staleFrom, staleTo, w.Original.Ref(), w.Original.Epoch); !isApprovalCode(err, "E_SAME_NUMBER_DIFF_DIGEST") {
		t.Fatalf("确认应以 E_SAME_NUMBER_DIFF_DIGEST 拒绝: %v", err)
	}
	badH := w.HandoverRecord()
	badH.Prev = staleRev.Target
	if _, _, err := st.CommitHandover(badH); !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("交接应拒绝: %v", err)
	}
	if _, _, err := st.RevokeOld(staleRev); !errors.Is(err, ErrTargetMismatch) {
		t.Fatalf("撤销应拒绝: %v", err)
	}
	if countJSON(st.path("commits")) != 0 || countJSON(st.path("revokes")) != 0 {
		t.Fatal("拒绝不应留下文件")
	}
}

func TestTamperDetectedOnLoad(t *testing.T) {
	dir := tempDir(t)
	w := DefaultWorld()
	st := seed(t, dir, w)
	if _, _, err := st.CommitHandover(w.HandoverRecord()); err != nil {
		t.Fatal(err)
	}
	if err := tamperCommit(st.CommitPath(w.CommitID)); err != nil {
		t.Fatal(err)
	}
	st2 := NewStore(dir, newCrashEnv()).WithRegistry(w.Reg)
	err := st2.Load()
	if err == nil || !strings.Contains(err.Error(), "同号异摘要") {
		t.Fatalf("篡改后加载应报同号异摘要: %v", err)
	}
}

func TestAuditReconciles(t *testing.T) {
	dir := tempDir(t)
	w := DefaultWorld()
	st := seed(t, dir, w)
	if _, _, err := st.CommitHandover(w.HandoverRecord()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.RevokeOld(w.RevokeRecord()); err != nil {
		t.Fatal(err)
	}
	rep, err := AuditDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Problems) != 0 {
		t.Fatalf("核对应无问题: %v", rep.Problems)
	}
	if !rep.View.Equal(View{OldVisible: false, NewVisible: true}) {
		t.Fatalf("可见性应为 (false,true): %s", rep.View)
	}
}

func TestModelExhaustive(t *testing.T) {
	states, traces, findings := ExhaustModel(6)
	if len(findings) != 0 {
		t.Fatalf("穷举不应有违规: %v", findings)
	}
	if states != 4 {
		t.Fatalf("可达状态应为 4 个，实际 %d", states)
	}
	if traces == 0 {
		t.Fatal("应有交错路径")
	}
	if _, violations := CheckModelInvariants(6); len(violations) != 0 {
		t.Fatalf("不变量不应违规: %v", violations)
	}
}

func TestBenchIncrementalMatchesFull(t *testing.T) {
	b := RunBench()
	if !b.ChecksumOK || !b.OnlyTargetOK {
		t.Fatalf("增量结果不一致: %v", b.Problems)
	}
	if b.IncrAccesses >= b.FullAccesses {
		t.Fatalf("增量访问量应低于全量: incr=%d full=%d", b.IncrAccesses, b.FullAccesses)
	}
	if b.Tenants != tenantCount {
		t.Fatalf("租户数应为 %d，实际 %d", tenantCount, b.Tenants)
	}
}
