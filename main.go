package main

// main.go — 离线交接模拟入口。
//
// 只使用 Go 标准库，输入全部为合成身份，不依赖网络、数据库或任何真实数据。
// 运行：go run .   （或在 Windows 上 go run .\）
//
// 输出依次为：
//   1. 双向确认与绑定校验（含根相同不满足独立双人审批）；
//   2. 三处必做复测：新许可写入后丢回应 / 旧许可撤回抢先 / 旧版同号异摘要；
//   3. 重启逐条核对可见权限；
//   4. 小状态模型穷举短交错；
//   5. 六万租户换代的增量 vs 全量访问量。
// 只要有任何问题，进程以非零码退出。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	base, err := os.MkdirTemp("", "handover-sim-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "无法创建临时目录: %v\n", err)
		os.Exit(2)
	}
	defer os.RemoveAll(base)
	fmt.Printf("工作目录（临时，自动清理）: %s\n\n", base)

	var problems int

	section("一、双向确认与绑定校验")
	w := DefaultWorld()
	check("正常交接的双向确认通过", w.Verify() == nil, fmt.Sprintf("%v", w.Verify()))
	problems += reportScenario(ScenarioSameRoot())

	section("二、两工作线程 + 可控屏障")
	problems += reportBarrierOrdering(base)

	section("三、三处必做复测")
	problems += reportScenario(ScenarioDropResponse(base))
	problems += reportScenario(ScenarioRevokePreempts(base))
	problems += reportScenario(ScenarioStaleDigest(base))

	section("四、重启后逐条核对可见权限")
	problems += reportAudit(base)

	section("五、小状态模型穷举短交错")
	problems += reportModel()

	section("六、六万租户换代的增量 vs 全量")
	problems += reportBench()

	section("结论")
	if problems == 0 {
		fmt.Println("全部通过：三处复测、重启核对、状态模型、换代基准均无问题。")
	} else {
		fmt.Printf("存在 %d 个问题，见上。\n", problems)
		os.Exit(1)
	}
}

func section(title string) {
	fmt.Printf("== %s ==\n", title)
}

func check(name string, ok bool, detail string) {
	status := "PASS"
	if !ok {
		status = "FAIL"
	}
	if detail == "" {
		fmt.Printf("  [%s] %s\n", status, name)
	} else {
		fmt.Printf("  [%s] %s（%s）\n", status, name, detail)
	}
}

func reportScenario(r ScenarioResult) int {
	fmt.Printf("\n-- %s --\n", r.Name)
	for _, ln := range r.Lines {
		fmt.Printf("  %s\n", ln)
	}
	for _, p := range r.Problems {
		fmt.Printf("  [FAIL] %s\n", p)
	}
	if len(r.Problems) == 0 {
		fmt.Println("  结果: PASS")
	} else {
		fmt.Println("  结果: FAIL")
	}
	return len(r.Problems)
}

// reportBarrierOrdering 用屏障演示两种确定的交错，并核对承诺顺序。
func reportBarrierOrdering(base string) int {
	problems := 0
	for _, first := range []string{"new", "old"} {
		dir, err := freshDir(base, "barrier-"+first)
		if err != nil {
			fmt.Printf("  [FAIL] 准备目录失败: %v\n", err)
			problems++
			continue
		}
		w := DefaultWorld()
		st := NewStore(dir, newCrashEnv()).WithRegistry(w.Reg)
		if err := st.SeedOriginal(w.Original); err != nil {
			fmt.Printf("  [FAIL] 写入原许可失败: %v\n", err)
			problems++
			continue
		}
		// 延后证据日志，并在“先写者”之后按相反顺序补记，用来证明日志不可裁决。
		pair := RunPair(st, w, newCrashEnv(), first, WorkerOpts{DeferEvidence: true})
		_ = pair
		// 证据日志故意按相反顺序追加（后写者先记）。
		if first == "new" {
			st.AppendEvidence(OrgOld, "respond withdraw (late evidence)")
			st.AppendEvidence(OrgNew, "respond accept (late evidence)")
		} else {
			st.AppendEvidence(OrgNew, "respond accept (late evidence)")
			st.AppendEvidence(OrgOld, "respond withdraw (late evidence)")
		}

		order := st.CommitmentOrder()
		logOrder := st.LogOrder()
		view := st.ViewNow()
		fmt.Printf("  放行顺序=%s: 承诺顺序=%s 日志顺序=%s 可见=%s\n", first, order, logOrder, view)

		want := "交接提交先成为承诺"
		if first == "old" {
			want = "撤销先成为承诺"
		}
		if order != want {
			fmt.Printf("  [FAIL] 承诺顺序应为 %q，实际 %q\n", want, order)
			problems++
		}
		if !view.Equal(View{OldVisible: false, NewVisible: true}) {
			fmt.Printf("  [FAIL] 最终可见性应 old=false,new=true，实际 %s\n", view)
			problems++
		}
		// 演示日志与承诺相反。
		reversed := (first == "new" && strings.Contains(logOrder, "撤销在前")) ||
			(first == "old" && strings.Contains(logOrder, "交接在前"))
		if reversed {
			fmt.Printf("  注意：日志顺序与承诺顺序相反，说明不能以处理日志时间裁决\n")
		}
		rep, err := AuditDir(dir)
		if err != nil || len(rep.Problems) > 0 {
			fmt.Printf("  [FAIL] 核对失败: err=%v problems=%v\n", err, rep.Problems)
			problems++
		}
	}
	return problems
}

func reportAudit(base string) int {
	dir, err := freshDir(base, "audit")
	if err != nil {
		fmt.Printf("  [FAIL] 准备目录失败: %v\n", err)
		return 1
	}
	w := DefaultWorld()
	st := NewStore(dir, newCrashEnv()).WithRegistry(w.Reg)
	if err := st.SeedOriginal(w.Original); err != nil {
		fmt.Printf("  [FAIL] 写入原许可失败: %v\n", err)
		return 1
	}
	if _, _, err := st.CommitHandover(w.HandoverRecord()); err != nil {
		fmt.Printf("  [FAIL] 交接落盘失败: %v\n", err)
		return 1
	}
	if _, _, err := st.RevokeOld(w.RevokeRecord()); err != nil {
		fmt.Printf("  [FAIL] 撤销落盘失败: %v\n", err)
		return 1
	}

	rep, err := AuditDir(dir)
	if err != nil {
		fmt.Printf("  [FAIL] 重启核对: %v\n", err)
		return 1
	}
	fmt.Printf("  原许可: %s\n", rep.OriginalHeader)
	fmt.Printf("  交接核准文件: %d 份；撤销核准文件: %d 份\n", rep.HandoverFiles, rep.RevokeFiles)
	fmt.Printf("  承诺顺序（落盘序号）: %s（交接=%d 撤销=%d）\n", rep.CommitmentOrder, rep.HandoverSeq, rep.RevokeSeq)
	fmt.Printf("  处理日志顺序: %s\n", rep.LogOrder)
	fmt.Printf("  重启后可见权限: %v\n", rep.Visible)
	fmt.Printf("  可见性: %s\n", rep.View)
	if len(rep.Problems) > 0 {
		for _, p := range rep.Problems {
			fmt.Printf("  [FAIL] %s\n", p)
		}
		return len(rep.Problems)
	}
	fmt.Println("  结果: PASS（原许可 + 每份核准文件逐条核对一致）")
	return 0
}

func reportModel() int {
	states, traces, findings := ExhaustModel(6)
	fmt.Printf("  穷举长度≤6 的交错路径: %d 条，可达状态: %d 个\n", traces, states)
	checked, violations := CheckModelInvariants(6)
	fmt.Printf("  不变量检查状态数: %d\n", checked)
	if len(findings) > 0 {
		for _, f := range findings {
			fmt.Printf("  [FAIL] %v: %s\n", f.Trace, f.Message)
		}
	}
	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Printf("  [FAIL] %s\n", v)
		}
	}
	if len(findings) == 0 && len(violations) == 0 {
		fmt.Println("  结果: PASS（四个状态均合法，承诺只进不退，终态可见性正确）")
		return 0
	}
	return len(findings) + len(violations)
}

func reportBench() int {
	b := RunBench()
	for _, ln := range b.Lines {
		fmt.Printf("  %s\n", ln)
	}
	for _, p := range b.Problems {
		fmt.Printf("  [FAIL] %s\n", p)
	}
	if len(b.Problems) == 0 {
		fmt.Println("  结果: PASS")
		return 0
	}
	return len(b.Problems)
}

// 让文件路径在输出里可读。
var _ = filepath.Base
