package main

// model.go — 小状态模型，穷举短交错。
//
// 抽象掉文件与锁，只保留两个布尔承诺及“中途失败”：
//   H = 交接提交是否已成为承诺
//   R = 撤销是否已成为承诺
// 每个写入都是“先尝试、后落盘”的两段式：
//   attemptH / attemptR : 在落盘前崩溃 —— 不留任何持久痕迹（no-op）；
//   commitH  / commitR  : 落盘成功 —— 相应的承诺单向置 1（幂等）；
//   restart             : 从盘上恢复（承诺只进不退）。
//
// 从 (0,0) 出发枚举长度 ≤ maxLen 的所有交错，断言：
//   * 可达状态只有 (0,0)、(1,0)、(0,1)、(1,1)；
//   * 可见性 old=!R、new=H；
//   * 落盘尝试失败不改变任何已成立承诺；
//   * 任何重启都不能把承诺从 1 变回 0；
//   * 两承诺都成立后终态恒为 old=false,new=true，与先后无关。

import "fmt"

type ModelState struct {
	H, R bool
}

func (m ModelState) key() string { return fmt.Sprintf("H=%t,R=%t", m.H, m.R) }

func (m ModelState) view() View {
	return View{OldVisible: !m.R, NewVisible: m.H}
}

type ModelOp string

const (
	OpAttemptH ModelOp = "attemptH-crash"
	OpAttemptR ModelOp = "attemptR-crash"
	OpCommitH  ModelOp = "commitH"
	OpCommitR  ModelOp = "commitR"
	OpRestart  ModelOp = "restart"
)

var modelOps = []ModelOp{OpAttemptH, OpAttemptR, OpCommitH, OpCommitR, OpRestart}

// applyModel 返回新状态。attempt* 为 no-op（模拟落盘前崩溃）。
func applyModel(m ModelState, op ModelOp) ModelState {
	switch op {
	case OpCommitH:
		m.H = true
	case OpCommitR:
		m.R = true
	case OpRestart:
		// 承诺已持久化：restart 是恒等映射。
	case OpAttemptH, OpAttemptR:
		// 落盘前崩溃：没有持久化效果。
	}
	return m
}

type ModelFinding struct {
	Trace   []ModelOp
	State   ModelState
	Message string
}

// ExhaustModel 穷举长度 ≤ maxLen 的所有交错，返回可达状态数、路径总数与违规。
func ExhaustModel(maxLen int) (distinctStates, traces int, findings []ModelFinding) {
	type visit struct {
		trace []ModelOp
		m     ModelState
	}
	seen := map[string]bool{}
	stack := []visit{{nil, ModelState{}}}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		traces++
		k := v.m.key()
		if !seen[k] {
			seen[k] = true
			distinctStates++
			if msg := illegalView(v.m); msg != "" {
				findings = append(findings, ModelFinding{Trace: v.trace, State: v.m, Message: msg})
			}
		}
		if len(v.trace) >= maxLen {
			continue
		}
		for _, op := range modelOps {
			next := applyModel(v.m, op)
			// 任一承诺不能回退。
			if (v.m.H && !next.H) || (v.m.R && !next.R) {
				findings = append(findings, ModelFinding{
					Trace: append(cloneTrace(v.trace), op), State: next, Message: "承诺回退",
				})
			}
			stack = append(stack, visit{append(cloneTrace(v.trace), op), next})
		}
	}
	return distinctStates, traces, findings
}

// illegalView 校验可见性与状态的对应关系。
func illegalView(m ModelState) string {
	v := m.view()
	switch {
	case !m.H && !m.R:
		if !v.OldVisible || v.NewVisible {
			return "在 (0,0) 可见性错误"
		}
	case m.H && !m.R:
		if !v.OldVisible || !v.NewVisible {
			return "在 (1,0) 可见性错误"
		}
	case !m.H && m.R:
		if v.OldVisible || v.NewVisible {
			return "在 (0,1) 可见性错误"
		}
	case m.H && m.R:
		if v.OldVisible || !v.NewVisible {
			return "在 (1,1) 可见性错误"
		}
	}
	return ""
}

// CheckModelInvariants 逐状态核对，返回检查过的状态数与违规列表。
func CheckModelInvariants(maxLen int) (checked int, violations []string) {
	_, _, findings := ExhaustModel(maxLen)
	// 可达状态只有 4 个，逐一手工核对。
	for h := 0; h < 2; h++ {
		for r := 0; r < 2; r++ {
			checked++
			m := ModelState{H: h == 1, R: r == 1}
			if msg := illegalView(m); msg != "" {
				violations = append(violations, msg)
			}
		}
	}
	for _, f := range findings {
		violations = append(violations, fmt.Sprintf("%v: %s", f.Trace, f.Message))
	}
	return checked, violations
}

func cloneTrace(t []ModelOp) []ModelOp {
	out := make([]ModelOp, len(t))
	copy(out, t)
	return out
}
