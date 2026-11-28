package main

// audit.go — 重启核对：只使用“原许可文件 + 实际落盘的核准文件”，逐条核对
// 最终可见权限。处理日志不参与核对（只单独报告其顺序，用于说明它不可裁决）。
//
// 流程：
//   1. 新建 Store，从磁盘 Load()（模拟进程重启）；
//   2. 读出原许可文件、commits/*.json、revokes/*.json；
//   3. 对每份文件独立重算摘要，确认与原记录一致（同号异摘要检测）；
//   4. 由文件推导每个组织的可见权限；
//   5. 与 Store 内部快照逐项比对，任何差异即失败。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type AuditReport struct {
	OriginalOK      bool
	OriginalHeader  string
	HandoverFiles   int
	RevokeFiles     int
	HandoverSeq     int64
	RevokeSeq       int64
	CommitmentOrder string
	LogOrder        string
	View            View
	Visible         map[string][]string
	Problems        []string
	DirtyLog        bool // 日志顺序与承诺顺序是否相反（演示其不可裁决）
}

func AuditDir(dir string) (AuditReport, error) {
	var rep AuditReport
	rep.Visible = map[string][]string{}

	// 1. 重启加载。
	st := NewStore(dir, newCrashEnv())
	if err := st.Load(); err != nil {
		return rep, fmt.Errorf("重启加载失败: %w", err)
	}

	// 2. 原许可文件。
	origBytes, ok, err := readMaybe(st.originalPath())
	if err != nil {
		return rep, err
	}
	if !ok {
		rep.Problems = append(rep.Problems, "缺少原许可文件 org-old/perm-old.json")
		return rep, nil
	}
	var orig License
	if err := json.Unmarshal(origBytes, &orig); err != nil {
		return rep, fmt.Errorf("原许可解析失败: %w", err)
	}
	rep.OriginalOK = true
	rep.OriginalHeader = orig.Ref().Header()

	// 3. 逐份核准文件独立复算摘要。
	commitRefs, commitProblems := auditHandoverDir(st, &rep)
	revokeRefs, revokeProblems := auditRevokeDir(st, &rep)
	rep.Problems = append(rep.Problems, commitProblems...)
	rep.Problems = append(rep.Problems, revokeProblems...)

	// 4. 由文件推导可见权限。
	origRef := orig.Ref()
	oldRevoked := false
	for _, r := range revokeRefs {
		if r.same(origRef) {
			oldRevoked = true
		}
	}
	if !oldRevoked {
		rep.Visible[OrgOld] = append(rep.Visible[OrgOld], orig.Perm)
	}
	for _, h := range commitRefs {
		rep.Visible[OrgNew] = append(rep.Visible[OrgNew], h.Perm)
	}
	rep.Visible[OrgOld] = uniqueSorted(rep.Visible[OrgOld])
	rep.Visible[OrgNew] = uniqueSorted(rep.Visible[OrgNew])

	// 5. 与 Store 内部快照比对。
	internal := st.VisiblePerms()
	for _, org := range []string{OrgOld, OrgNew} {
		var internalList []string
		for perm := range internal[org] {
			internalList = append(internalList, perm)
		}
		if !sameStringSet(rep.Visible[org], internalList) {
			rep.Problems = append(rep.Problems,
				fmt.Sprintf("%s 可见权限不一致: 文件推导=%v 内部快照=%v", org, rep.Visible[org], internalList))
		}
	}
	// 可见权限必须来自“被核准的许可正文”，逐条核对权限名。
	for _, h := range commitRefs {
		if h.Perm != PermName {
			rep.Problems = append(rep.Problems,
				fmt.Sprintf("交接核准文件里的权限 %q 不是预期 %q", h.Perm, PermName))
		}
	}

	rep.HandoverFiles = len(commitRefs)
	rep.RevokeFiles = len(revokeRefs)
	rep.HandoverSeq = st.HandoverSeq()
	rep.RevokeSeq = st.RevokeSeq()
	rep.CommitmentOrder = st.CommitmentOrder()
	rep.LogOrder = st.LogOrder()
	rep.View = st.ViewNow()

	// 演示：处理日志顺序与承诺顺序相反时，按日志裁决会得出错误结论。
	rep.DirtyLog = rep.LogOrder != "无日志" && rep.LogOrder != rep.CommitmentOrder &&
		rep.LogOrder != "日志中只有交接" && rep.LogOrder != "日志中只有撤销"
	return rep, nil
}

func auditHandoverDir(st *Store, rep *AuditReport) ([]License, []string) {
	var out []License
	var problems []string
	ents, err := os.ReadDir(st.path("commits"))
	if err != nil {
		return out, nil
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		p := filepath.Join(st.path("commits"), e.Name())
		b, ok, err := readMaybe(p)
		if err != nil || !ok {
			problems = append(problems, fmt.Sprintf("%s 无法读取", e.Name()))
			continue
		}
		var h Handover
		if err := json.Unmarshal(b, &h); err != nil {
			problems = append(problems, fmt.Sprintf("%s 解析失败: %v", e.Name(), err))
			continue
		}
		if h.Hash != h.contentHash() {
			problems = append(problems, fmt.Sprintf("%s 摘要不符（同号异摘要）", e.Name()))
		}
		if filepath.Base(p) != h.CommitID+".json" {
			problems = append(problems, fmt.Sprintf("%s 文件名与编号 %s 不符", e.Name(), h.CommitID))
		}
		out = append(out, h.Grant)
	}
	return out, problems
}

func auditRevokeDir(st *Store, rep *AuditReport) ([]LicenseRef, []string) {
	var refs []LicenseRef
	var problems []string
	ents, err := os.ReadDir(st.path("revokes"))
	if err != nil {
		return refs, nil
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		p := filepath.Join(st.path("revokes"), e.Name())
		b, ok, err := readMaybe(p)
		if err != nil || !ok {
			problems = append(problems, fmt.Sprintf("%s 无法读取", e.Name()))
			continue
		}
		var r Revocation
		if err := json.Unmarshal(b, &r); err != nil {
			problems = append(problems, fmt.Sprintf("%s 解析失败: %v", e.Name(), err))
			continue
		}
		if r.Hash != r.contentHash() {
			problems = append(problems, fmt.Sprintf("%s 摘要不符（同号异摘要）", e.Name()))
		}
		if filepath.Base(p) != r.RevokeID+".json" {
			problems = append(problems, fmt.Sprintf("%s 文件名与编号 %s 不符", e.Name(), r.RevokeID))
		}
		refs = append(refs, r.Target)
	}
	return refs, problems
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func sameStringSet(a, b []string) bool {
	as, bs := uniqueSorted(append([]string(nil), a...)), uniqueSorted(append([]string(nil), b...))
	if len(as) != len(bs) {
		return false
	}
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}
