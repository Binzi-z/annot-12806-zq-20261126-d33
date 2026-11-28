package main

// bench.go — 六万条不同租户的凭证，一次换代的增量访问量 vs 全量扫描。
//
// 场景：一份按租户分片的凭证表，每条凭证把租户绑定到当前身份代
// (generation)。一次“换代”把某一批租户推进到下一代。我们比较：
//   * 增量：只访问需要换代的租户；
//   * 全量：扫描全部 60000 条凭证。
// 报告两者的访问条数、比例，以及增量改写后的正确性（只改目标租户、
// 其它租户保持原代、每条凭证摘要可复核）。

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const tenantCount = 60000

type Credential struct {
	Tenant string `json:"tenant"`
	Gen    int    `json:"gen"`
	Digest string `json:"digest"`
}

func (c Credential) seal() Credential {
	c.Digest = hashHex([]byte(fmt.Sprintf("%s|%d", c.Tenant, c.Gen)))[:16]
	return c
}

type BenchResult struct {
	Tenants        int
	RotatedTenants int
	FullAccesses   int
	IncrAccesses   int
	FullDuration   time.Duration
	IncrDuration   time.Duration
	ChecksumOK     bool
	OnlyTargetOK   bool
	Lines          []string
	Problems       []string
}

func fingerprintCreds(creds []Credential) string {
	var b strings.Builder
	for _, c := range creds {
		b.WriteString(c.Tenant)
		b.WriteByte('=')
		b.WriteString(fmt.Sprint(c.Gen))
		b.WriteByte(';')
	}
	return hashHex([]byte(b.String()))[:16]
}

// RunBench 生成 tenantCount 条凭证，挑选约 1/8 的租户换代。
func RunBench() BenchResult {
	var res BenchResult
	res.Tenants = tenantCount

	// 确定性生成：租户名 + 初始代 1。
	creds := make([]Credential, tenantCount)
	for i := range creds {
		creds[i] = Credential{Tenant: fmt.Sprintf("tenant-%05d", i), Gen: 1}.seal()
	}
	// 目标：每 8 个租户推进 1 个，约 7500 条。索引由换代计划本身给出
	// （生产中以“待换代的租户清单/分片索引”形式存在），增量路径不扫描全表。
	target := map[string]bool{}
	idx := make([]int, 0, tenantCount/8+1)
	for i := 0; i < tenantCount; i += 8 {
		target[creds[i].Tenant] = true
		idx = append(idx, i)
	}
	res.RotatedTenants = len(target)

	// 全量：从头扫描并改写所有凭证（读全部，只有目标被改写）。
	fullStart := time.Now()
	fullCopy := append([]Credential(nil), creds...)
	fullAccess := 0
	for i := range fullCopy {
		fullAccess++ // 读一条
		if target[fullCopy[i].Tenant] {
			fullCopy[i].Gen++
			fullCopy[i] = fullCopy[i].seal()
			fullAccess++ // 写一条
		}
	}
	res.FullDuration = time.Since(fullStart)
	res.FullAccesses = fullAccess

	// 增量：只按换代计划里的索引定位目标租户（读一次、写一次），不碰其它行。
	incrStart := time.Now()
	incrCopy := append([]Credential(nil), creds...)
	sort.Ints(idx)
	res.IncrAccesses = len(idx) * 2
	for _, i := range idx {
		incrCopy[i].Gen++
		incrCopy[i] = incrCopy[i].seal()
	}
	res.IncrDuration = time.Since(incrStart)

	// 正确性：增量结果与全量结果逐条一致。
	sameResults := true
	for i := range fullCopy {
		if fullCopy[i].Tenant != incrCopy[i].Tenant ||
			fullCopy[i].Gen != incrCopy[i].Gen ||
			fullCopy[i].Digest != incrCopy[i].Digest {
			sameResults = false
			break
		}
	}
	res.ChecksumOK = sameResults && fingerprintCreds(fullCopy) == fingerprintCreds(incrCopy)

	// 只改目标：所有非目标租户仍是代 1，所有目标租户变为代 2。
	onlyTarget := true
	for i := range incrCopy {
		want := 1
		if target[incrCopy[i].Tenant] {
			want = 2
		}
		if incrCopy[i].Gen != want {
			onlyTarget = false
			res.Problems = append(res.Problems,
				fmt.Sprintf("%s 代=%d 期望=%d", incrCopy[i].Tenant, incrCopy[i].Gen, want))
			if len(res.Problems) > 5 {
				break
			}
		}
		if incrCopy[i].Digest != incrCopy[i].seal().Digest {
			onlyTarget = false
			res.Problems = append(res.Problems,
				fmt.Sprintf("%s 摘要不可复核", incrCopy[i].Tenant))
		}
	}
	res.OnlyTargetOK = onlyTarget

	ratio := 0.0
	if res.FullAccesses > 0 {
		ratio = float64(res.IncrAccesses) / float64(res.FullAccesses) * 100
	}
	res.Lines = append(res.Lines,
		fmt.Sprintf("凭证总数: %d", res.Tenants),
		fmt.Sprintf("需换代租户: %d", res.RotatedTenants),
		fmt.Sprintf("全量访问量（读+写）: %d 条，耗时 %s", res.FullAccesses, res.FullDuration.Round(time.Microsecond)),
		fmt.Sprintf("增量访问量（读+写）: %d 条，耗时 %s", res.IncrAccesses, res.IncrDuration.Round(time.Microsecond)),
		fmt.Sprintf("增量/全量: %.2f%%（省去 %.2f%% 的访问）", ratio, 100-ratio),
		fmt.Sprintf("增量与全量结果逐条一致: %t", res.ChecksumOK),
		fmt.Sprintf("只改目标租户、其它保持原代、摘要可复核: %t", res.OnlyTargetOK),
	)
	if !res.ChecksumOK {
		res.Problems = append(res.Problems, "增量与全量结果不一致")
	}
	return res
}
