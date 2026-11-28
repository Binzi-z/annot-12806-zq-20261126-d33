package main

// atom.go — 原子文件写入与进程内崩溃注入。
//
// 磁盘约定与真实文件系统一致：
//   1. rename 是原子替换：目标要么是旧内容、要么是完整新内容；
//   2. rename 返回成功即代表新内容已持久化，崩溃也不会回退；
//   3. 进程崩溃丢失所有内存状态，正在执行的函数被直接截断；
//   4. 已落盘的文件不会因崩溃损坏。
//
// 因此“文件是否已经原子落盘”是唯一能裁决先后的事实。处理日志在处理完成
// 之后才追加，且从不参与裁决，只作为证据被核对。

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

type boom struct{ At string }

// crashEnv 由两个工作线程共享。按“语义栅栏名”注入崩溃，而不是按调用
// 次数：两个线程交错时，注入点仍然确定。
type crashEnv struct {
	at    string // 空串表示不注入
	times int
	hit   int
	marks atomic.Int64
}

func newCrashEnv() *crashEnv { return &crashEnv{} }

func (c *crashEnv) reset() {
	c.at = ""
	c.times = 0
	c.hit = 0
	c.marks.Store(0)
}

func (c *crashEnv) arm(name string, times int) {
	c.at = name
	c.times = times
	c.hit = 0
}

func (c *crashEnv) disarm() {
	c.at = ""
	c.times = 0
	c.hit = 0
}

// mark 是一个落盘栅栏：返回时表示该边界对应的持久化已经完成。
func (c *crashEnv) mark(name string) {
	c.marks.Add(1)
	if c.at == "" || c.at != name {
		return
	}
	if c.hit < c.times {
		c.hit++
		panic(boom{At: name})
	}
}

// runCatching 执行 f，并把注入的崩溃折叠成 crashed=true；其他 panic 继续抛。
func (c *crashEnv) runCatching(f func()) (crashed bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(boom); ok {
				c.hit = c.times // 本次注入已触发，清掉悬挂点
				crashed = true
				return
			}
			panic(r)
		}
	}()
	f()
	return false
}

// atomicWriteFile 临时文件 + fsync + 原子 rename。
func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp-%d", path, tmpSeq.Add(1))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

var tmpSeq atomic.Int64

func readMaybe(path string) ([]byte, bool, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		return b, true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return nil, false, err
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

func lines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			if i > start {
				out = append(out, b[start:i])
			}
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

func trimSpace(s string) string { return strings.TrimSpace(s) }
