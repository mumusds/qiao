//go:build !qiaofault

package main

// faultPoint 在正式构建里什么也不做。实验网用 -tags qiaofault 构建的 qiaod 会在指定的点上自杀（见 fault_lab.go）。
func faultPoint(string) {}

const faultBuild = false
