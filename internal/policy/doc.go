// Package policy 负责策略快照验证、版本高水位与六项判定（POL-01）。
//
// 需求：POL-01～03、POL-06。约束：默认拒绝；纯判定逻辑不做网络或内核操作。
package policy
