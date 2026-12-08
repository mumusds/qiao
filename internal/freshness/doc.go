// Package freshness 负责短期状态证明的签发（签名器侧）与校验（端点侧）。
//
// 需求：POL-05、POL-07。约束：证明必须与策略、成员、撤销内容摘要整组匹配；拒绝版本回退。
package freshness
