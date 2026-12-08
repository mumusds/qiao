// Package tunnel 是 Nebula 握手、数据帧与会话的适配层。
//
// 需求：REUSE-01、CRY-01、CRY-02。约束：不得改写握手消息、密钥派生或重放规则；复用边界见 docs/upstream。
package tunnel
