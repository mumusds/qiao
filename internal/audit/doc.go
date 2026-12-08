// Package audit 负责流事件、签名批次、本地队列与上报。
//
// 需求：AUD-01～04。约束：使用独立日志签名密钥；禁止记录业务正文与秘密。
package audit
