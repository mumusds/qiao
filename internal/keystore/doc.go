// Package keystore 负责端点私钥的生成、受保护存储与解锁（硬件或 OS 密钥设施）。
//
// 需求：KEY-01、KEY-02、CRY-03。约束：私钥不出本包；不得写入日志、诊断或备份。
package keystore
