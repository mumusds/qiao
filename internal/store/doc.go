// Package store 封装各角色本地 SQLite 状态库、事务与幂等写入。
//
// 需求：GW-05、POL-04、AUD-03。约束：安全决定与普通审计批次使用独立配额。
package store
