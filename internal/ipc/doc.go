// Package ipc 实现 qiaod 的本机 Unix 域套接字接口，供 qiaoctl 与托盘共用。
//
// 需求：CL-03、OPS-02、OPS-03。约束：按内核提供的调用者凭据鉴权；不监听网络端口。
package ipc
