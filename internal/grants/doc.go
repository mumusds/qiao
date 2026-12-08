// Package grants 负责 AccessRequest、LocalDecision、EffectiveReceipt、撤回与待发通知的状态机。
//
// 需求：UX-02～07、POL-04、CL-03。约束：收紧先于落盘通知；放宽须读回核实后才签回执。
package grants
