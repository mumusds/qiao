#!/bin/bash
# strace 的输出经管道进来（只有 @system-service 以外的系统调用）：原始行留前 500 行，系统调用名去重写到 $1
tee -p >(head -500 >"$1.lines") | grep -aoE '^[0-9]+ +[a-z_0-9]+\(' | sed -E 's/^[0-9]+ +//; s/\($//' | sort -u >"$1"
touch "$1.done"
