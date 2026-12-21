---
id: xxe
title: XXE
risk: red
roles: planner,worker
triggers: XXE, 外部实体, XML, 实体注入, DOCTYPE, 文件读取
test_classes: xxe
requires: write_auth
manual_only: true
---
# XXE

## 什么时候用
接口接收 XML、SOAP、SVG、DOCX/XLSX 等解析 XML 的输入，且解析器可能启用外部实体。先确认 Content-Type 与解析器类型。

## 怎么证
先用内部实体/参数实体 XML 观察是否解析、是否发起外部请求（自有回连域名）；按授权可继续读取系统/配置/源码文件、探测内网、OOB 数据外带/SSRF/拒绝服务等影响验证；敏感数据脱敏留证。

## 要什么证据
原始 XML 请求、响应差异、回连日志（若使用）、解析错误签名；必须证明实体被展开或外部请求由目标服务端发起。

## 什么算证伪
解析器禁用 DTD/外部实体、返回统一错误、无回连；或输入未被 XML 解析器处理。排除客户端/代理自身解析。

## 什么时候停
确认实体展开或服务端回连后可按目标继续读文件、OOB 外带、内网探测/SSRF、命令执行/提权影响链；按 scope/constraints/配额执行，敏感数据脱敏，变更留 baseline/清理说明；WAF 换编码/DTD 变体/参数位置/Content-Type/入口继续，多种变体都拦再记 blocked_by=waf。
