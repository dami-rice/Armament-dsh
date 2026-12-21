---
id: request-smuggling
title: HTTP 请求走私
risk: red
roles: planner,worker
triggers: 请求走私, smuggling, CL.TE, TE.CL, H2, 去同步
test_classes: request-smuggling
requires: verifier
manual_only: true
---
# HTTP 请求走私

## 什么时候用
链路中存在前后端 HTTP 解析差异（CL/TE、H2 降级、代理复用连接），且怀疑请求边界被错误解释。该打法会影响同连接其他用户，默认只做判据。

## 怎么证
只做判据：在隔离环境用自有测试端点观察解析差异（超时、400/408、响应错位），不向共享生产连接注入、不污染连接池、不触发去同步。

## 要什么证据
前端/后端解析行为的对照记录、隔离环境请求序列、连接复用证据；不能把单次超时或 400 当走私。

## 什么算证伪
前后端对 CL/TE 处理一致、代理拒绝歧义头、连接不复用；差异可由 WAF/限流解释。排除网络抖动。

## 什么时候停
确认解析差异后可继续按授权验证实际走私利用、缓存投毒/请求劫持、绕过访问控制与横向影响；优先隔离/测试环境，真实环境按 scope/constraints 并留证据，避免影响无关真实用户；WAF/前端规范化换编码/分块/头/管道变体继续，多种变体都拦再记 blocked_by=waf。
