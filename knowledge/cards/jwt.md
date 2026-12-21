---
id: jwt
title: JWT / OIDC
risk: green
roles: planner,worker
triggers: JWT, token, OIDC, 签名, alg none, 算法混淆, kid
test_classes: jwt
requires: verifier
manual_only: true
---
# JWT / OIDC

## 什么时候用
接口使用 JWT 作为会话或服务间凭据，怀疑签名校验、算法选择、kid 处理或 claims 信任存在缺陷。优先离线分析 token 结构，不调用业务写接口。

## 怎么证
离线解码 header/payload，确认 alg、kid、iss、aud、exp、nbf 和自定义 claims；在本地用测试密钥验证签名校验是否被正确执行。只对自有测试 token 做算法替换/claim 修改，观察验签端点是否接受。

## 要什么证据
原始 token、解码后的 header/payload、验签端点的请求/响应、测试密钥或公钥来源；必须证明“修改后仍被接受”，不能只凭 alg=none 的静态猜测。

## 什么算证伪
服务端固定算法与密钥、校验 iss/aud/exp、kid 白名单且拒绝未知密钥；修改后的 token 返回 401。排除 token 缓存和旧会话。

## 什么时候停
确认一个验签缺陷后可继续按授权验证伪造他人身份/提权、跨租户访问、调用高权限业务接口与横向影响链；优先授权测试账号与自有对象，敏感数据脱敏留证；WAF 换编码/头/参数/入口继续，多种变体都拦再记 blocked_by=waf。
