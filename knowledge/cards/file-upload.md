---
id: file-upload
title: 文件上传
risk: red
roles: planner,worker
triggers: 文件上传, upload, webshell, 扩展名, Content-Type, 图片马
test_classes: file-upload
requires: write_auth
manual_only: true
---
# 文件上传

## 什么时候用
上传接口接受用户文件，且扩展名、Content-Type、文件头、存储路径或访问权限可能校验不严。先审校验逻辑与存储位置，不传 webshell。

## 怎么证
只做判据：上传无害测试文件（txt/png marker），观察服务端返回的存储路径、访问 URL、Content-Type 与是否可执行；用不同扩展名/双扩展名做对照，但不包含可执行代码。

## 要什么证据
上传请求、响应中的路径/URL、访问测试文件的响应头与内容、校验逻辑差异；必须证明“文件被存储且可按脚本执行”才升级，不能只看上传成功。

## 什么算证伪
扩展名/类型/文件头白名单生效、存储目录不可执行、访问需鉴权且返回统一错误；上传的测试文件被重命名/隔离。

## 什么时候停
确认校验差异或可访问存储后可继续验证 webshell/可执行文件、覆盖/删除/读取他人文件、路径穿越与命令执行影响链；按 scope/constraints/配额执行，优先可控对象，变更留 baseline/清理说明，敏感数据脱敏；WAF 换编码/参数/文件名/Content-Type/入口继续，多种变体都拦再记 blocked_by=waf。
