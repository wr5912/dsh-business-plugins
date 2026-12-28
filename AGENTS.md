# 业务插件研发

七仓集成时，从本仓启动 Codex 先读 `../../AGENTS.md` 的「研发任务分流」，按控制仓路径读取相应 Skill。

【判断】在 `packages/<分类>/<包名>/` 同步维护源码、公开导出与测试。跨域依赖限于工作区锁批准的平台公开包。业务智能体的 Profile、Preset 与制品选择由业务仓维护。

跨仓替换按[七仓退役治理](https://github.com/wr5912/hep-lab/blob/feat/PLATFORM-quasi-production-20261122/REVIEW.md#架构演进与退役治理)核对消费链、兼容和旧入口。

按[七仓文档原则](https://github.com/wr5912/hep-lab/blob/main/REVIEW.md#文档保留与退役)精简说明。公开接口以包声明和测试为准，只补充依赖限制、交付和恢复条件。按 [README](README.md) 核对包内测试、离线装载和联合来源检查。个人开发在 `<用户名>-dev` 提交变更，PR 或 MR 通过检查后合入 `main`。跨仓改动先签发插件，再更新智能体的依赖锁。
