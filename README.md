# dsh-business-plugins

七仓集成时位于 `hep-lab/manager-workspace/dsh-business-plugins/`。共用业务包 `@hep-business/*` 的源码、声明与测试位于 `packages/<分类>/<包名>/`。同级 [business-agents](https://github.com/wr5912/business-agents/blob/feat/PLATFORM-quasi-production-20261122/contract/plugin-contract.v1.md) 在各自的 Harness 选择发布制品并固定摘要。

- `@hep-business/release-info` 读取业务包身份。按其 `peerDependencies` 的精确版本安装获准的 `@hep-platform/release-info` 归档，再在仓根运行 `pnpm test`。
- 安全运营共用包和语音相关包在 `pnpm pack` 时通过 [pack-runtime.mjs](pack-runtime.mjs) 准备 `dist/`。在对应包目录执行 `pnpm pack --pack-destination <已分配的.tmp子目录>`，离线安装归档并按公开导出验证装载。

七仓集成时，先在控制仓执行 `source ./tools/hep-env.sh --inherit`，再运行 `./tools/hep-lab check --id C-EXT-01`。按[仓库审查原则](https://github.com/wr5912/hep-lab/blob/feat/PLATFORM-quasi-production-20261122/REVIEW.md)核对锁定提交、平台公开依赖和消费方制品。
