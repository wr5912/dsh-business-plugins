# dsh-business-plugins

七仓集成时位于 `hep-lab/manager-workspace/dsh-business-plugins/`。共用业务包 `@hep-business/*` 的源码、声明与测试位于 `packages/<分类>/<包名>/`。同级 [business-agents](https://github.com/wr5912/business-agents/blob/feat/PLATFORM-quasi-production-20261122/contract/plugin-contract.v1.md) 在各自的 Harness 选择发布制品并固定摘要。

- `@hep-business/release-info` 读取业务包身份。按其 `peerDependencies` 的精确版本安装获准的 `@hep-platform/release-info` 归档，再在仓根运行 `pnpm test`。
- 安全运营共用包和语音相关包在 `pnpm pack` 时通过 [pack-runtime.mjs](pack-runtime.mjs) 准备 `dist/`。在对应包目录执行 `pnpm pack --pack-destination <工作区分配的绝对暂存路径>`，离线安装归档并按公开导出验证装载。

集成检查在控制仓加载 `source ./tools/hep-env.sh --inherit` 后执行 `./tools/hep-lab check --id C-EXT-01`。目录和包来源用 `workspace verify --fast` 核对。发布归档的摘要和原生装载按包交付验证。

PR 的 `verify / build` 使用 [`.github/platform-plugin-release.json`](.github/platform-plugin-release.json) 指定的正式平台插件批次，核对归档、安装和公开导出。工作流 `Business plugins` 提供签发入口，由 [控制仓插件签发合同](https://github.com/wr5912/hep-lab/blob/feat/PLATFORM-quasi-production-20261122/README.md#插件签发) 规定审批和归档要求。
