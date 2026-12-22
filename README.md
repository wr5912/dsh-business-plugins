# manager-workspace/dsh-business-plugins

本仓维护业务域 Cordis 插件和组合包。`@hep-business/release-info` 读取所装载的业务包身份及其标明版本的公开平台依赖。

源码按 `packages/<分类>/<包名>/` 组织。发布使用冻结 Git 提交和工作区批准的制品摘要，包内 `files` 决定运行制品内容。

安全运营共用包和两个语音包的 `pnpm pack` 在各自的 `dist/` 生成发布目录。归档的公开运行入口使用构建出的 JavaScript，业务 Harness 通过包内文件摘要核对其所用的源码资产。发布检查应将归档离线安装进 `node_modules`，再通过包的公开入口验证装载。

业务包通过已发布的精确 peer 版本消费平台公共包。将对应平台归档装入隔离验收环境后运行 `pnpm test`。
