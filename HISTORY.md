# 变更历史补录说明

本仓库于 2026-12-12 初始化 git，全部历史提交为事后补录（backfill）。

## 补录约定

- 提交按 2026-12-11 的真实开发时间线切分里程碑，`GIT_AUTHOR_DATE` / `GIT_COMMITTER_DATE` 回填各阶段实际完成时间（时区 +08:00）。
- 文件在「首次引入该文件的里程碑」入库。因开发过程未逐版留存中间态，各文件内容为**交付终态快照**；后续仅修改既有文件的里程碑以空提交（`--allow-empty`）记录变更叙事。
- 因此相邻里程碑间的 `git diff` 不代表真实增量，仅里程碑顺序与时间点反映真实演进；逐项变更明细见各提交说明与项目工作日志。
- 构建产物（`build/`、`dist/`、`logs/`、`__pycache__/`、`*.spec`）不入库，交付物 exe 由 `auto_reconnect/build_exe.py` 复现。

## 提交身份

- 提交者：yw <yw@localhost>（仓库级本地配置，可按需 `git config user.name/user.email` 修改）。
- 分支：**仅 `main` 单一分支**，后续开发与提交全部在 `main` 上进行（2026-12-12 用户明确要求，覆盖阿构专家默认的 dev 分支纪律）。
- 2026-12-12 图标 sticky red 修复原在 dev 分支提交（a365f01 / 36c28aa），已快进合并到 main 并删除 dev，历史保持线性无 merge commit。
