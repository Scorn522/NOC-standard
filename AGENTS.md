# Git 提交与分支协作规则

在当前仓库（以及任何已关联 Git 远程的工程）完成代码修改并通过编译或测试验证后：

1. **检查工作区与忽略项**：先查看 `git status`，确认 `.gitignore` 正确排除 `logs/`、`build/` 等运行日志与临时构建产物，不提交无关或临时测试文件。
2. **严守分支边界**：
   - `standard` 分支仅维护纯 Java 普通版代码，不引入 `native/`、`EarlyBridge` 或 DLL 打包配置；
   - `noarg` 分支仅维护无参 DLL 版代码，不引入 `src/standard/`、`NocStandard*` 或重启式入口；
   - 严禁把运行测试用的临时脚本或成品二进制误提交进仓库。
3. **验证后再提交与推送**：确保对应分支的构建或验证通过后，编写清晰的中文或英文 commit message 执行 `git commit`，若已配置 `origin` 远程且权限就绪则执行 `git push`。
4. **跨分支通用修复同步**：当本次修改属于两侧共用的游戏核心逻辑（如 `src/main/java/scorn/noc/`）时，提示或直接通过 `git cherry-pick` 同步到另一条分支（例如 `noarg` / `standard`）并验证构建后再推送，避免两分支修复不同步。
