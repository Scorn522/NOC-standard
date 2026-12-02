# Git 提交与分支协作规则

在当前仓库（以及任何已关联 Git 远程的工程）完成代码修改并通过编译或测试验证后：

1. **检查工作区与忽略项**：先查看 `git status`，确认 `.gitignore` 正确排除 `logs/`、`build/` 等运行日志与临时构建产物，不提交无关或临时测试文件。
2. **严守分支边界**：
   - `standard` 分支仅维护纯 Java 普通版代码，不引入 `native/`、`EarlyBridge` 或 DLL 打包配置；
   - `noarg` 分支仅维护无参 DLL 版代码，不引入 `src/standard/`、`NocStandard*` 或重启式入口；
   - 严禁把运行测试用的临时脚本或成品二进制误提交进仓库。
3. **验证后再提交与推送**：确保对应分支的构建或验证通过后，编写清晰的中文或英文 commit message 执行 `git commit`，若已配置 `origin` 远程且权限就绪则执行 `git push`。
4. **跨分支通用修复同步**：当本次修改属于两侧共用的游戏核心逻辑（如 `src/main/java/scorn/noc/`）时，提示或直接通过 `git cherry-pick` 同步到另一条分支（例如 `noarg` / `standard`）并验证构建后再推送，避免两分支修复不同步。

# Nocturne (`noc`) 开发文档与平台规范

在设计、修改、评审或规划任何 `noc` 功能与对抗策略前：

1. **先读参考文档**：先浏览 [D:\桌面\Scorn\docs\README.md](file:///D:/桌面/Scorn/docs/README.md)（或仓库内 `docs/README.md`）索引，按需查阅：
   - `ms-testing-rules-v1.md`（T4→T0 分级、实测原则与环境禁令）；
   - `targeting-rules-and-criteria.md`（“针对”判定三要件与通用机制边界）；
   - `ms-doc-main/`（Minecraft 1.20.1 实体防御契约、MS 击杀架构与工程规范）及 `ms-wiki-entries-index.md`。
2. **仅面向 Windows x64 单平台**：目标运行环境固定为 **64 位 Windows（Windows 10+）+ HMCL/PCL2 启动器 + Minecraft 1.20.1 Forge (JDK 17)**。不规划、不建议也不要补充 Linux 或其他非 Windows 平台的原生适配；`noarg` 严格保持无启动参数路线（不依赖启动前外部程序抢跑或改启动参数）。
3. **遵守测试合规红线**：仅基于通用运行时行为与状态做攻防，禁止硬编码特定对手唯一身份标识或等效指纹（反“针对”）；禁止拦截 `/forge entity list` 等官方观测输出，禁止以纯渲染伪造实体或死亡界面。
