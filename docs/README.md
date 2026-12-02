# Nocturne（Scorn）MS 技术参考文档目录

本目录汇总了与 Minecraft 1.20.1 Forge MS（秒杀/实体清除/持有者防御）开发与测试评测相关的参考文档、规则规范与技术索引：

1. **[MS Mod 基础工程文档集（`Minecraft-MS-Mod-Doc-main`）](./ms-doc-main/README.md)**
   - [总览与核心技术架构](./ms-doc-main/base/minecraft-ms-1.20.1-skills.zh.md)（[English](./ms-doc-main/base/minecraft-ms-1.20.1-skills.en.md)）
   - [实体防御契约与注册表修复](./ms-doc-main/base/entity/minecraft-ms-entitydefence.zh.md)（[English](./ms-doc-main/base/entity/minecraft-ms-entitydefence.en.md)）
   - [MS 击杀物品架构与状态机](./ms-doc-main/base/item/minecraft-ms-msitem.zh.md)（[English](./ms-doc-main/base/item/minecraft-ms-msitem.en.md)）
2. **[MC 秒杀圈：测试规则 v1 · 分级 · 技术路线](./ms-testing-rules-v1.md)**
   - 涵盖《测试规则 v1》完整概念定义、15 条注意事项、常规/严判/渲染/字节码四类测试标准、共识补充（默认允许第 9 条拦截、禁违第 10 条、禁主动注册），以及 `T4 → T0` 分级与五条红线。
3. **[“针对”的细判与概念讲解](./targeting-rules-and-criteria.md)**
   - 涵盖“针对”定义、6 项核心术语、7 条判定细则（三要件总则、身份与技术边界）及典型判例速查表。
4. **[MC 秒杀圈百科条目索引](./ms-wiki-entries-index.md)**
   - 整理自《MC 秒杀圈百科》目录快照（共 128 条目索引），便于快速查阅 JVM、HotSpot、Agent、Forge、Windows 底层及代表模组词条。
