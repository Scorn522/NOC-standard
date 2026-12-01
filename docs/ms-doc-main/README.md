# Minecraft MS Mod 文档库

面向 Minecraft Java Edition 1.20.1 Forge 的 MS（秒杀）、实体清除与实体防御设计文档集。内容聚焦可验证的实体状态转换、服务端权威执行、客户端一致性、字节码转换边界，以及可选的 JNI/JVMTI Native 桥接。

本仓库是**设计与实现参考文档**，不包含可直接编译、安装或运行的 Mod 工程、Gradle Wrapper、Native 工程或发布产物。文中的类名、物品 ID、状态键、注入点和构建命令均应结合自己的项目、映射和目标 Forge 版本实现与验证。

## 适用环境

| 项目 | 目标 |
| --- | --- |
| Minecraft | Java Edition 1.20.1 |
| Mod Loader | Forge 47.x |
| Java | Java 17 |
| Native 扩展 | 可选；文档以 Windows x64 为参考 |

不要混用 Fabric、Paper、Spigot、其他 Minecraft 版本或不同映射下的 API 与实体生命周期假设。NeoForge 1.21.x 开发可将部分内容作为思路参考，但必须按对应版本重新确认 API、映射、加载顺序和内部实现。

## 文档导航

| 文档 | 内容 | 中文 | English |
| --- | --- | --- | --- |
| 总览 | MS 的能力边界、普通死亡与运行时清除、范围选取、分层防御、转换器与 Native/JVMTI 桥接。 | [阅读](base/minecraft-ms-1.20.1-skills.zh.md) | [Read](base/minecraft-ms-1.20.1-skills.en.md) |
| MS 击杀物品 | 物品入口、动作上下文、目标策略、服务端队列、客户端表现和验证矩阵。 | [阅读](base/item/minecraft-ms-msitem.zh.md) | [Read](base/item/minecraft-ms-msitem.en.md) |
| 实体防御 | 规范实例、对象状态防御、服务端与客户端注册表修复、查询兜底、追踪和渲染。 | [阅读](base/entity/minecraft-ms-entitydefence.zh.md) | [Read](base/entity/minecraft-ms-entitydefence.en.md) |

## 推荐阅读顺序

1. 阅读[总览](base/minecraft-ms-1.20.1-skills.zh.md)，先定义目标范围、状态和服务端/客户端职责。
2. 需要实现武器或主动技能时，阅读[MS 击杀物品](base/item/minecraft-ms-msitem.zh.md)，建立统一动作调度器和目标策略。
3. 需要维持受保护自定义实体时，阅读[实体防御](base/entity/minecraft-ms-entitydefence.zh.md)，完成实体状态与注册表成员关系的双层防御。
4. 仅在 Forge 事件和公开 API 无法满足已验证需求时，采用最小范围的 Mixin、转换器或 Native/JVMTI 能力。

## 核心原则

- 将能力建模为明确的状态转换，例如 `NORMAL_DEATH`、`ERASED`、`PROTECTED` 与 `IGNORE`，避免仅依赖提高伤害值。
- 让逻辑服务器独占目标选取、世界状态、战利品与最终结算；客户端只负责输入、展示和一致性补偿。
- 目标扫描使用稳定快照，并在逻辑服务器队列中执行前重新验证；不要在遍历实体集合时直接修改集合。
- 使用维度、UUID 和运行时实体 ID 等稳定身份管理状态，不以 Java 对象引用作为长期身份。
- 将目标分类、结果选择和防御判定集中到策略服务，避免在物品回调、事件和注入中复制分支。
- 将正常死亡与运行时清除视为不同流程；涉及清除或防御时，分别验证查询、tick、追踪、客户端存储和渲染路径。
- 对字节码改写保持精确、可审计且可回退：记录目标、JVM descriptor、逻辑侧、顺序、失败策略与测试结果。

## 验证要求

修改实体状态、注册表、追踪、网络同步或 Native 层后，至少应验证：

- 单人游戏与有多个客户端的专用服务器；
- 普通生物、受保护对象、玩家、Boss、多部位实体、掉落物和跨维度场景；
- 重连、区块卸载与重载、重复触发、目标已死亡或已卸载等边界情况；
- 开发环境与打包环境中的映射、转换器加载顺序和已加载类处理；
- Native 模块的 Java 17、Windows x64、依赖 DLL、资源打包和超时/错误处理。

各文档提供了更细的实现顺序、验证矩阵与故障定位表。仓库未提供统一构建脚本，因此应使用目标项目现有的 Gradle、CMake 和测试任务。

## 使用边界

请仅在拥有明确授权的项目、世界和服务器中开发、测试与部署。不要通过修改他人文件、针对特定第三方实现或破坏他人 Mod 的方式实现功能；所有版本敏感的内部访问、Mixin、反射、转换器和 Native 代码都应限定范围并保留故障日志与回退策略。

## 许可证

本仓库采用 [Apache License 2.0](LICENSE)。
