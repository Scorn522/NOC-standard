---
name: minecraft-forge-1201-instant-kill-native
description: Build, extend, and debug Minecraft Java Edition 1.20.1 Forge instant-kill or entity-erasure mods on Java 17. Use for custom weapons and active skills, cone or area targeting, protected-entity defense, Forge events, client/server entity consistency, custom bytecode transformers, JVMTI/JNI native bridges, class retransformation, and Windows x64 native packaging.
---

# Minecraft Forge 1.20.1 Instant-Kill Mod 我的世界标准秒杀模组

实现 Forge 1.20.1 的秒杀 Mod 时，把“秒杀”理解为一条可配置的实体状态转换链，而不是单次把伤害数值改大。按功能选择普通死亡、强制清除或两者混合；把防御实现为多层拦截与状态修复；把 Native/JVMTI 限制为支撑已加载类改写和 JVM 级能力的窄桥接层。

本文面向 Java 17、Minecraft 1.20.1、Forge 47.x。不要混入 Fabric、Paper、Spigot 或其他 Minecraft 版本的 API、映射名和生命周期假设。

如果你是面向 NeoForge 且 Minecraft 版本为 1.21.x 的开发者，该文档能给你一些参考

## 秒杀是什么

我的世界秒杀——后面简称MS，它也自成一个圈子，是Minecraft一个较为小众的圈子。

每个人对秒杀的定义是不同的，比如有些人的看法是：
- 小学生过家家
- 外挂
- 病毒制造者
- 圈钱
- 恶俗/开户
- 针对

但事实真是如此吗？六年前，也许还真是这样，那时或许随便一个人都能写个“秒杀”模组，使用setHealth、isDead等等操作。

但现在如果想进入，那恐怕不够格了。

现在想写一个至少t1的神器，你得：
1. 熟悉JDK，包括但不限于内存布局、API
2. 熟悉字节码操作
3. 熟悉各种底层实现
4. 熟悉WindowsAPI
5. 熟悉C++/Rust/asm(汇编)

熟悉这些后，你得将他们都完整的编写进你的秒杀Mod，保护你Mod和Minecraft的字节码不会被别人修改、拦截并修改别人的秒杀Mod字节码

如果你成功完成这些并想尝试T0的范畴，你得先理解：

1. 脱离JDK并定义一个JDK的类
2. 纯Java Hook你的Native函数
3. 纯Java 杀死你的JVMTI

等等内容，然后再完美击毙一个T0神器即可。完美击败的标准是：

1. 血量显示全部为0，包括但不限于data health、gethealth、后台数据显示
2. 显示死亡界面，且不会闪烁、缺内容
3. Gui里的血量显示为0

然后，再击败t0神器中附带的实体，标准是
1. say @e 中没有
2. forge entity list 中消失
3. F3 中的 E 中消失

目前，能给你介绍一些由我/或别人开源的，较为简单的秒杀技术： 
- All Return：中文叫全返回，指给别人覆写的方法清空方法体并返回成父类的值，对于void方法则直接清空随后super.xxx();
- Field Backtrack：字段回溯，记录所有的字段的值，并在触发时进行回溯。高级的字段回溯能直接回溯内存的值
- JNCT/JLTN：不用Native的Native

目前秒杀有些规定，可以简单为你讲述以下：
1. 不能修改文件，包括依赖文件、Mod文件
2. 不能针对，包括直接用反射、MethodHandler、VarHandler或直接使用对方的类
3. 不能删对方Mod文件

如果这些你都违反，那就不算个秒杀Mod，只会给你当成一条蛆，一个乐子，低技术力

## 先确定能力边界

为每个攻击能力明确以下规则，再写 Item、事件或注入代码：

| 维度 | 必须明确的规则                                       |
|----|-----------------------------------------------|
| 触发 | 普通左键、`hurtEnemy`、蓄力释放、挥动、按键包、命令或定时技能。         |
| 目标 | 是否排除玩家、施法者、已清除实体、受保护实体、掉落物、盔甲架、宠物、Boss、多部位实体。 |
| 范围 | 单体、球形、扇形、射线或全维度；给出半径、角度、长度和上限。                |
| 结果 | 正常死亡、直接清除、仅客户端视觉清除、保留掉落、复制掉落、禁止重生。            |
| 防御 | 谁可进入受保护状态，状态由持有物品、实体标签、白名单、持久化名单还是能力模块决定。     |
| 同步 | 服务器、客户端各自需要做什么；是否需要显式网络包、追踪回调处理或重载区补偿。        |
| 开关 | 将高风险行为置于模块/配置开关后，并给出默认目标范围与掉落策略。              |

不要把“玩家不可杀”和“任意实体不可杀”混为同一个条件。玩家、普通生物、物品实体和多部位 Boss 的清理与恢复路径不同。

## 总体架构

采用下面的职责分层。名称可以自行调整，但不要把这些责任混在一个 Item 回调中。

```text
Item / Key / Forge Event
        |
        v
Target selector -> target policy -> kill/defense state service
        |                                 |
        |                                 +-> Forge event cancellation
        |                                 +-> entity/living/data/callback hooks
        v
logical server queue -> death or erase executor -> client consistency
        |
        v
Class transformer -> JNA/JNI bridge -> JVMTI retransform/redefine
```

维护至少两类互斥状态：

| 状态          | 语义                     | 主要效果                                               |
|-------------|------------------------|----------------------------------------------------|
| `PROTECTED` | 实体必须留在世界且持续可用。         | 取消伤害/死亡/移除，修复生命和同步数据，保留追踪与 ticking。                |
| `ERASED`    | 实体必须从逻辑、追踪、渲染和后续查询中消失。 | 停止 tick/追踪，标记 removed/invisible/dead，清理实体索引和多部位引用。 |

用 UUID 或实体 ID 加维度作为状态键，并在实体卸载、维度切换、世界关闭时清理过期条目。不要只依赖 Java 对象引用长期保存状态。

## 秒杀的三种执行模式

### 1. 标准死亡

对需要保留 Minecraft 生态行为的目标，走 `LivingEntity.hurt`、`kill` 或实体自身公开死亡 API：

- 使用来源清楚的 `DamageSource`，以便兼容战利品、统计、进度、死亡事件和归因。
- 让 Forge 的 `LivingAttackEvent`、`LivingHurtEvent`、`LivingDeathEvent` 保持可观察和可取消。
- 不要在同一目标上同时手动掉落战利品和触发正常死亡，否则会重复掉落。
- 对凋灵、末影龙、模组 Boss 和多部位实体单独测试奖励、阶段和部位注册表。

将该模式用于“伤害再高也应该视为战斗”的能力。

### 2. 实体清除

当设计目标是“从当前世界运行态中抹除实体”而非普通死亡时，使用清除链。它是高耦合机制，必须有独立开关、目标过滤与故障日志。

按以下顺序执行：

1. 选择并复制稳定的目标快照；不要在实体集合迭代期间修改该集合。
2. 过滤 `Player`、受保护实体、无效实体和不允许的 `ItemEntity`。
3. 在逻辑服务器线程将目标放入串行队列。
4. 根据策略在清除前生成额外掉落、播放死亡音效或记录审计信息。
5. 先将实体标为 `ERASED`，使后续注入立即返回一致状态。
6. 调用实体移除生命周期，并停止其被玩家追踪。
7. 清理服务器实体管理器中的可见查询、按 ID/UUID 索引、tick 列表、ChunkMap 追踪记录和 section 存储。
8. 清理客户端实体存储、渲染实体集合、客户端 tick 列表和部位实体表。
9. 对多部位实体移除所有 `PartEntity` 引用；对末影龙等有专用战斗控制器的实体更新其 Boss 战状态。
10. 将位置、速度、回调和可更新标志固定为已清除状态，阻止后续回调把实体重新挂回世界。

不要将“调用 `remove`”误认为完整清除。Forge 1.20.1 的实体可能同时存在于实体查询、tick 集合、分区存储、网络追踪和客户端渲染结构中。清除链必须覆盖实际会再次观察到该实体的所有索引。

### 3. 混合模式

常用的混合策略是：普通生物走正常死亡；对特定异常实体、重复生成物或允许的掉落物走清除链。将策略写成单独的 `KillPolicy`，而不是在每个触发回调里散落 `instanceof`。

```java
KillMode chooseMode(Entity target, KillContext context) {
    if (target instanceof Player || protection.isProtected(target)) {
        return KillMode.IGNORE;
    }
    if (target instanceof ItemEntity && !context.eraseItems()) {
        return KillMode.IGNORE;
    }
    if (context.mustErase(target)) {
        return KillMode.ERASE;
    }
    return KillMode.NORMAL_DEATH;
}
```

## 扇形与范围选取

对扇形能力使用服务端朝向和余弦比较，不要依赖客户端 hit result。

```text
maxDistanceSqr = length * length
look = (-sin(yaw), cos(yaw))
offset = (target.x - actor.x, target.z - actor.z)
directionDot = dot(normalize(offset), look)
target 在扇形内，当 directionDot >= cos(halfAngle)
```

实现时：

- 使用距离平方，避免每个目标调用 `sqrt`。
- `halfAngle >= 180` 时直接视为全方向。
- 水平距离为零时单独处理，避免归一化除零。
- 限定目标必须在同一 `Level`，排除施法者自身。
- 将候选结果收集到 `Set` 或 `List` 快照，再进入执行队列。
- 明确“半角”还是“总开角”；不要让配置字段名 `radius` 同时表示角度和距离。
- 客户端扫描只能服务于视觉一致性；服务器扫描才决定世界状态。

## 线程、逻辑边与生命周期

### 逻辑服务器

将会改变服务器实体管理器、掉落、追踪、战斗状态或区块数据的动作提交到 `MinecraftServer.execute` 或等价主线程调度器。不要从渲染线程、网络处理线程、异步线程或 Native 回调线程直接修改 `ServerLevel` 的内部集合。

使用一个待处理队列串行消费清除任务：

```java
enqueue(target, mode);
server.execute(() -> {
    while ((task = queue.poll()) != null) {
        executor.apply(task);
    }
});
```

在真正执行前再次检查实体仍在目标世界、未被清除、未受保护。目标从快照到执行之间可能已死亡、切维度或被卸载。

### 客户端

客户端负责立即可见的渲染、局部音效、镜头效果及客户端实体索引一致性。不要让仅客户端清除成为唯一的游戏规则来源。

对客户端专属类、`Minecraft.getInstance()`、渲染器和 UI：

- 在独立类或明确的 `Dist.CLIENT` 边界中引用。
- 不要让专用服务器的类加载触及客户端类型。
- 让客户端清除逻辑容忍实体已经不存在、世界已切换或当前维度不一致。

### 追踪和重载

实体在 `onTrackingStart`、`onTrackingEnd`、`onTickingStart`、`onTickingEnd`、`onDestroyed` 等回调中会重新进入或离开客户端可见范围。为 `PROTECTED` 和 `ERASED` 都注入回调规则：

- 对 `PROTECTED`，阻止会结束 ticking、结束追踪或销毁实体的回调。
- 对 `ERASED`，阻止会开始 ticking 或开始追踪的回调。
- 不要用单一 `isRemoved()` 注入代替追踪层治理。

## 防御链

把防御实现为“分类、前置阻断、状态视图修正、同步阻断、周期修复”五层，而不是只取消一个 Forge 事件。

### 1. 统一分类

提供唯一的 `ProtectionPolicy.isProtected(Object)` 入口。它可识别：

- 持有指定物品的玩家、生物或盔甲架。
- 指定的自定义实体。
- 被保护的物品实体。
- 持久化白名单中的玩家。

白名单以游戏目录下的 JSON 保存，加载失败时回退为空集合；写入时创建父目录并使用 UTF-8。将“当前持有物品”和“永久白名单”设计为可分别开关的两种来源。

### 2. Forge 事件层

在 `LivingAttackEvent`、`LivingHurtEvent`、`LivingDeathEvent` 中对受保护实体取消事件。客户端可额外取消本地受保护玩家的死亡界面，但不要用 GUI 取消代替服务端生命状态修复。

### 3. 实体与生物方法层

使用注入覆盖下列入口，保证来自其他 Mod 的直接调用也无法绕过防御：

| 类别 | 受保护实体应表现为 | 已清除实体应表现为 |
| --- | --- | --- |
| `getHealth` / `getMaxHealth` | 固定有效生命值。 | 0。 |
| `hurt` | 返回 `false`。 | 根据清除策略拒绝后续操作。 |
| `isAlive` / `isDeadOrDying` | 活着且未死亡。 | 不活着/死亡中。 |
| `die` / `tickDeath` | 取消。 | 不再执行普通 tick。 |
| `remove` / `setRemoved` / 世界移除 | 取消。 | 保持已移除。 |
| `isInvisible` / `shouldRender` | 可见、可渲染。 | 不可见、不可渲染。 |
| 移动、推挤、速度和位置写入 | 按设计拦截或修复。 | 冻结到失效位置，速度归零。 |

只在确实需要时取消方法。对于有返回值的方法，必须显式写入回调返回值；对于 `void` 方法，设置返回值没有意义。

### 4. `SynchedEntityData` 层

仅拦截伤害方法不足以防止网络同步把客户端血量写成 0。对 `LivingEntity.DATA_HEALTH_ID`：

- 读取时为受保护实体返回固定生命值。
- 写入时取消会将生命值降为非法值的同步更新。
- 对箭矢数量、燃烧、姿态等需要稳定显示的数据按功能单独处理。

避免把所有同步字段一律冻结，否则会破坏正常装备、位置和动画同步。

### 5. 周期修复层

在服务器 tick 或实体常规 tick 中重新应用受保护状态：恢复生命、清空死亡计时、保证实体可更新/已加入世界，并视需要恢复持有物品。周期修复用于对抗其他 Mod 的延迟修改，不是替代事件和注入层。

给修复逻辑做幂等处理，避免每 tick 反复重建集合、刷网络包或重复注册实体。

## 自定义Mixin或转换器

当 Forge 事件和公开 API 无法覆盖目标行为时，使用自定义注解驱动转换器。将其视为类字节码改写框架，而不是普通 Mixin 配置文件。

不使用Forge提供的Mixin的原因为：
1. 在真正的秒杀攻防中，传统Mixin只是个转换器服务，可以轻松直接删掉，让你使用Mixin制作的防御/攻击失效
2. 传统Mixin没有继承链修改、只能修改通过ModLoader加载且是正常方式加载的类，且修改过一次无法二次修改

### 注入声明

每个注入类只承担一个小责任，例如“实体移除状态”“生命值同步”“追踪回调”或“客户端死亡界面”。声明时：

- 明确目标类、目标方法、精确 JVM descriptor、插入位置和是否可取消。
- 同时填写官方名与混淆名，只在项目映射管理器实际支持双名解析时这样做。
- 在字段访问注入中标明字段类型、静态性和读/写方向。
- 对客户端类拆分单独的注入定义，防止 dedicated server 类加载失败。
- 除非能解释兼容性边界，否则不要使用大范围 `@Overwrite`；优先使用 HEAD/RETURN 注入、字段返回修正或窄重定向。

这里用来自Seraphina(或者称她为 DaiChang,也就是我)开源的Seraphina Mixin作为示例：

```java
@Inject(
    methodName = {"isRemoved", "obfuscatedName"},
    desc = "()Z",
    at = HEAD,
    callback = @CallbackInfo(callback = true, type = boolean.class)
)
static void isRemoved(Entity self, CallBackInfo ci) {
    if (state.isProtected(self)) {
        ci.setBackValue(false);
    }
}
```

回调语义必须一致：`setBackValue` 只对有返回值的方法生效；`cancel` 只在确实要跳过原方法时调用。不要因错误 descriptor 或漏写返回值产生静默失效。

### 实现一个简单 Hook

一个简单 Hook 只替换一个边界明确的方法行为。第一个目标应选择零参数、返回基本类型的方法，例如一个布尔状态 getter；这样不涉及参数、局部变量改动和常量池修改。

按下面的顺序实现：

1. 定义目标契约：所属类、开发环境名、生产环境/混淆名、JVM descriptor、逻辑侧和期望返回值。例如布尔 getter 的 descriptor 是 `()Z`；不能只用方法名定位。
2. 在所属类及父类层次中解析目标方法：开发环境使用开发名，打包运行使用映射后的生产名。找不到方法、descriptor 不匹配、反射不可访问或返回类型不受支持时，必须在写入前拒绝执行。
3. 生成最小且能通过验证器的替换字节码。常量返回 Hook 先压入选定的基本类型值，再立即返回；`void` Hook 则直接返回。除非转换器能够安全更新常量池、stack map frame 和最大栈深度，否则不要一开始就生成对象常量、方法调用、分支或字段访问。
4. 定位已解析方法的字节码。内联 HotSpot 实现可以通过 `MethodHandle` 取得 VM 方法元数据，但这是 VM 内部操作：必须先探测并验证假定的 JDK 布局、指针编码、代码地址和代码长度。
5. 要求替换代码能够放入原有 code 数组。用 `NOP` 填充原始字节码中剩余的部分，再写入替换代码，保证新 `return` 之后不会继续执行旧指令。
6. 明确继承策略。若希望已加载子类中的覆盖方法也表现一致，需要枚举并修改这些覆盖；一次性扫描不会影响之后加载的子类，后者需要类转换器加重转换。
7. 只从受控的初始化或逻辑服务器路径安装 Hook。记录所属类、映射名、descriptor、被修改的子类和字节数，再在开发客户端及接近生产环境的构建中验证准确目标行为。
8. 预先设计回滚。打补丁前保存原始字节码，或明确用重启/重定义作为恢复方式。未检测已有补丁时，绝不能对同一 Hook 重复应用。

第一个实现应刻意保持受限：只支持零参数基本类型或 `void` 方法、一个精确 descriptor、一个已知 JVM，以及一个目标类族。通过 `Unsafe` 读取 HotSpot 内部元数据的内联实现，只适用于其针对的、已验证的 JDK 17 x64 布局；在其他 JVM、JDK 更新、其他架构或布局探测失败时必须立即拒绝执行。不要用它宽泛地改写 JDK、Forge、LWJGL 或游戏核心类。需要通用 Hook 时，应使用能重新计算字节码元数据且具备还原路径的 class-file transformer。

### 转换器注册与顺序

使用有序、去重的转换器注册表：

1. 先注册基础映射、类加载保护和公共修复转换器。
2. 再注册注解/Mixin 转换器。
3. 最后注册依赖前面输出字节码的特性转换器。

按显式 `order` 排序；同一转换器类型去重；每个转换器返回 `null` 表示未修改，返回字节数组表示继续交给下游链。保存最终输出字节码，供后续 redefine 使用。

若目标类已加载，仅注册转换器不会生效。收集目标类及需要的子类，调用 JVMTI `RetransformClasses`；对于已产生最终字节码的类，按需调用 `RedefineClasses`。

### 重转换与重定义

避免在类加载回调中直接递归重定义当前类。使用单工作线程和阻塞队列：

- 将最终字节码对应的内部类名入队。
- 在初始化完成后延迟启动 worker。
- 去重同一个类的重复请求。
- 批量执行重定义，例如每批最多 32 个类，以降低 VM operation/safepoint 次数。
- 单批失败时输出类名、阶段和异常；必要时降级为逐个处理。

不要对 JDK、Forge、LWJGL 或游戏核心类做全局“全部方法直接返回”式改写。只改写有明确目标、可验证 descriptor 和回滚策略的入口。

## JNA/JNI/JVMTI Native 层

只在下列需求无法用 Forge 事件、访问转换器或普通 Java agent 安全完成时启用 Native 层：

- 对已经加载的目标类进行重转换或重定义。
- 处理自定义 class-file hook、隐藏类或类恢复。
- 完成与 Java 模块、JVM 线程上下文或受控系统 API 相关的底层能力。

Native 层应是小型、受约束的执行后端，不能成为业务规则的第二份实现。秒杀策略、防御分类和物品规则仍放在 Java 层。

### 命令桥接契约

通过一个单一桥接类暴露窄命令，而不是把 native 指针或内部状态泄漏到游戏代码：

| 命令类型                   | 参数                 | 返回值              |
|------------------------|--------------------|------------------|
| `ping`                 | 无                  | 版本或可用状态。         |
| `init`                 | 无或受控配置             | `boolean`。       |
| `retransformClasses`   | `Class<?>[]` 或类名数组 | 成功数量/状态。         |
| `redefineClassesBatch` | 类数组与同长度字节码数组       | `boolean` 或每类结果。 |
| `restore...`           | 明确类名或前缀            | 成功数量/状态。         |

为每个命令定义参数数量、类型、空值规则、线程约束、超时和错误表示。桥接若使用共享 `command/args/result` 槽位，一次只允许一个请求在飞行；用锁或请求序列号保证并发不会互相覆盖。

不要让 Java 在无限自旋中等待 native 返回。设置超时、清理槽位、恢复中断状态，并输出命令名和异常上下文。

### 启动顺序(对于ModMain优先级且对平台有限制的秒杀Mod)

在 Mod 入口按以下顺序启动：

1. 检查 Windows x64 和 Java 17 前提。
2. 从 Jar 的固定资源路径提取 DLL 到游戏目录私有位置。
3. 加载 DLL，并先调用 `ping` 验证 JNI/JVMTI 绑定。
4. 初始化 native agent 和 class-file hook。
5. 打开 Java 模块访问边界。
6. 创建 Java 端注册表、映射管理器和功能模块。
7. 注册转换器并驱动目标类重转换。
8. 再注册正常 Forge 内容、事件和客户端资源。

所有步骤都必须幂等，防止静态初始化、构造器重入或重复加载导致多次安装 JVMTI hook。

### 对于非MoMain优先级

有以下几种选择，可以让你拥有极高的优先级
1. [ImmediateWindowProvider](net.minecraftforge.fml.loading.ImmediateWindowProvider)——由Forge 47.4.11+ 版本提供的接口，该接口可以提供极其高的优先级，且Mod File能正常使用
2. [ITransformationService](cpw.mods.modlauncher.api.ITransformationService)——由Mod Launcher提供的接口，47.4.x版本都可以用，但该接口优先级比[ImmediateWindowProvider](net.minecraftforge.fml.loading.ImmediateWindowProvider)低了非常非常多
3. [Java Premain](-javaagent:mods/your-mod-jar-file)——绝对优先级，但该优先级一般不会使用，因为需要加修改启动参数，正常对抗中不会用该优先级

还有一种优先级形式，比 ImmediateWindowProvider 高了非常多，但该方式Mod File无法使用，只有 Boot Layer 能用；如果非要使用，得修改 Forge 文件，但修改文件是一种违规行为，因此不多赘述

顺带一提，Mod Launcher 的服务无法在Dev环境中被发现，如果你想使用，有两种方法：
1. 构建出来，放生产环境中测试
2. 配置 gradle，让 ModLauncher能发现你的服务

### Native 实现规则

- 按 JNI/JVMTI 规范管理局部引用、全局引用、异常和 UTF 字符串，不跨线程保留无效 `JNIEnv*`。
- 不在任意 native 工作线程直接调用需要 JVM safepoint 或游戏主线程的 Java 逻辑。
- 在 `ClassFileLoadHook` 中避免触发会再次加载大量类的 Java 回调。
- 对 `RetransformClasses`、`RedefineClasses`、隐藏类与 class restore 分别测试。
- 将 Windows API、JVM 内部头文件和 Capstone 等依赖隔离在 Native 工程；Java 层只看到桥接命令。
- 不要将 DLL 文件名、资源路径和 Gradle 拷贝路径拆成三份手写常量；让构建任务从一个来源生成并校验。

## 新增功能的实现清单

### 新武器或主动技能

1. 定义触发入口，并保证服务端与客户端行为分离。
2. 在 `TargetSelector` 中实现单体、球体或扇形选择。
3. 在 `TargetPolicy` 中排除玩家、施法者、受保护对象和不允许类别。
4. 在 `KillPolicy` 中为每类实体选择 `NORMAL_DEATH`、`ERASE` 或 `IGNORE`。
5. 将服务器世界状态变更提交到逻辑服务器队列。
6. 为客户端添加仅用于视觉一致性的效果或清理补偿。
7. 若某个模组直接绕过 Forge 生命周期，再添加最小的实体/数据/回调注入。
8. 若注入目标已加载，注册后请求重转换并检查输出日志。
9. 对普通生物、掉落物、受保护玩家、Boss、多部位实体、单人和专用服务器分别验证。

### 新防御规则

1. 扩展统一 `ProtectionPolicy`，不要在每个注入里复制判定。
2. 先使用 Forge 事件层阻断常规伤害。
3. 再补实体、LivingEntity、SynchedEntityData 和 entity callback 层。
4. 将必要的恢复写入服务器 tick，并保证幂等。
5. 仅为确实需要的显示问题增加客户端注入或 GUI 拦截。
6. 验证其他 Mod 的直接 `hurt`、直接 `remove`、同步包和卸载/重追踪路径。

## 构建、打包与验证

使用 Gradle 和 CMake 的既有任务名称；在项目未提供包装任务时再补充，不要把 native 构建步骤塞进 Java 编译任务。

```powershell
.\gradlew.bat compileJava
.\gradlew.bat runClient
.\gradlew.bat buildNative
.\gradlew.bat build
```

Native 工程应：

- 使用 C++/Rust 和本地 Java 17 的 JNI/JVMTI 头文件。
- 生成 Windows x64 DLL。
- 将 DLL 拷贝到 Jar 内约定的 `META-INF` (自选位置，哪里都行)资源位置。
- 为 JNI/JVMTI 桥接、类恢复策略和自映像保护提供 CTest 或等价可执行探针。

每次修改注入、映射或 Native 层后至少验证：

```powershell
git diff --check
.\gradlew.bat compileJava
ctest --test-dir <native-build-directory> --output-on-failure
```

再用单人世界测试秒杀、防御、跨维度、重连和区块卸载。只通过 `compileJava` 不足以证明 Mixin descriptor、JVMTI 重转换和 DLL 打包正确。

## 故障定位

| 现象                      | 优先检查                                                           |
|-------------------------|----------------------------------------------------------------|
| 实体只在一个客户端消失             | 是否只执行了客户端清除；服务器追踪和实体管理器是否仍保留对象。                                |
| 清除后实体又回来                | `ERASED` 状态是否在回调、tick、`unsetRemoved`、追踪开始路径上被重新加入。             |
| 受保护目标仍死亡                | 是否只取消了 Forge 事件；检查直接 `hurt`、`die`、`tickDeath` 与同步生命值写入。        |
| 客户端仍显示 0 血或死亡界面         | 检查 `SynchedEntityData` 读取/写入拦截以及客户端死亡 UI。                      |
| 末影龙部位残留或 Boss 条不消失      | 检查多部位表、Boss 战控制器和 server/client 两侧的部位索引。                       |
| 注入没有效果                  | 核对目标类已加载、官方/混淆方法名、JVM descriptor、转换器顺序和 retransform 日志。        |
| `RedefineClasses` 卡顿或死锁 | 检查是否在 class-load hook 内重定义、是否并发调用、是否缺少队列和批量限制。                 |
| 专用服务器崩溃                 | 检查 common 代码是否引用 `Minecraft.getInstance()`、渲染器或其他客户端类。         |
| DLL 加载失败                | 检查 Windows x64、Java 17、资源拷贝位置、依赖 DLL、提取目录权限和 native `ping` 日志。 |

## 完成标准(以一个标准的，带Native的秒杀Mod举例)

- Native层工作正常
- Java层工作正常
- 字节码不会被别人修改到

### 总而言之
能完美击杀一个实体并击穿一个神器的防御。
