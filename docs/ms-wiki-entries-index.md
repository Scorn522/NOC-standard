# MC 秒杀圈百科条目索引（截图整理）

> 来源整理：用户提供的 7 张《MC 秒杀圈百科》目录截图（共 128 个条目页面快照），按专题归纳可见条目，方便查找相关底层概念与术语。

---

## 一、规则、科普与评级体系

| 分类 | 条目名称 | 摘要 / 备注 |
| --- | --- | --- |
| 科普向（置顶） | 针对的详解与细判 | 详细讲述了针对行为的性质与定性，提供快速判断的针对判定办法。 |
| 科普向（置顶） | 新人须知①：针对性行为为何在MS以及斗兽等圈子不受待见 | 针对行为、开源协议与对抗态度说明。 |
| 正经内容（置顶） | 秒杀评级 | 未定档 \| 测试版，目前共有 6 个分级。 |
| 正经内容 | 秒杀圈 | 秒杀圈基础介绍。 |
| 未分类 | mc秒杀圈百科:关于 | 百科关于页。 |
| 未分类 | mc秒杀圈百科:权限体系 | 百科权限体系说明。 |
| 未分类 | 共存 | 模组共存相关条目。 |
| 正经内容 | 针对 性行为 | 针对行为判定与讨论。 |

---

## 二、JVM / HotSpot / 类加载与字节码技术

| 分类 | 条目名称 | 摘要 / 备注 |
| --- | --- | --- |
| JVM | `Unsafe` | `sun.misc.Unsafe`（Java 9+ 位于 `jdk.unsupported` 模块），提供直接内存读写、字段偏移、CAS、不经构造器创建对象等底层操作，绕过访问检查与类型安全。 |
| JVM | `InstrumentationImpl` | `sun.instrument.InstrumentationImpl`（位于 `java.instrument` 模块），是 `Instrumentation` 接口在 JDK 中的内部默认实现。 |
| JVM | `JPLISAgent` | `cpp struct _JPLISEnvironment`（Java Agent 原生侧环境结构）。 |
| JVM | `ClassData` | `java.lang.Class` 中的 `classData` 字段。 |
| JVM | `CallerSensitive` | 调用方敏感注解与栈帧相关机制。 |
| JVM | `Module` | Java 9+ 模块系统绕过/访问边界相关。 |
| JVM | `eetop` | 在 HotSpot 虚拟机中 `java.lang.Thread` 内部维护的私有易失字段（指向 JavaThread）。 |
| JVM / 技术 | 反射 / `MethodHandles` / `MethodHandle` / `StackWalker` / `SecurityManager` | 反射访问控制（JPMS opens）、MethodHandles / VarHandle Lookup、`StackWalker` 获取栈帧、`SecurityManager` 安全策略核心类（已被弃用）。 |
| HotSpot | 反射 `Method` 反推 `Method*` | 从 `java.lang.reflect.Method`（或 Constructor）找到 HotSpot 内部 `Method*` 与 `_const_method` 读取字节码。 |
| HotSpot | 代码缓存（CodeCache） | 存放 JIT 本地机器码（Native Machine Code）、Stubs、Adapters 等的内存区域。 |
| HotSpot | 运行时增删改任意类 | 运行时改写类结构的通用原理说明。 |
| HotSpot | `JIT` | Just-In-Time compilation（即时编译）原理与机制。 |
| JIT | 运行时通过修改 JIT 调用任意 Syscall | Runtime Syscall Invocation via JIT Patching：向远程或托管内存 JIT 注入并执行底层系统调用（Direct Syscall）。 |
| agent | `JavaAgent` / `retransformClasses` / `redefineClasses` / `Instrumentation` / `Java Agent 动态附加的三种方式` / `Eggent` | `premain`、`agentmain`、原生 `Agent_OnAttach`、动态 `jdk.attach`、`RetransformClasses`（基于基线字节码）与 `RedefineClasses`（直接替换字节码）。 |
| 技术 | `隐藏类` | 隐藏类（Hidden Classes）机制条目。 |
| 技术 | `AllReturn` | 对方法体进行字节码插桩，实现返回默认值或不执行原操作（常用于拦截代码）。 |
| 技术 | `服务加载顺序研究` | `ServiceLoader` / `ModLauncher` 的服务加载排序逻辑（`HashMap` 排序与 JDK 随机化模块顺序）。 |
| 工具 | `javassist` / `objectweb asm` / `ObjHandles` / `ModDecoder` / `字节码增强工具` / `封闭自锁机制&反主动注册` | 字节码编辑工具链、反射与热修改工具库、基于 Fernflower 并支持 TSRG 的反编译工具。 |

---

## 三、Windows 系统层与 Native

| 分类 | 条目名称 | 摘要 / 备注 |
| --- | --- | --- |
| Windows | 影子页表 / 扩展页表（EPT） / 二级地址转换 | Intel VT-x 硬件辅助虚拟化 EPT / AMD RVI (NPT) 内存页表机制。 |
| Windows | Windows 事件跟踪（ETW） / `ETW_Threat_Intelligence` | 内核级事件追踪及内置安全遥测提供程序 `Microsoft-Windows-Threat-Intelligence`。 |
| Windows | 受保护的进程（PP / PPL） | Protected Processes & Protected Process Light。 |
| Windows | Windows GDI & DX：离屏渲染 / `Windows:Hooks` / 系统调用 | 离屏渲染、Windows API Hook 与系统调用。 |
| Windows | `BSOD` / Windows 最高用户权限 / `ShellCode` | 内核蓝屏、权限与机器码基础概念。 |
| HotSpot | `SillyMod:native的ms实战` | Native 实战分析。 |

---

## 四、Minecraft 1.20.1 + Forge 底层体系

| 分类 | 条目名称 | 摘要 / 备注 |
| --- | --- | --- |
| forge | `Int2ObjectMap` / `Map` | fastutil 提供的无装箱 `int` 键映射及 MC 中各类 Map。 |
| forge | `EntitySelector` / `EntityCommand` | `@e`/`@a`/`@p` 选择器与 `findEntities`；`/forge entity list [过滤器] [维度]` 实现 `EntityCommand`。 |
| forge | `EntityLookup` / `EntitySectionStorage` / `EntityTickList` / `LevelEntityGetterAdapter` / `LevelCallback` | 服务端与客户端实体存储主表（visibleEntities）、AABB 分区存储、tick 名单与生命周期回调。 |
| forge | `ServerLevel` / `ClientLevel` / `LevelRenderer` / `GameRenderer` / `TransformingClassLoader` | 服务端/客户端世界（含 `partEntities`）、渲染循环与类加载字节码转换器。 |
| forge | `Forge提供的Services` / `Forge 与 CPW 启动入口优先级` / `Mixin` / `CoreMod` / `EventBus` | `ITransformationService`、`IModLocator`、`IDependencyLocator`、`ImmediateWindowProvider` 优先级与事件总线。 |
| forge | `实体注册表` / `Iterable.forEach` / `Liscop` / `Premian` | `EntityType` 注册表与相关机制。 |
| 技术 | `LWJGL` | OpenGL 上下文单线程约束（同一上下文操作须在同一线程执行）。 |
| Minecraft | `主动注册` | 主动注册相关说明。 |

---

## 五、圈内模组、人物与梗概览

- **代表模组 / 概念**：`pig2`（左右键拦截、雪球攻击，T1 卡门线）、超级史蒂夫（见 GitHub 开源项目）、`OmniMobs`、`Metapotent Flashfur`、`killganapi` / `killgan`、太极悖论者 / 削弱无限倍的太极剑盒子、`obsidianweapons-sentinel`、`Six-times-buffed Warden（六次加强监守者）`、`Tool Music Egg`、`realTerminal`（1.12.2）、`倒立史蒂夫`、`Starlight`、`AliceAPI`、`Jvav`、`Unsefe` 等。
- **人物与组织记录**：`tHe_Fine`、`PLZLiZi`、`apphhzp`、`zy`、`朝凪芳乃`、`少女祈祷中`、`好小鱼`、`均值不等逝`、`tzdwindows 7`、`DaZhi`、`CSDY`、`Diexv`、`咖啡粉`、`枕头记得多喝水a`、`天の瞳`、`好小时`、`kele`（100 行代码相关梗）、`KDY`、`qaro`、`1D3D210`、`王瓶子`、`伊诺莉娃`、`炎震`、`古振兴` 等。
