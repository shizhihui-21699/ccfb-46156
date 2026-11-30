# 遥控指令网关授权层重写

商业遥感卫星地面站遥控指令网关。本仓库包含:被渗透测试攻破的遗留授权层
(`Legacy.scala`,保留作回归对照)、重写后的授权层、以及覆盖全部分支的对抗测试。

## 漏洞根因(三处,互相叠加)

1. **参数化集合类型的模式匹配被擦除** — `case admins: List[Role.Admin]` 在运行时
   只能检查到 `List`,元素类型丢失。任何列表(包括**空列表**和纯操作员列表)都
   命中第一个分支,拿到 `Clearance.Full`(轨道机动权限)。渗透测试用普通操作员的
   空角色列表即完成提权。编译器其实一直在报警(`-unchecked` 下的 unchecked
   warning),只是没人看。
2. **隐式转换 fail-open** — 角色 token 的隐式转换把未知 token 静默映射为
   `OrbitAdmin`;真正的权限判定也藏在 `List[Role] => Clearance` 的隐式转换里,
   调用点看不到。
3. **指令解码同样的擦除 + 静默降级** — 嵌套可选字段(`recovery`、
   `fallback_window`)和联合类型(`RecoveryMode`、`Either[String, List[String]]`
   目标)用 `case ids: List[String]` 这类擦除模式解码:畸形输入要么静默降级为
   `SafeHold`/`None` 被"洗"成合法指令,要么在 `List(1.0, 2.0)` 命中
   `List[String]` 分支后抛 `ClassCastException`。

## 修复设计

| 维度 | 遗留 | 现在 |
|---|---|---|
| 角色判定 | `List[Admin]` 擦除模式匹配 | `RoleMask` 位图,判定 = 一次按位与,空集 = 0,结构上不可能命中管理员分支 |
| 运行时类型信息 | 依赖被擦除的泛型 | `Typeable[A]` 显式携带逐元素判定函数;联合类型用显式判别字段(`type`/`kind`)分派 |
| 外部输入解码 | `Any` + `asInstanceOf` + 静默降级 | `Decoder[A]` 全函数解码:未知字段拒绝、类型错误拒绝、物理域校验(有限性/上下界/时序),失败是 `Left` 不是异常 |
| 隐式转换藏检查 | 是 | 无隐式转换;`Authorizer.authorize` 是显式纯函数,返回 `Either[Rejection, Grant]`;`Grant` 构造器私有,票据不可伪造 |
| 角色 token | 未知 → 静默提权 | 未知 → `RoleFailure`,fail-closed |

## 不变量与验证(27 个测试全绿)

- **对抗用例**(`AdversarialSpec`,23 个):渗透核心用例(空角色列表→轨道机动)、
  非空操作员列表提权、未知 token、嵌套可选字段 缺失/null/类型错误 三态、
  联合类型全部畸形形态(未知 mode、擦除的 `List[String]`、空星座、非法星号)、
  物理域边界、未知字段走私、畸形 JSON。每个用例同时断言遗留实现失守,证明修复有效。
- **黄金序列**(`GoldenSpec`):2000 条合法指令(覆盖全部指令类型 × 全部联合变体 ×
  可选字段有无),新旧流水线逐步对比,最终 `World` 与事件流**逐字节一致**。
- **吞吐**(`PerfSpec`):全流水线(解析+解码+授权+执行)约 57 万条/秒,
  不低于遗留实现的 80%(实测 ~98%);纯授权判定 3 亿次/秒。
  过境窗口需求是每秒数百条,余量三个数量级。

## 运行

```bash
export JAVA_HOME=/opt/homebrew/opt/openjdk@21
sbt test   # 全部测试
sbt run    # 渗透场景新旧对照演示
```
