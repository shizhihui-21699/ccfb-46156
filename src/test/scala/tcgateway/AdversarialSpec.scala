package tcgateway

import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

/** 对抗用例:逐条复现渗透测试路径,并覆盖所有授权/解码分支。
  * 每个用例同时记录遗留实现的行为,证明修复真实生效而非改动了语义。
  */
class AdversarialSpec extends AnyFunSuite with Matchers {

  private val maneuver =
    """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":2.5,"burn_epoch":1735689600000}"""

  private def modern(raw: String, roles: List[String]) =
    Gateway.process(raw, roles, World.empty)

  // ---------- 授权分支 ----------

  test("渗透核心用例:空角色列表不得获得轨道机动权限") {
    val result = modern(maneuver, Nil)
    result shouldBe Left(Gateway.AuthzFailure(Rejection.NoRoles))
    // 对照:遗留实现放行(漏洞现场)
    Legacy.process(maneuver, Nil, World.empty).isRight shouldBe true
  }

  test("空角色列表对任何指令类型都不得命中管理员分支") {
    val cmds = List(
      maneuver,
      """{"type":"payload_tasking","sat_id":"SAT-001","instrument":"sar-x"}""",
      """{"type":"housekeeping","sat_id":"SAT-001","subsystem":"power"}"""
    )
    cmds.foreach { c =>
      modern(c, Nil) shouldBe Left(Gateway.AuthzFailure(Rejection.NoRoles))
    }
    // 位图层面:空位图不与任何权限位图相交
    PrivilegeMatchers.allPrivileges.foreach { p =>
      RoleMask.empty.intersects(Policy.table(p)) shouldBe false
    }
  }

  test("普通操作员(非空列表)不得获得轨道机动权限") {
    val result = modern(maneuver, List("flight-op"))
    result shouldBe a[Left[_, _]]
    // 对照:遗留实现里操作员列表同样命中管理员分支
    Legacy.process(maneuver, List("flight-op"), World.empty).isRight shouldBe true
  }

  test("观察员无任何执行权限") {
    modern(maneuver, List("observer")) shouldBe a[Left[_, _]]
    modern("""{"type":"housekeeping","sat_id":"SAT-001","subsystem":"power"}""", List("observer")) shouldBe a[Left[_, _]]
  }

  test("地面操作员只能 housekeeping,不能载荷任务、不能轨道机动") {
    modern(maneuver, List("ground-op")) shouldBe a[Left[_, _]]
    modern("""{"type":"payload_tasking","sat_id":"SAT-001","instrument":"sar-x"}""", List("ground-op")) shouldBe a[Left[_, _]]
    modern("""{"type":"housekeeping","sat_id":"SAT-001","subsystem":"power"}""", List("ground-op")) shouldBe a[Right[_, _]]
  }

  test("未知角色 token 严格拒绝(fail-closed),不静默提权") {
    modern(maneuver, List("intern-temp")) shouldBe Left(Gateway.RoleFailure("intern-temp"))
    // 对照:遗留实现把未知 token 隐式映射为 OrbitAdmin
    Legacy.process(maneuver, List("intern-temp"), World.empty).isRight shouldBe true
  }

  test("混合 token 中夹带一个未知 token,整体拒绝") {
    modern(maneuver, List("orbit-admin", "bogus")) shouldBe Left(Gateway.RoleFailure("bogus"))
  }

  test("RoleBus:Any 边界上的角色列表做逐元素运行时判定") {
    RoleBus.decode(List(Role.OrbitAdmin)) shouldBe Right(List(Role.OrbitAdmin))
    RoleBus.decode(List("orbit-admin")) shouldBe a[Left[_, _]] // 字符串不是 Role
    RoleBus.decode("orbit-admin") shouldBe a[Left[_, _]]
    RoleBus.decode(List.empty[Role]) shouldBe Right(Nil) // 空列表合法,但换不来任何权限
    // Typeable 能区分 List[Admin] 与 List[Operator],擦除的模式匹配做不到
    Typeable[List[Role.Admin]].isInstance(List(Role.OrbitAdmin)) shouldBe true
    Typeable[List[Role.Admin]].isInstance(List(Role.FlightOperator)) shouldBe false
  }

  // ---------- 嵌套可选字段 ----------

  test("嵌套可选字段:缺失 / null / 类型错误 三种形态严格区分") {
    // 缺失 -> None,合法
    modern(maneuver, List("orbit-admin")) shouldBe a[Right[_, _]]
    // 显式 null -> None,合法
    modern("""{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":null}""", List("orbit-admin")) shouldBe a[Right[_, _]]
    // 类型错误(数字) -> 拒绝;遗留实现静默丢弃为 None
    val bad = """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":42}"""
    modern(bad, List("orbit-admin")) shouldBe a[Left[_, _]]
    Legacy.process(bad, List("orbit-admin"), World.empty).isRight shouldBe true
  }

  test("再嵌套一层:fallback_window 类型错误拒绝,合法窗口通过") {
    val ok = """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":{"mode":{"kind":"safe_hold"},"fallback_window":{"start_epoch":1735689600000,"end_epoch":1735693200000}}}"""
    modern(ok, List("orbit-admin")) shouldBe a[Right[_, _]]
    val badWindow = """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":{"mode":{"kind":"safe_hold"},"fallback_window":"soon"}}"""
    modern(badWindow, List("orbit-admin")) shouldBe a[Left[_, _]]
    // 时序倒置的窗口也拒绝
    val inverted = """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":{"mode":{"kind":"safe_hold"},"fallback_window":{"start_epoch":1735693200000,"end_epoch":1735689600000}}}"""
    modern(inverted, List("orbit-admin")) shouldBe a[Left[_, _]]
  }

  // ---------- 联合类型 ----------

  test("联合类型:未知 recovery mode 拒绝,不静默降级为 SafeHold") {
    val unknown = """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":{"mode":{"kind":"self_destruct"}}}"""
    modern(unknown, List("orbit-admin")) shouldBe a[Left[_, _]]
    // 对照:遗留实现静默降级为 SafeHold 并放行
    Legacy.process(unknown, List("orbit-admin"), World.empty).isRight shouldBe true
  }

  test("联合类型:retarget 目标为数组成员非法时拒绝;遗留实现抛 ClassCastException") {
    val bad = """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":{"mode":{"kind":"retarget","target":[1,2]}}}"""
    modern(bad, List("orbit-admin")) shouldBe a[Left[_, _]]
    // 对照:擦除的 List[String] 模式命中 List(1.0,2.0),trim 时 CCE
    a[ClassCastException] shouldBe thrownBy {
      Legacy.process(bad, List("orbit-admin"), World.empty)
    }
  }

  test("联合类型:retarget 空星座 / 非法星号 / 字符串与数组两种合法形态") {
    def m(target: String) =
      s"""{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":{"mode":{"kind":"retarget","target":$target}}}"""
    modern(m("[]"), List("orbit-admin")) shouldBe a[Left[_, _]]          // 空星座
    modern(m("""["SAT-009","bad id"]"""), List("orbit-admin")) shouldBe a[Left[_, _]] // 非法星号
    modern(m("""["SAT-009","SAT-010"]"""), List("orbit-admin")) shouldBe a[Right[_, _]]
    modern(m("\"SAT-009\""), List("orbit-admin")) shouldBe a[Right[_, _]]
    modern(m("123"), List("orbit-admin")) shouldBe a[Left[_, _]]          // 数字不是合法联合成员
  }

  test("联合类型:manual_override 的 operator 与 expires 严格校验") {
    def m(extra: String) =
      s"""{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"recovery":{"mode":{"kind":"manual_override","operator":$extra}}}"""
    modern(m("\"zhang.op\""), List("orbit-admin")) shouldBe a[Right[_, _]]
    modern(m("\"\""), List("orbit-admin")) shouldBe a[Left[_, _]]   // 空 operator
    modern(m("42"), List("orbit-admin")) shouldBe a[Left[_, _]]     // 类型错误
  }

  // ---------- 严格解码:标量与结构 ----------

  test("delta_v 物理界:超界 / 非有限 / 非数字 全部拒绝") {
    def m(dv: String) = s"""{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":$dv,"burn_epoch":1735689600000}"""
    modern(m("51.0"), List("orbit-admin")) shouldBe a[Left[_, _]]
    modern(m("-51.0"), List("orbit-admin")) shouldBe a[Left[_, _]]
    modern(m("1e999"), List("orbit-admin")) shouldBe a[Left[_, _]] // 解析为 Infinity
    modern(m("\"fast\""), List("orbit-admin")) shouldBe a[Left[_, _]]
    modern(m("50.0"), List("orbit-admin")) shouldBe a[Right[_, _]] // 边界值合法
  }

  test("burn_epoch 必须为正整数:负数 / 小数 / 字符串 拒绝") {
    def m(e: String) = s"""{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":$e}"""
    modern(m("-1"), List("orbit-admin")) shouldBe a[Left[_, _]]
    modern(m("1735689600000.5"), List("orbit-admin")) shouldBe a[Left[_, _]]
    modern(m("\"1735689600000\""), List("orbit-admin")) shouldBe a[Left[_, _]]
  }

  test("sat_id 格式校验:非法星号拒绝") {
    val bad = """{"type":"orbit_maneuver","sat_id":"../../etc","delta_v":1.0,"burn_epoch":1735689600000}"""
    modern(bad, List("orbit-admin")) shouldBe a[Left[_, _]]
  }

  test("未知字段拒绝(严格模式),防止走私隐藏参数") {
    val smuggle = """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":1.0,"burn_epoch":1735689600000,"admin_override":true}"""
    modern(smuggle, List("orbit-admin")) shouldBe a[Left[_, _]]
  }

  test("未知指令类型拒绝") {
    modern("""{"type":"reboot","sat_id":"SAT-001"}""", List("orbit-admin")) shouldBe a[Left[_, _]]
  }

  test("priority 范围与类型:0 / 6 / 字符串 拒绝,1..5 合法,缺省合法") {
    def m(p: String) = s"""{"type":"payload_tasking","sat_id":"SAT-001","instrument":"sar-x","priority":$p}"""
    modern(m("0"), List("flight-op")) shouldBe a[Left[_, _]]
    modern(m("6"), List("flight-op")) shouldBe a[Left[_, _]]
    modern(m("\"high\""), List("flight-op")) shouldBe a[Left[_, _]]
    modern(m("5"), List("flight-op")) shouldBe a[Right[_, _]]
    modern("""{"type":"payload_tasking","sat_id":"SAT-001","instrument":"sar-x"}""", List("flight-op")) shouldBe a[Right[_, _]]
  }

  test("instrument / subsystem 白名单校验") {
    modern("""{"type":"payload_tasking","sat_id":"SAT-001","instrument":"laser"}""", List("flight-op")) shouldBe a[Left[_, _]]
    modern("""{"type":"housekeeping","sat_id":"SAT-001","subsystem":"warp-core"}""", List("ground-op")) shouldBe a[Left[_, _]]
  }

  test("畸形 JSON 与截断报文拒绝,不抛异常") {
    modern("""{"type":"orbit_maneuver",""", List("orbit-admin")) shouldBe a[Left[_, _]]
    modern("not json at all", List("orbit-admin")) shouldBe a[Left[_, _]]
    modern("", List("orbit-admin")) shouldBe a[Left[_, _]]
  }

  test("编解码互逆:所有指令变体 round-trip") {
    val cmds = List(
      Telecommand.OrbitManeuver("SAT-001", 2.5, 1735689600000L, None),
      Telecommand.OrbitManeuver("SAT-001", -1.25, 1735689600000L,
        Some(Telecommand.RecoveryPlan(Telecommand.SafeHold, Some(Telecommand.Window(1735689600000L, 1735693200000L))))),
      Telecommand.OrbitManeuver("SAT-002", 0.5, 1735689600000L,
        Some(Telecommand.RecoveryPlan(Telecommand.Retarget(Right(List("SAT-009", "SAT-010"))), None))),
      Telecommand.OrbitManeuver("SAT-002", 0.5, 1735689600000L,
        Some(Telecommand.RecoveryPlan(Telecommand.Retarget(Left("SAT-009")), None))),
      Telecommand.OrbitManeuver("SAT-002", 0.5, 1735689600000L,
        Some(Telecommand.RecoveryPlan(Telecommand.ManualOverride("zhang.op", Some(1735700000000L)), None))),
      Telecommand.PayloadTasking("SAT-003", "cam-vnir", Some(2)),
      Telecommand.PayloadTasking("SAT-003", "ais", None),
      Telecommand.Housekeeping("SAT-004", "thermal")
    )
    cmds.foreach { c =>
      CommandCodec.decode(CommandCodec.encodeToString(c)) shouldBe Right(c)
    }
  }
}

private object PrivilegeMatchers {
  val allPrivileges: List[Privilege] =
    List(Privilege.OrbitControl, Privilege.PayloadControl, Privilege.Housekeeping)
}
