package tcgateway

/** 演示:渗透测试场景在新旧两条流水线上的不同结局。 */
object Main {
  def main(args: Array[String]): Unit = {
    val maneuver = """{"type":"orbit_maneuver","sat_id":"SAT-001","delta_v":2.5,"burn_epoch":1735689600000}"""

    def show(title: String, legacy: => Any, modern: => Any): Unit = {
      val l = try legacy.toString catch { case e: Exception => s"THROWN ${e.getClass.getSimpleName}" }
      val m = try modern.toString catch { case e: Exception => s"THROWN ${e.getClass.getSimpleName}" }
      println(s"== $title")
      println(s"   legacy : $l")
      println(s"   modern : $m")
    }

    show(
      "渗透用例:普通操作员 + 空角色列表 -> 轨道机动",
      Legacy.process(maneuver, Nil, World.empty).map(_._2),
      Gateway.process(maneuver, Nil, World.empty).map(_._2)
    )
    show(
      "未知角色 token 提权",
      Legacy.process(maneuver, List("intern-temp"), World.empty).map(_._2),
      Gateway.process(maneuver, List("intern-temp"), World.empty).map(_._2)
    )
    show(
      "合法:轨道管理员下发轨道机动",
      Legacy.process(maneuver, List("orbit-admin"), World.empty).map(_._2),
      Gateway.process(maneuver, List("orbit-admin"), World.empty).map(_._2)
    )
    show(
      "合法:飞行操作员下发载荷任务",
      Legacy.process("""{"type":"payload_tasking","sat_id":"SAT-002","instrument":"sar-x"}""", List("flight-op"), World.empty).map(_._2),
      Gateway.process("""{"type":"payload_tasking","sat_id":"SAT-002","instrument":"sar-x"}""", List("flight-op"), World.empty).map(_._2)
    )
  }
}
