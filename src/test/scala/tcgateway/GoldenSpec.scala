package tcgateway

import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers
import scala.util.Random

/** 黄金序列:原有合法指令序列在新旧两条流水线上的执行结果必须完全不变。
  *
  * 生成器只产生"按策略表本就合法"的 (角色, 指令) 对,覆盖全部指令类型、
  * 全部联合类型变体、可选字段存在/缺失的全部组合。
  */
class GoldenSpec extends AnyFunSuite with Matchers {

  import Telecommand._

  val sats: Vector[String] = Vector("SAT-001", "SAT-002", "SAT-003", "SAT-004", "SAT-007")

  def genSequence(seed: Long, n: Int): List[(String, List[String])] = {
    val r = new Random(seed)
    def sat(): String = sats(r.nextInt(sats.size))
    def epoch(): Long = 1735689600000L + r.nextInt(86_400_000)
    def dv(): Double = (r.nextDouble() * 40.0 - 20.0).round / 1000.0
    def maybe[A](a: => A): Option[A] = if (r.nextBoolean()) Some(a) else None

    def recoveryMode(): RecoveryMode = r.nextInt(3) match {
      case 0 => SafeHold
      case 1 =>
        if (r.nextBoolean()) Retarget(Left(sat()))
        else Retarget(Right((1 to 1 + r.nextInt(3)).map(_ => sat()).distinct.toList))
      case 2 => ManualOverride(s"op${r.nextInt(100)}", maybe(epoch()))
    }

    def gen(): (Telecommand, List[Role]) = r.nextInt(3) match {
      case 0 =>
        val cmd = OrbitManeuver(sat(), dv(), epoch(),
          maybe(RecoveryPlan(recoveryMode(), maybe(Window(epoch(), 1735800000000L)))))
        val role = if (r.nextBoolean()) Role.OrbitAdmin else Role.SecurityAdmin
        (cmd, List(role))
      case 1 =>
        val cmd = PayloadTasking(sat(), instruments.toVector(r.nextInt(instruments.size)),
          maybe(1 + r.nextInt(5)))
        val role = Vector(Role.PayloadAdmin, Role.SecurityAdmin, Role.FlightOperator)(r.nextInt(3))
        (cmd, List(role))
      case 2 =>
        val cmd = Housekeeping(sat(), subsystems.toVector(r.nextInt(subsystems.size)))
        val role = Vector(Role.OrbitAdmin, Role.PayloadAdmin, Role.SecurityAdmin,
          Role.FlightOperator, Role.GroundOperator)(r.nextInt(5))
        (cmd, List(role))
    }

    (1 to n).toList.map { _ =>
      val (cmd, roles) = gen()
      (CommandCodec.encodeToString(cmd), roles.map(_.token))
    }
  }

  test("2000 条合法指令:新旧流水线逐步结果完全一致") {
    val seq = genSequence(seed = 42L, n = 2000)

    val (legacyWorld, newWorld) = seq.foldLeft((World.empty, World.empty)) {
      case ((wl, wn), (raw, roles)) =>
        val rl = Legacy.process(raw, roles, wl)
        val rn = Gateway.process(raw, roles, wn)
        withClue(s"input: $raw roles=$roles\nlegacy=$rl\nmodern=$rn\n") {
          rl.isRight shouldBe true
          rn.isRight shouldBe true
        }
        (rl.toOption.get._1, rn.toOption.get._1)
    }

    newWorld shouldBe legacyWorld
    newWorld.events.length shouldBe 2000
  }

  test("事件流逐条一致(顺序、序号、内容)") {
    val seq = genSequence(seed = 7L, n = 300)
    val (wl, wn) = seq.foldLeft((World.empty, World.empty)) { case ((a, b), (raw, roles)) =>
      (Legacy.process(raw, roles, a).toOption.get._1,
       Gateway.process(raw, roles, b).toOption.get._1)
    }
    wl.events shouldBe wn.events
    wl.sats shouldBe wn.sats
  }
}
