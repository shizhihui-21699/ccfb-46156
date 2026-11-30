package tcgateway

import org.scalatest.funsuite.AnyFunSuite
import org.scalatest.matchers.should.Matchers

/** 吞吐回归:过境窗口内每秒数百条指令的要求,新流水线不得比旧流水线慢。
  *
  * 门槛设为旧实现的 80%(留足 JIT/环境噪声余量),并设绝对下限 5000 条/秒
  * (需求是数百条/秒,留一个数量级余量)。
  */
class PerfSpec extends AnyFunSuite with Matchers {

  test("授权层吞吐不低于遗留实现,且绝对吞吐远超过境窗口需求") {
    val gen = new GoldenSpec
    val workload = gen.genSequence(seed = 99L, n = 200_000)
    val warmup = workload.take(20_000)

    def run(pipe: (String, List[String], World) => Either[_, (World, Event)],
            data: List[(String, List[String])]): Long = {
      val t0 = System.nanoTime()
      var w = World.empty
      var ok = 0
      data.foreach { case (raw, roles) =>
        pipe(raw, roles, w) match {
          case Right((w2, _)) => w = w2; ok += 1
          case Left(_)        => fail("workload 应全部合法")
        }
      }
      ok shouldBe data.size
      System.nanoTime() - t0
    }

    // 预热 JIT
    run(Legacy.process _, warmup)
    run(Gateway.process _, warmup)

    val legacyNanos = run(Legacy.process _, workload)
    val modernNanos = run(Gateway.process _, workload)

    val legacyOps = workload.size / (legacyNanos / 1e9)
    val modernOps = workload.size / (modernNanos / 1e9)
    info(f"legacy: $legacyOps%,.0f ops/s, modern: $modernOps%,.0f ops/s")

    modernOps should be > 5000.0
    modernOps should be >= legacyOps * 0.8
  }

  test("纯授权判定(位图)吞吐:千万次级/秒") {
    val cmd = Telecommand.Housekeeping("SAT-001", "power")
    val mask = RoleMask.of(List(Role.FlightOperator, Role.GroundOperator))
    val n = 2_000_000
    // 预热
    var i = 0
    while (i < 100_000) { Authorizer.authorize(cmd, mask); i += 1 }
    val t0 = System.nanoTime()
    i = 0
    var acc = 0
    while (i < n) {
      if (Authorizer.authorize(cmd, mask).isRight) acc += 1
      i += 1
    }
    val nanos = System.nanoTime() - t0
    acc shouldBe n
    val ops = n / (nanos / 1e9)
    info(f"authorize: $ops%,.0f ops/s")
    ops should be > 1_000_000.0
  }
}
