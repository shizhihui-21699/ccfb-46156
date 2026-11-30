package tcgateway

import tcgateway.Telecommand._

final case class SatState(
    velocity: Double,
    mode: String,
    tasks: Vector[String],
    log: Vector[String]
)

final case class Event(seq: Long, satId: String, kind: String, detail: String)

final case class World(
    sats: Map[String, SatState],
    seq: Long,
    events: Vector[Event]
)

object World {
  val empty: World = World(Map.empty, 0L, Vector.empty)
}

/** 确定性的指令执行器:结果只取决于 (指令, 世界状态),
  * 与授权级别无关——新旧两条流水线共用,保证"合法序列结果完全不变"可比较。
  */
object Executor {

  val baseVelocity: Double = 7500.0

  def execute(cmd: Telecommand, w: World): (World, Event) = {
    val sat = w.sats.getOrElse(cmd.satId, SatState(baseVelocity, "nominal", Vector.empty, Vector.empty))
    val seq = w.seq + 1
    cmd match {
      case m: OrbitManeuver =>
        val modeName = m.recovery.map(r => nameOf(r.mode)).getOrElse("none")
        val log = sat.log :+ f"burn dv=${m.deltaV}%.3f epoch=${m.burnEpochMillis}%d"
        val ev = Event(seq, m.satId, "orbit_maneuver", f"dv=${m.deltaV}%.3f mode=$modeName")
        val sat2 = sat.copy(velocity = sat.velocity + m.deltaV, mode = modeName, log = log)
        (w.copy(sats = w.sats.updated(m.satId, sat2), seq = seq, events = w.events :+ ev), ev)

      case p: PayloadTasking =>
        val task = s"${p.instrument}#${p.priority.getOrElse(3)}"
        val ev = Event(seq, p.satId, "payload_tasking", s"task=$task")
        val sat2 = sat.copy(tasks = sat.tasks :+ task)
        (w.copy(sats = w.sats.updated(p.satId, sat2), seq = seq, events = w.events :+ ev), ev)

      case h: Housekeeping =>
        val ev = Event(seq, h.satId, "housekeeping", s"hk=${h.subsystem}")
        val sat2 = sat.copy(log = sat.log :+ s"hk:${h.subsystem}")
        (w.copy(sats = w.sats.updated(h.satId, sat2), seq = seq, events = w.events :+ ev), ev)
    }
  }

  private def nameOf(mode: RecoveryMode): String = mode match {
    case SafeHold                    => "safe-hold"
    case Retarget(Left(id))          => s"retarget:$id"
    case Retarget(Right(ids))        => s"retarget:${ids.mkString("+")}"
    case ManualOverride(op, _)       => s"manual:$op"
  }
}

/** 新网关流水线:解析 → 严格解码 → 严格角色解码 → 位图授权 → 执行。
  * 每一步失败都是值(Left),fail-closed。
  */
object Gateway {

  sealed trait Failure { def message: String }
  final case class WireFailure(msg: String) extends Failure { def message = s"wire: $msg" }
  final case class DecodeFailure(err: DecodeError) extends Failure { def message = s"decode: $err" }
  final case class RoleFailure(token: String) extends Failure { def message = s"unknown role token: '$token'" }
  final case class AuthzFailure(rejection: Rejection) extends Failure { def message = s"denied: ${rejection.reason}" }

  def decodeRoles(tokens: List[String]): Either[RoleFailure, List[Role]] = {
    val out = List.newBuilder[Role]
    var failure: Option[RoleFailure] = None
    val it = tokens.iterator
    while (failure.isEmpty && it.hasNext) {
      val t = it.next()
      Role.fromToken(t) match {
        case Some(r) => out += r
        case None    => failure = Some(RoleFailure(t))
      }
    }
    failure.toLeft(out.result().distinct)
  }

  def process(raw: String, roleTokens: List[String], w: World): Either[Failure, (World, Event)] =
    for {
      j      <- Json.parse(raw).left.map(WireFailure)
      roles  <- decodeRoles(roleTokens)
      cmd    <- CommandCodec.telecommandD.decode(j, "$").left.map(DecodeFailure)
      grant  <- Authorizer.authorize(cmd, RoleMask.of(roles)).left.map(AuthzFailure)
    } yield Executor.execute(grant.cmd, w)
}
