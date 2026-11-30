package tcgateway

/** 领域模型:角色、指令、授权票据。
  *
  * 角色是封闭 ADT,每个角色携带一个稳定的位索引(bit),
  * 授权判定用位图交运算完成,完全不依赖运行时的泛型类型信息。
  */
sealed trait Role { def bit: Int; def token: String }

object Role {
  sealed trait Admin extends Role
  case object OrbitAdmin    extends Admin { val bit = 0; val token = "orbit-admin"    }
  case object PayloadAdmin  extends Admin { val bit = 1; val token = "payload-admin"  }
  case object SecurityAdmin extends Admin { val bit = 2; val token = "security-admin" }

  sealed trait Operator extends Role
  case object FlightOperator extends Operator { val bit = 3; val token = "flight-op" }
  case object GroundOperator extends Operator { val bit = 4; val token = "ground-op" }
  case object Observer       extends Operator { val bit = 5; val token = "observer"  }

  val all: List[Role] =
    List(OrbitAdmin, PayloadAdmin, SecurityAdmin, FlightOperator, GroundOperator, Observer)

  private val byToken: Map[String, Role] = all.map(r => r.token -> r).toMap

  /** 严格、fail-closed:未知 token 返回 None,由调用方拒绝,绝不静默映射。 */
  def fromToken(token: String): Option[Role] = byToken.get(token)
}

/** 遥控指令。嵌套可选字段(recovery / fallbackWindow / priority / expires)
  * 与联合类型(RecoveryMode、Either 目标)是遗留实现里擦除问题的重灾区。
  */
sealed trait Telecommand { def satId: String }

object Telecommand {

  final case class OrbitManeuver(
      satId: String,
      deltaV: Double,
      burnEpochMillis: Long,
      recovery: Option[RecoveryPlan]
  ) extends Telecommand

  final case class RecoveryPlan(
      mode: RecoveryMode,
      fallbackWindow: Option[Window]
  )

  /** 联合类型:安全保持 | 重定向(单星或星座) | 人工接管 */
  sealed trait RecoveryMode
  case object SafeHold extends RecoveryMode
  final case class Retarget(target: Either[String, List[String]]) extends RecoveryMode
  final case class ManualOverride(operator: String, expiresEpochMillis: Option[Long]) extends RecoveryMode

  final case class Window(startEpochMillis: Long, endEpochMillis: Long)

  final case class PayloadTasking(
      satId: String,
      instrument: String,
      priority: Option[Int]
  ) extends Telecommand

  final case class Housekeeping(
      satId: String,
      subsystem: String
  ) extends Telecommand

  val instruments: Set[String] = Set("cam-vnir", "cam-swir", "sar-x", "ais")
  val subsystems: Set[String]  = Set("power", "thermal", "adcs", "comm", "obdh")

  val satIdPattern = "SAT-[0-9A-Z]{3,8}".r
  val maxDeltaV: Double = 50.0
}
