package tcgateway

import scala.language.implicitConversions
import tcgateway.Telecommand._

/** 遗留授权层 —— 保留作为回归对照与黄金序列的"旧世界"参照。
  *
  * 三处已确认的缺陷(渗透测试报告):
  *
  * 缺陷 1 [rolesToClearance]: 对参数化集合类型做模式匹配。
  *   `case admins: List[Role.Admin]` 在运行时只能检查到 List,
  *   元素类型被擦除 —— 任何 List(包括空列表、纯操作员列表)都命中
  *   第一个分支,拿到 Clearance.Full,即轨道机动权限。
  *
  * 缺陷 2 [tokenToRole]: 角色 token 的隐式转换 fail-open,
  *   未知 token 静默映射为 OrbitAdmin。
  *
  * 缺陷 3 [decode*]: 指令解码同样依赖擦除模式匹配
  *   (`case ids: List[String]`),嵌套可选字段与联合类型解码失败时
  *   静默降级为 SafeHold / None,把畸形输入"洗"成合法指令;
  *   关键检查藏在隐式转换里,调用点看不到。
  *
  * 不要在这里修 bug —— 新实现见 Authz.scala / CommandCodec.scala。
  * 本文件存在的意义是让测试证明:对合法输入新旧行为一致,对恶意输入旧实现失守。
  */
object Legacy {

  sealed trait Clearance
  object Clearance {
    case object Full    extends Clearance
    case object Limited extends Clearance
    case object None    extends Clearance
  }

  // 缺陷 1:擦除的模式匹配。编译器会对两个分支发出 unchecked 警告。
  implicit def rolesToClearance(roles: List[Role]): Clearance = roles match {
    case admins: List[Role.Admin]    => Clearance.Full    // 命中一切 List,含 Nil
    case ops: List[Role.Operator]    => Clearance.Limited // 死分支,永远到不了
    case _                           => Clearance.None
  }

  // 缺陷 2:fail-open 的隐式转换。
  implicit def tokenToRole(token: String): Role = token match {
    case "orbit-admin"    => Role.OrbitAdmin
    case "payload-admin"  => Role.PayloadAdmin
    case "security-admin" => Role.SecurityAdmin
    case "flight-op"      => Role.FlightOperator
    case "ground-op"      => Role.GroundOperator
    case "observer"       => Role.Observer
    case _                => Role.OrbitAdmin // 未知 token 静默提权
  }

  def authorize(cmd: Telecommand, roles: List[Role]): Either[String, Clearance] = {
    val clearance: Clearance = roles // 判定藏在隐式转换里,调用点不可见
    val ok = cmd match {
      case _: OrbitManeuver  => clearance == Clearance.Full
      case _: PayloadTasking => clearance != Clearance.None
      case _: Housekeeping   => clearance != Clearance.None
    }
    if (ok) Right(clearance) else Left("forbidden")
  }

  // ---- 指令解码:Any 上的擦除模式匹配 + 静默降级 ----

  def toAny(j: JVal): Any = j match {
    case JVal.JNull     => null
    case JVal.JBool(b)  => b
    case JVal.JNum(raw) => raw.toDouble
    case JVal.JStr(s)   => s
    case JVal.JArr(v)   => v.toList.map(toAny)
    case JVal.JObj(m)   => m.map { case (k, v) => k -> toAny(v) }
  }

  def decodeCommand(x: Any): Telecommand = x match {
    case m: Map[String, Any] @unchecked =>
      m("type") match {
        case "orbit_maneuver" =>
          OrbitManeuver(
            satId = m("sat_id").asInstanceOf[String],
            deltaV = m("delta_v").asInstanceOf[Double],
            burnEpochMillis = m("burn_epoch").asInstanceOf[Double].toLong,
            recovery = decodeRecovery(m.getOrElse("recovery", null))
          )
        case "payload_tasking" =>
          PayloadTasking(
            satId = m("sat_id").asInstanceOf[String],
            instrument = m("instrument").asInstanceOf[String],
            priority = m.get("priority") match {
              case Some(p: Double) => Some(p.toInt)
              case _               => None // 类型错误静默丢弃
            }
          )
        case "housekeeping" =>
          Housekeeping(
            satId = m("sat_id").asInstanceOf[String],
            subsystem = m("subsystem").asInstanceOf[String]
          )
        case other => throw new MatchError(s"unknown command type $other")
      }
    case _ => throw new MatchError(x)
  }

  def decodeRecovery(x: Any): Option[RecoveryPlan] = x match {
    case null                            => None
    case m: Map[String, Any] @unchecked  =>
      val mode = m.getOrElse("mode", null) match {
        case mm: Map[String, Any] @unchecked => decodeMode(mm)
        case _                               => SafeHold // 静默降级
      }
      val window = m.getOrElse("fallback_window", null) match {
        case wm: Map[String, Any] @unchecked =>
          Some(Window(
            wm("start_epoch").asInstanceOf[Double].toLong,
            wm("end_epoch").asInstanceOf[Double].toLong
          ))
        case _ => None // 类型错误静默丢弃
      }
      Some(RecoveryPlan(mode, window))
    case _ => None // 静默丢弃
  }

  def decodeMode(m: Map[String, Any]): RecoveryMode = m.getOrElse("kind", null) match {
    case "safe_hold" => SafeHold
    case "retarget" =>
      m("target") match {
        case s: String => Retarget(Left(s))
        // 缺陷 3:List[String] 元素类型被擦除,List(1.0, 2.0) 同样命中,
        // _.trim 在元素上触发 ClassCastException(或更糟:在某些路径上静默通过)
        case ids: List[String] @unchecked => Retarget(Right(ids.map(_.trim)))
        case _ => SafeHold // 静默降级
      }
    case "manual_override" =>
      ManualOverride(
        m("operator").asInstanceOf[String],
        m.get("expires_epoch").map(_.asInstanceOf[Double].toLong)
      )
    case _ => SafeHold // 未知模式静默降级为安全保持
  }

  /** 遗留流水线:与 Gateway.process 同签名,供黄金序列对照。 */
  def process(raw: String, roleTokens: List[String], w: World): Either[String, (World, Event)] =
    Json.parse(raw) match {
      case Left(e) => Left(e)
      case Right(j) =>
        val cmd = decodeCommand(toAny(j))
        val roles: List[Role] = roleTokens.map(tokenToRole)
        authorize(cmd, roles).map(_ => Executor.execute(cmd, w))
    }
}
