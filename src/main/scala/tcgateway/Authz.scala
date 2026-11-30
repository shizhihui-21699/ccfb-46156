package tcgateway

/** 角色位图:授权判定的唯一运行时表示。
  *
  * 判定 = 一次按位与,不分配、不反射、不做任何"参数化集合类型"的模式匹配,
  * 因此空角色集就是空位图(0),天然不等于任何管理员集合——
  * 渗透测试利用的"空列表命中管理员分支"在结构上不可能复现。
  */
final case class RoleMask(bits: Long) extends AnyVal {
  def intersects(other: RoleMask): Boolean = (bits & other.bits) != 0L
  def union(other: RoleMask): RoleMask = RoleMask(bits | other.bits)
  def isEmpty: Boolean = bits == 0L
}

object RoleMask {
  val empty: RoleMask = RoleMask(0L)
  def of(role: Role): RoleMask = RoleMask(1L << role.bit)
  def of(roles: Iterable[Role]): RoleMask =
    roles.foldLeft(empty)((m, r) => m.union(of(r)))
}

sealed trait Privilege
object Privilege {
  case object OrbitControl   extends Privilege
  case object PayloadControl extends Privilege
  case object Housekeeping   extends Privilege
}

/** 权限策略表:静态、显式、可审计。 */
object Policy {
  import Role._

  val table: Map[Privilege, RoleMask] = Map(
    // 轨道机动:仅轨道管理员与安全管理员
    Privilege.OrbitControl   -> RoleMask.of(Set(OrbitAdmin, SecurityAdmin)),
    // 载荷任务:载荷管理员、安全管理员、飞行操作员
    Privilege.PayloadControl -> RoleMask.of(Set(PayloadAdmin, SecurityAdmin, FlightOperator)),
    //  housekeeping:除观察员外的所有实名角色
    Privilege.Housekeeping   -> RoleMask.of(Set(OrbitAdmin, PayloadAdmin, SecurityAdmin, FlightOperator, GroundOperator))
  )
}

sealed trait Rejection { def reason: String }
object Rejection {
  case object NoRoles extends Rejection {
    val reason = "no roles presented: empty role set grants nothing"
  }
  final case class InsufficientPrivilege(required: Privilege, granted: RoleMask) extends Rejection {
    def reason: String = s"insufficient privilege: $required requires one of ${Policy.table(required)}, caller has mask ${granted.bits}"
  }
}

/** 授权票据:只能由 Authorizer 构造,执行器只认票据不认"调用方自称"。 */
final case class Grant private[tcgateway] (cmd: Telecommand, mask: RoleMask)

object Authorizer {

  def requiredPrivilege(cmd: Telecommand): Privilege = cmd match {
    case _: Telecommand.OrbitManeuver  => Privilege.OrbitControl
    case _: Telecommand.PayloadTasking => Privilege.PayloadControl
    case _: Telecommand.Housekeeping   => Privilege.Housekeeping
  }

  /** 全函数:任何输入都有确定结果;拒绝是值,不是异常。 */
  def authorize(cmd: Telecommand, mask: RoleMask): Either[Rejection, Grant] =
    if (mask.isEmpty) Left(Rejection.NoRoles)
    else {
      val priv = requiredPrivilege(cmd)
      if (mask.intersects(Policy.table(priv))) Right(Grant(cmd, mask))
      else Left(Rejection.InsufficientPrivilege(priv, mask))
    }
}

/** 角色来源之一:内部消息总线以 Any 形态投递的角色列表。
  *
  * 遗留代码在这里写 `case rs: List[Role]` —— 擦除后等于不做检查。
  * 这里用 Typeable 逐元素判定,类型信息在运行时真实可判。
  */
object RoleBus {
  def decode(x: Any): Either[DecodeError, List[Role]] =
    Typeable[List[Role]].cast(x) match {
      case Some(rs) => Right(rs)
      case None     => Left(DecodeError("$roles", "not a List[Role] (element-wise check failed)"))
    }
}
