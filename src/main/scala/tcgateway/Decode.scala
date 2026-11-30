package tcgateway

/** 运行时可判的类型证据。
  *
  * JVM 擦除泛型后,`case xs: List[Admin]` 这类模式在运行时只能检查到
  * "是个 List",元素类型完全丢失——这正是本次渗透测试利用的根因。
  * Typeable 把"运行时如何判定一个值属于该类型"显式携带在值里,
  * 对参数化类型逐元素检查,因此 List[Admin] 与 List[Operator] 在运行时
  * 真正可区分,而不是靠编译期一厢情愿。
  */
final case class Typeable[A](name: String, check: Any => Boolean) {
  def isInstance(x: Any): Boolean = check(x)
  def cast(x: Any): Option[A] = if (check(x)) Some(x.asInstanceOf[A]) else None
}

object Typeable {
  def apply[A](implicit t: Typeable[A]): Typeable[A] = t

  implicit val stringT: Typeable[String] = Typeable("String", _.isInstanceOf[String])
  implicit val roleT: Typeable[Role]     = Typeable("Role", _.isInstanceOf[Role])
  implicit val adminT: Typeable[Role.Admin] =
    Typeable("Role.Admin", _.isInstanceOf[Role.Admin])
  implicit val operatorT: Typeable[Role.Operator] =
    Typeable("Role.Operator", _.isInstanceOf[Role.Operator])

  implicit def listT[A](implicit el: Typeable[A]): Typeable[List[A]] =
    Typeable(s"List[${el.name}]", {
      case xs: List[_] => xs.forall(el.isInstance)
      case _           => false
    })
}

final case class DecodeError(path: String, message: String) {
  override def toString: String = s"$path: $message"
}

/** 严格解码器:对外部输入做全函数式解码,任何形状不符都是 Left,
  * 不存在静默降级、不存在 asInstanceOf、不存在擦除模式匹配。
  */
trait Decoder[A] { self =>
  def decode(j: JVal, path: String): Either[DecodeError, A]

  final def map[B](f: A => B): Decoder[B] =
    Decoder.instance((j, p) => self.decode(j, p).map(f))

  final def emap[B](f: A => Either[String, B]): Decoder[B] =
    Decoder.instance((j, p) => self.decode(j, p).flatMap(a => f(a).left.map(DecodeError(p, _))))
}

object Decoder {
  def apply[A](implicit d: Decoder[A]): Decoder[A] = d

  def instance[A](f: (JVal, String) => Either[DecodeError, A]): Decoder[A] =
    new Decoder[A] { def decode(j: JVal, path: String): Either[DecodeError, A] = f(j, path) }

  def typeName(j: JVal): String = j match {
    case JVal.JNull   => "null"
    case JVal.JBool(_) => "boolean"
    case JVal.JNum(_)  => "number"
    case JVal.JStr(_)  => "string"
    case JVal.JArr(_)  => "array"
    case JVal.JObj(_)  => "object"
  }

  private def wrong[A](j: JVal, path: String, expected: String): Either[DecodeError, A] =
    Left(DecodeError(path, s"expected $expected, got ${typeName(j)}"))

  implicit val stringD: Decoder[String] = instance {
    case (JVal.JStr(v), _) => Right(v)
    case (other, p)        => wrong(other, p, "string")
  }

  implicit val boolD: Decoder[Boolean] = instance {
    case (JVal.JBool(v), _) => Right(v)
    case (other, p)         => wrong(other, p, "boolean")
  }

  implicit val longD: Decoder[Long] = instance {
    case (JVal.JNum(raw), p) =>
      if ("-?[0-9]+".r.matches(raw))
        try Right(raw.toLong)
        catch { case _: NumberFormatException => Left(DecodeError(p, s"integer overflow: $raw")) }
      else Left(DecodeError(p, s"expected integer, got '$raw'"))
    case (other, p) => wrong(other, p, "integer")
  }

  implicit val intD: Decoder[Int] = instance { (j, p) =>
    longD.decode(j, p).flatMap { l =>
      if (l >= Int.MinValue && l <= Int.MaxValue) Right(l.toInt)
      else Left(DecodeError(p, s"int overflow: $l"))
    }
  }

  implicit val doubleD: Decoder[Double] = instance {
    case (JVal.JNum(raw), p) =>
      val v =
        try raw.toDouble
        catch { case _: NumberFormatException => Double.NaN }
      if (!v.isNaN && !v.isInfinite) Right(v)
      else Left(DecodeError(p, s"expected finite number, got '$raw'"))
    case (other, p) => wrong(other, p, "number")
  }

  implicit def listD[A](implicit el: Decoder[A]): Decoder[List[A]] = instance {
    case (JVal.JArr(items), p) =>
      val out = List.newBuilder[A]
      var i = 0
      var failure: Option[DecodeError] = None
      val it = items.iterator
      while (failure.isEmpty && it.hasNext) {
        el.decode(it.next(), s"$p[$i]") match {
          case Right(a) => out += a
          case Left(e)  => failure = Some(e)
        }
        i += 1
      }
      failure.toLeft(out.result())
    case (other, p) => wrong(other, p, "array")
  }

  /** 可选字段:键缺失或显式 null 都解码为 None;
    * 键存在且非 null 时按元素解码器严格解码,类型错误即拒绝。
    */
  implicit def optionD[A](implicit el: Decoder[A]): Decoder[Option[A]] = instance {
    case (JVal.JNull, _) => Right(None)
    case (j, p)          => el.decode(j, p).map(Some(_))
  }

  /** 联合类型 Either:按 JSON 形状显式分派(字符串=Left,数组=Right),
    * 而不是靠被擦除的运行时类型去猜。
    */
  implicit def eitherStringOrListD: Decoder[Either[String, List[String]]] = instance {
    case (j @ JVal.JStr(_), p) => stringD.decode(j, p).map(Left(_))
    case (j @ JVal.JArr(_), p) => listD(stringD).decode(j, p).map(Right(_))
    case (other, p) =>
      Left(DecodeError(p, s"expected string or array for union target, got ${typeName(other)}"))
  }

  /** 对象游标:必填/可选字段 + 未知字段拒绝(严格模式)。 */
  final class ObjCursor private[Decoder] (fields: Map[String, JVal], path: String) {
    def required[A](field: String)(implicit d: Decoder[A]): Either[DecodeError, A] =
      fields.get(field) match {
        case Some(j) => d.decode(j, s"$path.$field")
        case None    => Left(DecodeError(s"$path.$field", "missing required field"))
      }

    def optional[A](field: String)(implicit d: Decoder[A]): Either[DecodeError, Option[A]] =
      fields.get(field) match {
        case None | Some(JVal.JNull) => Right(None)
        case Some(j)                 => d.decode(j, s"$path.$field").map(Some(_))
      }

    def rejectUnknown(allowed: Set[String]): Either[DecodeError, Unit] = {
      val unknown = fields.keySet -- allowed
      if (unknown.isEmpty) Right(())
      else Left(DecodeError(path, s"unknown field(s): ${unknown.toList.sorted.mkString(", ")}"))
    }
  }

  def obj(j: JVal, path: String): Either[DecodeError, ObjCursor] = j match {
    case JVal.JObj(fields) => Right(new ObjCursor(fields, path))
    case other             => wrong(other, path, "object")
  }
}
