package tcgateway

import tcgateway.Telecommand._

/** 指令的严格编解码。
  *
  * 解码原则:
  *  - 联合类型用显式判别字段("type" / "kind")分派,运行时可判;
  *  - 嵌套可选字段区分 缺失/null(=None) 与 类型错误(=拒绝);
  *  - 未知字段拒绝,物理量做域校验(有限性、上下界、时序关系);
  *  - 全部返回 Either,无异常、无 asInstanceOf、无擦除模式匹配。
  */
object CommandCodec {

  import Decoder._

  private val satIdD: Decoder[String] = stringD.emap { s =>
    if (satIdPattern.matches(s)) Right(s)
    else Left(s"invalid satellite id '$s' (expected SAT-XXX)")
  }

  private val epochD: Decoder[Long] = longD.emap { l =>
    if (l > 0) Right(l) else Left(s"epoch must be positive, got $l")
  }

  private val deltaVD: Decoder[Double] = doubleD.emap { v =>
    if (math.abs(v) <= maxDeltaV) Right(v)
    else Left(s"delta_v out of physical bound ±$maxDeltaV m/s: $v")
  }

  private implicit val windowD: Decoder[Window] = instance { (j, p) =>
    obj(j, p).flatMap { c =>
      for {
        _     <- c.rejectUnknown(Set("start_epoch", "end_epoch"))
        start <- c.required[Long]("start_epoch")(epochD)
        end   <- c.required[Long]("end_epoch")(epochD)
        _     <- if (end > start) Right(())
                 else Left(DecodeError(s"$p.end_epoch", s"window end $end must be after start $start"))
      } yield Window(start, end)
    }
  }

  private implicit val recoveryModeD: Decoder[RecoveryMode] = instance { (j, p) =>
    obj(j, p).flatMap { c =>
      c.required[String]("kind").flatMap {
        case "safe_hold" =>
          c.rejectUnknown(Set("kind")).map(_ => SafeHold)
        case "retarget" =>
          for {
            _      <- c.rejectUnknown(Set("kind", "target"))
            target <- c.required[Either[String, List[String]]]("target")(eitherStringOrListD)
            _ <- target match {
                   case Right(ids) if ids.isEmpty   => Left(DecodeError(s"$p.target", "constellation target must not be empty"))
                   case Right(ids) if ids.size > 32 => Left(DecodeError(s"$p.target", "constellation target too large (${ids.size} > 32)"))
                   case Right(ids) =>
                     ids.find(id => !satIdPattern.matches(id)) match {
                       case Some(bad) => Left(DecodeError(s"$p.target", s"invalid satellite id '$bad' in constellation"))
                       case None      => Right(())
                     }
                   case Left(id) =>
                     if (satIdPattern.matches(id)) Right(())
                     else Left(DecodeError(s"$p.target", s"invalid satellite id '$id'"))
                 }
          } yield Retarget(target)
        case "manual_override" =>
          for {
            _        <- c.rejectUnknown(Set("kind", "operator", "expires_epoch"))
            operator <- c.required[String]("operator").flatMap { op =>
                          if (op.nonEmpty) Right(op)
                          else Left(DecodeError(s"$p.operator", "operator must not be empty"))
                        }
            expires  <- c.optional[Long]("expires_epoch")(epochD)
          } yield ManualOverride(operator, expires)
        case other =>
          Left(DecodeError(s"$p.kind", s"unknown recovery mode '$other'"))
      }
    }
  }

  private implicit val recoveryPlanD: Decoder[RecoveryPlan] = instance { (j, p) =>
    obj(j, p).flatMap { c =>
      for {
        _      <- c.rejectUnknown(Set("mode", "fallback_window"))
        mode   <- c.required[RecoveryMode]("mode")
        window <- c.optional[Window]("fallback_window")
      } yield RecoveryPlan(mode, window)
    }
  }

  implicit val telecommandD: Decoder[Telecommand] = instance { (j, p) =>
    obj(j, p).flatMap { c =>
      c.required[String]("type").flatMap {
        case "orbit_maneuver" =>
          for {
            _        <- c.rejectUnknown(Set("type", "sat_id", "delta_v", "burn_epoch", "recovery"))
            satId    <- c.required[String]("sat_id")(satIdD)
            deltaV   <- c.required[Double]("delta_v")(deltaVD)
            epoch    <- c.required[Long]("burn_epoch")(epochD)
            recovery <- c.optional[RecoveryPlan]("recovery")
          } yield OrbitManeuver(satId, deltaV, epoch, recovery)
        case "payload_tasking" =>
          for {
            _          <- c.rejectUnknown(Set("type", "sat_id", "instrument", "priority"))
            satId      <- c.required[String]("sat_id")(satIdD)
            instrument <- c.required[String]("instrument").flatMap { i =>
                            if (instruments.contains(i)) Right(i)
                            else Left(DecodeError(s"$p.instrument", s"unknown instrument '$i'"))
                          }
            priority   <- c.optional[Int]("priority").flatMap {
                            case Some(pri) if pri < 1 || pri > 5 =>
                              Left(DecodeError(s"$p.priority", s"priority must be in 1..5, got $pri"))
                            case other => Right(other)
                          }
          } yield PayloadTasking(satId, instrument, priority)
        case "housekeeping" =>
          for {
            _         <- c.rejectUnknown(Set("type", "sat_id", "subsystem"))
            satId     <- c.required[String]("sat_id")(satIdD)
            subsystem <- c.required[String]("subsystem").flatMap { s =>
                           if (subsystems.contains(s)) Right(s)
                           else Left(DecodeError(s"$p.subsystem", s"unknown subsystem '$s'"))
                         }
          } yield Housekeeping(satId, subsystem)
        case other =>
          Left(DecodeError(s"$p.type", s"unknown command type '$other'"))
      }
    }
  }

  def decode(raw: String): Either[String, Telecommand] =
    for {
      j   <- Json.parse(raw)
      cmd <- telecommandD.decode(j, "$").left.map(_.toString)
    } yield cmd

  // ---- 编码(用于测试数据生成与演示;与解码器互逆) ----

  def encode(cmd: Telecommand): JVal = {
    import JVal._
    def numD(v: Double): JNum = JNum(java.lang.Double.toString(v))
    def numL(v: Long): JNum   = JNum(v.toString)
    def window(w: Window): JObj =
      JObj(Map("start_epoch" -> numL(w.startEpochMillis), "end_epoch" -> numL(w.endEpochMillis)))
    def mode(m: RecoveryMode): JObj = m match {
      case SafeHold => JObj(Map("kind" -> JStr("safe_hold")))
      case Retarget(Left(id)) =>
        JObj(Map("kind" -> JStr("retarget"), "target" -> JStr(id)))
      case Retarget(Right(ids)) =>
        JObj(Map("kind" -> JStr("retarget"), "target" -> JArr(ids.map(JStr(_)).toVector)))
      case ManualOverride(op, exp) =>
        JObj(Map(
          "kind" -> JStr("manual_override"),
          "operator" -> JStr(op)
        ) ++ exp.map(e => "expires_epoch" -> numL(e)))
    }
    cmd match {
      case OrbitManeuver(satId, dv, epoch, recovery) =>
        JObj(Map(
          "type" -> JStr("orbit_maneuver"),
          "sat_id" -> JStr(satId),
          "delta_v" -> numD(dv),
          "burn_epoch" -> numL(epoch)
        ) ++ recovery.map(r =>
          "recovery" -> JObj(
            Map("mode" -> mode(r.mode)) ++ r.fallbackWindow.map(w => "fallback_window" -> window(w))
          )))
      case PayloadTasking(satId, instrument, priority) =>
        JObj(Map(
          "type" -> JStr("payload_tasking"),
          "sat_id" -> JStr(satId),
          "instrument" -> JStr(instrument)
        ) ++ priority.map(p => "priority" -> numL(p.toLong)))
      case Housekeeping(satId, subsystem) =>
        JObj(Map(
          "type" -> JStr("housekeeping"),
          "sat_id" -> JStr(satId),
          "subsystem" -> JStr(subsystem)
        ))
    }
  }

  def encodeToString(cmd: Telecommand): String = Json.render(encode(cmd))
}
