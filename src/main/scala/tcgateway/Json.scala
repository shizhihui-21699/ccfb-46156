package tcgateway

/** 最小 JSON 值模型。数字保留原始字面量,由解码器按目标类型严格校验,
  * 避免 "先转 Double 再猜" 造成的精度与类型混淆(遗留实现的病根之一)。
  */
sealed trait JVal
object JVal {
  case object JNull extends JVal
  final case class JBool(v: Boolean) extends JVal
  final case class JNum(raw: String) extends JVal
  final case class JStr(v: String) extends JVal
  final case class JArr(v: Vector[JVal]) extends JVal
  final case class JObj(v: Map[String, JVal]) extends JVal
}

object Json {

  private val numPattern = "-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?".r

  def parse(input: String): Either[String, JVal] = {
    val p = new Parser(input)
    p.skipWs()
    p.value() match {
      case Right(v) =>
        p.skipWs()
        if (p.atEnd) Right(v) else Left(s"trailing characters at offset ${p.pos}")
      case Left(e) => Left(e)
    }
  }

  def render(j: JVal): String = j match {
    case JVal.JNull     => "null"
    case JVal.JBool(b)  => b.toString
    case JVal.JNum(raw) => raw
    case JVal.JStr(s)   => quote(s)
    case JVal.JArr(v)   => v.map(render).mkString("[", ",", "]")
    case JVal.JObj(m)   => m.map { case (k, v) => quote(k) + ":" + render(v) }.mkString("{", ",", "}")
  }

  private def quote(s: String): String = {
    val sb = new StringBuilder(s.length + 2)
    sb.append('"')
    s.foreach {
      case '"'  => sb.append("\\\"")
      case '\\' => sb.append("\\\\")
      case '\n' => sb.append("\\n")
      case '\r' => sb.append("\\r")
      case '\t' => sb.append("\\t")
      case c if c < 0x20 => sb.append(f"\\u${c.toInt}%04x")
      case c => sb.append(c)
    }
    sb.append('"')
    sb.toString
  }

  private final class Parser(s: String) {
    var pos = 0
    def atEnd: Boolean = pos >= s.length
    private def peek: Char = s.charAt(pos)
    def skipWs(): Unit =
      while (!atEnd && (peek == ' ' || peek == '\t' || peek == '\n' || peek == '\r')) pos += 1
    private def err[A](msg: String): Either[String, A] = Left(s"$msg at offset $pos")

    def value(): Either[String, JVal] = {
      if (atEnd) return err("unexpected end of input")
      peek match {
        case '{'                => obj()
        case '['                => arr()
        case '"'                => string().map(JVal.JStr(_))
        case 't'                => literal("true", JVal.JBool(true))
        case 'f'                => literal("false", JVal.JBool(false))
        case 'n'                => literal("null", JVal.JNull)
        case '-'                => number()
        case c if c.isDigit     => number()
        case c                  => err(s"unexpected character '$c'")
      }
    }

    private def literal(word: String, v: JVal): Either[String, JVal] =
      if (s.regionMatches(pos, word, 0, word.length)) { pos += word.length; Right(v) }
      else err(s"invalid literal, expected '$word'")

    private def number(): Either[String, JVal] = {
      val start = pos
      while (!atEnd && "-+0123456789.eE".indexOf(peek) >= 0) pos += 1
      val raw = s.substring(start, pos)
      if (numPattern.matches(raw)) Right(JVal.JNum(raw))
      else err(s"invalid number '$raw'")
    }

    private def string(): Either[String, String] = {
      // 调用时 peek == '"'
      pos += 1
      val sb = new StringBuilder
      var done = false
      while (!done) {
        if (atEnd) return err("unterminated string")
        peek match {
          case '"' => pos += 1; done = true
          case '\\' =>
            pos += 1
            if (atEnd) return err("unterminated escape")
            peek match {
              case '"'  => sb.append('"');  pos += 1
              case '\\' => sb.append('\\'); pos += 1
              case '/'  => sb.append('/');  pos += 1
              case 'b'  => sb.append('\b'); pos += 1
              case 'f'  => sb.append('\f'); pos += 1
              case 'n'  => sb.append('\n'); pos += 1
              case 'r'  => sb.append('\r'); pos += 1
              case 't'  => sb.append('\t'); pos += 1
              case 'u'  =>
                if (pos + 4 >= s.length) return err("bad unicode escape")
                val hex = s.substring(pos + 1, pos + 5)
                val cp =
                  try Integer.parseInt(hex, 16)
                  catch { case _: NumberFormatException => return err(s"bad unicode escape '\\u$hex'") }
                sb.append(cp.toChar); pos += 5
              case c => return err(s"bad escape '\\$c'")
            }
          case c if c < 0x20 => return err("raw control character in string")
          case c => sb.append(c); pos += 1
        }
      }
      Right(sb.toString)
    }

    private def arr(): Either[String, JVal] = {
      pos += 1 // '['
      skipWs()
      val items = Vector.newBuilder[JVal]
      if (!atEnd && peek == ']') { pos += 1; return Right(JVal.JArr(items.result())) }
      var continue = true
      while (continue) {
        skipWs()
        value() match {
          case Left(e)  => return Left(e)
          case Right(v) => items += v
        }
        skipWs()
        if (atEnd) return err("unterminated array")
        peek match {
          case ',' => pos += 1
          case ']' => pos += 1; continue = false
          case c   => return err(s"expected ',' or ']' in array, got '$c'")
        }
      }
      Right(JVal.JArr(items.result()))
    }

    private def obj(): Either[String, JVal] = {
      pos += 1 // '{'
      skipWs()
      val fields = Map.newBuilder[String, JVal]
      if (!atEnd && peek == '}') { pos += 1; return Right(JVal.JObj(fields.result())) }
      var continue = true
      while (continue) {
        skipWs()
        if (atEnd || peek != '"') return err("expected object key")
        val key = string() match {
          case Left(e)  => return Left(e)
          case Right(k) => k
        }
        skipWs()
        if (atEnd || peek != ':') return err("expected ':' after object key")
        pos += 1
        skipWs()
        value() match {
          case Left(e)  => return Left(e)
          case Right(v) => fields += key -> v
        }
        skipWs()
        if (atEnd) return err("unterminated object")
        peek match {
          case ',' => pos += 1
          case '}' => pos += 1; continue = false
          case c   => return err(s"expected ',' or '}' in object, got '$c'")
        }
      }
      Right(JVal.JObj(fields.result()))
    }
  }
}
